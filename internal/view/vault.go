package view

import (
	"bytes"
	"slices"
	"strings"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// VaultView is one vault this signer was invited to or holds a share in, as
// a manager sees it, shown at one version (vault.Memory.ShownVersion):
// VaultHash, Sequence, Participants, AccessRule and OwnSeat are that
// version's hash, depth, roster, access rule and this signer's seat there,
// exactly as its manifest states them -- the signer never re-derives quorums
// from them. ReceivedAt is when the vault first arrived. The fields after
// them say where the vault stands, from the node's own memory of it: whether
// the node still holds its seat, whether a later version is in progress,
// whether a conflict is recorded, its removal record and the removal offers
// it can confirm.
type VaultView struct {
	VaultID      uuid.UUID
	State        string
	VaultHash    string
	Sequence     uint64
	Participants []VaultParticipantView
	AccessRule   VaultAccessRuleView
	OwnSeat      string
	ReceivedAt   time.Time

	Membership            string
	ReplacementInProgress bool
	VersionConflict       bool
	RemovalRecord         null.Null[RemovalRecordView]
	RemovalOffers         []RemovalOfferView
}

// VaultParticipantView is one co-participant of a vault as its manifest names it.
// Required is derived here from membership in the access rule's required set,
// because the manifest carries the rule once and the roster separately — a
// participant's mandatory-ness is the join of the two, not a stored column.
type VaultParticipantView struct {
	SignerID              uuid.UUID
	Seat                  string
	Required              bool
	IdentityFingerprint   string
	EncryptionFingerprint string
}

// VaultAccessRuleView is the vault's access structure exactly as the manifest
// carries it — the same three fields the hub's vault projection holds.
type VaultAccessRuleView struct {
	RequiredSignerIDs   []uuid.UUID
	AdditionalSignerIDs []uuid.UUID
	ThresholdK          int
}

// RemovalRecordView is the managers' record that this signer leaves the vault
// with one version.
type RemovalRecordView struct {
	VaultHash  string
	RecordedAt time.Time
}

// RemovalOfferView is a later version that removes this signer from the
// vault, as the hub sent it, with the seats it changes.
type RemovalOfferView struct {
	VaultHash         string
	PreviousVaultHash string
	Sequence          uint64
	ReceivedAt        time.Time
	Seats             []InvitationSeatView
}

// VaultStandingInput is what a vault is projected from: the node's memory of
// it, read in one consistent read (its Vault set), this node's signer id, and
// whether a later version's invitation of the vault is open or accepted by
// the storage's own rule for the shown state.
type VaultStandingInput struct {
	Memory          vault.Memory
	Self            ids.SignerID
	ReplacementOpen bool
}

// ToVaultView projects a stored vault at the version it is shown at
// (vault.Memory.ShownVersion). A vault whose version shown gives this node
// no seat, which the service refuses to show, is projected at its first
// version with no seat.
//
// The current version is the end of the node's chain as the memory judges it
// (vault.Memory.CurrentFinal): none while the first version is not accepted,
// and none for a chain the memory does not understand. A removal offer is
// shown only while it follows that version and the node still holds its
// seat, so an offer shown always replaces the version shown: an offer on a
// version the chain has left is not one the owner can confirm. A later
// version is in progress while such an offer is shown or a later version's
// invitation is open or accepted. Of the managers' removal records the one on
// the current version is shown, else the latest.
func ToVaultView(standing VaultStandingInput) VaultView {
	value := standing.Memory.Vault

	shown, seat, seated := standing.Memory.ShownVersion(standing.Self)
	if !seated {
		shown, _ = vault.VersionZero(value)
		seat = ""
	}

	projection := VaultView{
		VaultID:      value.VaultID.UUID(),
		State:        string(value.State),
		VaultHash:    shown.VaultHash,
		Sequence:     shown.Sequence,
		Participants: newVaultParticipants(shown.Manifest),
		AccessRule:   newVaultAccessRule(shown.Manifest.AccessRule),
		OwnSeat:      seat,
		ReceivedAt:   value.ReceivedAt,

		Membership:            string(value.Membership),
		ReplacementInProgress: standing.ReplacementOpen,
		VersionConflict:       len(standing.Memory.Conflicts) > 0,
		RemovalRecord:         null.Null[RemovalRecordView]{},
		RemovalOffers:         []RemovalOfferView{},
	}

	currentHash := ""

	current, inForce := standing.Memory.CurrentFinal()
	if inForce {
		currentHash = current.VaultHash
	}

	if inForce && value.Membership == vault.MembershipMember {
		projection.RemovalOffers = newRemovalOffers(standing.Memory.Versions, current)
	}

	projection.ReplacementInProgress = projection.ReplacementInProgress || len(projection.RemovalOffers) > 0
	projection.RemovalRecord = newRemovalRecord(standing.Memory.Removals, currentHash)

	return projection
}

func newRemovalOffers(versions []vault.Version, current vault.Version) []RemovalOfferView {
	offers := make([]RemovalOfferView, 0)

	for _, version := range versions {
		if version.Status != vault.VersionStatusRemovalOffer || version.PreviousVaultHash != current.VaultHash {
			continue
		}

		offers = append(offers, RemovalOfferView{
			VaultHash:         version.VaultHash,
			PreviousVaultHash: version.PreviousVaultHash,
			Sequence:          version.Sequence,
			ReceivedAt:        version.ReceivedAt,
			Seats:             newInvitationSeats(version.Manifest, null.From(current.Manifest)),
		})
	}

	return offers
}

// newRemovalRecord is the removal record on the current version, else the
// latest one recorded.
func newRemovalRecord(records []vault.RemovalRecord, currentHash string) null.Null[RemovalRecordView] {
	if len(records) == 0 {
		return null.Null[RemovalRecordView]{}
	}

	chosen := slices.MaxFunc(records, func(a, b vault.RemovalRecord) int {
		onCurrent := compareBool(a.PreviousVaultHash == currentHash, b.PreviousVaultHash == currentHash)
		if onCurrent != 0 {
			return onCurrent
		}

		if order := a.RecordedAt.Compare(b.RecordedAt); order != 0 {
			return order
		}

		return strings.Compare(a.RemovingVaultHash, b.RemovingVaultHash)
	})

	return null.From(RemovalRecordView{VaultHash: chosen.RemovingVaultHash, RecordedAt: chosen.RecordedAt})
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

func newVaultParticipants(manifest artifacts.VaultManifest) []VaultParticipantView {
	participants := make([]VaultParticipantView, len(manifest.Participants))
	for index, participant := range manifest.Participants {
		participants[index] = newVaultParticipant(manifest, participant)
	}

	return participants
}

// newVaultParticipant is one participant of manifest, with its seat there and
// whether the manifest's rule names it as mandatory.
func newVaultParticipant(manifest artifacts.VaultManifest, participant artifacts.Participant) VaultParticipantView {
	seat, _ := manifest.SeatOf(participant.SignerID)

	return VaultParticipantView{
		SignerID:              participant.SignerID,
		Seat:                  seat,
		Required:              slices.Contains(manifest.AccessRule.Required, participant.SignerID),
		IdentityFingerprint:   string(participant.IdentityKeyFingerprint),
		EncryptionFingerprint: string(participant.EncryptionKeyFingerprint),
	}
}

func newVaultAccessRule(rule accessrule.Rule) VaultAccessRuleView {
	return VaultAccessRuleView{
		RequiredSignerIDs:   uuidsFrom(rule.Required),
		AdditionalSignerIDs: uuidsFrom(rule.Optional),
		ThresholdK:          rule.Threshold,
	}
}

func uuidsFrom(values []uuid.UUID) []uuid.UUID {
	if len(values) == 0 {
		return nil
	}

	result := make([]uuid.UUID, len(values))
	copy(result, values)

	return result
}

// byUUID orders identifiers by their bytes, the order the storage sorts them in.
func byUUID(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }
