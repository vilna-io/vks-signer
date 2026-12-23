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

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// VaultView is one vault this signer was invited to or holds a share in, as
// a manager sees it. The fields from VaultHash to DecidedAt are the first
// version, mirrored from the manifest the vault row holds: its hash, its
// roster and its access rule exactly as the manifest states them -- the
// signer never re-derives quorums from them. The fields after them say where
// the vault stands now, from the node's own memory of it: the depth and hash
// of its current final version (CurrentVaultHash empty while none is in
// force), its own seat, whether it still holds it, whether a later version is
// in progress, the conflict and restore marks, its removal record and the
// removal offers it can confirm.
type VaultView struct {
	VaultID      uuid.UUID
	State        string
	VaultHash    string
	Participants []VaultParticipantView
	AccessRule   VaultAccessRuleView
	ReceivedAt   time.Time
	ExpiresAt    time.Time
	DecidedAt    time.Time

	Sequence              uint64
	CurrentVaultHash      string
	OwnSeat               string
	Membership            string
	ReplacementInProgress bool
	VersionConflict       bool
	RestoredFromBackup    bool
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
// it, read in one consistent read (its Vault set), the seat this node holds
// there, and whether a later version's invitation of the vault is open or
// accepted by the storage's own rule for the shown state.
type VaultStandingInput struct {
	Memory          vault.Memory
	OwnSeat         string
	ReplacementOpen bool
}

// ToVaultView projects a stored vault. An undecided vault has no decision time at
// all rather than a zero a client would have to tell apart from a real one.
//
// The current version is the end of the node's chain as the memory judges it
// (vault.Memory.CurrentFinal): none while the first version is not accepted,
// and none for a chain the memory does not understand. A removal offer is
// shown only while it follows that version and the node still holds its
// seat: an offer on a version the chain has left is not one the owner can
// confirm. A later version is in progress while such an offer is shown or a
// later version's invitation is open or accepted. Of the managers' removal
// records the one on the current version is shown, else the latest.
func ToVaultView(standing VaultStandingInput) VaultView {
	value := standing.Memory.Vault
	projection := VaultView{
		VaultID:      value.VaultID.UUID(),
		State:        string(value.State),
		VaultHash:    value.VaultHash,
		Participants: newVaultParticipants(value.Manifest),
		AccessRule:   newVaultAccessRule(value.Manifest.AccessRule),
		ReceivedAt:   value.ReceivedAt,
		ExpiresAt:    value.ExpiresAt,
		DecidedAt:    time.Time{},

		Sequence:              0,
		CurrentVaultHash:      "",
		OwnSeat:               standing.OwnSeat,
		Membership:            string(value.Membership),
		ReplacementInProgress: standing.ReplacementOpen,
		VersionConflict:       len(standing.Memory.Conflicts) > 0,
		RestoredFromBackup:    value.RestoredFromBackup,
		RemovalRecord:         null.Null[RemovalRecordView]{},
		RemovalOffers:         []RemovalOfferView{},
	}

	if value.DecidedAt.Valid {
		projection.DecidedAt = value.DecidedAt.Val
	}

	current, inForce := standing.Memory.CurrentFinal()
	if inForce {
		projection.Sequence = current.Sequence
		projection.CurrentVaultHash = current.VaultHash
	}

	if inForce && value.Membership == vault.MembershipMember {
		projection.RemovalOffers = newRemovalOffers(standing.Memory.Versions, current)
	}

	projection.ReplacementInProgress = projection.ReplacementInProgress || len(projection.RemovalOffers) > 0
	projection.RemovalRecord = newRemovalRecord(standing.Memory.Removals, projection.CurrentVaultHash)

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
