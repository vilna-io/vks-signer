package view

import (
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// warningKeepsRemovedParticipant is the one kind of warning this signer
// raises: the version keeps a participant that a version its managers
// accepted removes.
const warningKeepsRemovedParticipant = "keeps_removed_participant"

// InvitationView is one vault version this signer was asked to decide on, as
// its managers read it. Every value is one the node verified or recorded
// itself: the version's manifest and the one it follows as stored, the shown
// state the storage derives, the node's own decisions, and what the node
// computed from them. PreviousVaultHash is empty for a first version; an
// empty Decision means none was recorded.
//
// AccountsLosingSigning and AccountsLosingRestorability are the two parts of
// one at-risk list, each ascending, an account in one part only, and
// AccountsAtRiskHash is that list's hash (vault.AtRiskHash): what the
// managers confirm when they accept the version.
type InvitationView struct {
	InvitationID                uuid.UUID
	Kind                        string
	VaultID                     uuid.UUID
	Sequence                    uint64
	VaultHash                   string
	PreviousVaultHash           string
	State                       string
	Seats                       []InvitationSeatView
	RemovedParticipants         []uuid.UUID
	Warnings                    []InvitationWarningView
	AccountsLosingSigning       []uuid.UUID
	AccountsLosingRestorability []uuid.UUID
	AccountsAtRiskHash          string
	AccessRule                  VaultAccessRuleView
	ReceivedAt                  time.Time
	ExpiresAt                   time.Time
	Decision                    string
	DecidedAt                   null.Null[time.Time]
	RevokedAt                   null.Null[time.Time]
	ExpiryNotice                null.Null[ExpiryNoticeView]
	RevocableFrom               null.Null[time.Time]
}

// InvitationSeatView is one seat of a version with its holder there, and the
// holder the version it follows names on that seat when the seat changes
// hands. Required says whether the version's access rule names the holder as
// mandatory.
type InvitationSeatView struct {
	Seat           string
	Required       bool
	Holder         VaultParticipantView
	PreviousHolder null.Null[VaultParticipantView]
}

// InvitationWarningView is something the managers must weigh before deciding,
// about one participant.
type InvitationWarningView struct {
	Kind     string
	SignerID uuid.UUID
}

// ExpiryNoticeView is the hub's notice that the version's deadline passed
// before every participant accepted it: when it arrived and the participants
// whose acceptances on it the node verified. It proves that a notice arrived
// and nothing more.
type ExpiryNoticeView struct {
	ReceivedAt time.Time
	AcceptedBy []uuid.UUID
}

// InvitationFactsInput is what the node computed for an invitation beside
// what it stores of it: the at-risk list of the vault's accounts once the
// version is in force, as vault.AccountsAtRisk builds it, and the
// participants that a version these managers accepted removes. Both are for
// a later version only.
type InvitationFactsInput struct {
	AccountsAtRisk       []vault.AtRisk
	RemovedByAcceptances []ids.SignerID
}

// ToInvitationView projects one invitation. The shown state is the
// storage's; the revocation window is shown exactly while the state is
// accepted (neither final nor withdrawn) for a later version, opening
// vault.RevocationDelay after the deadline. A warning names a participant the
// version keeps on a seat although a version these managers accepted removes
// it. The at-risk list is shown split by reason with the hash of the list as
// given, so what is shown is what is hashed. A first version follows
// nothing, removes nobody and puts no account at risk: its hash is the empty
// list's.
func ToInvitationView(detail vault.InvitationDetail, facts InvitationFactsInput) InvitationView {
	row := detail.Row
	projection := InvitationView{
		InvitationID:                row.InvitationID.UUID(),
		Kind:                        string(row.Kind),
		VaultID:                     row.VaultID.UUID(),
		Sequence:                    row.Sequence,
		VaultHash:                   row.VaultHash,
		PreviousVaultHash:           "",
		State:                       string(row.ShownState),
		Seats:                       nil,
		RemovedParticipants:         []uuid.UUID{},
		Warnings:                    []InvitationWarningView{},
		AccountsLosingSigning:       []uuid.UUID{},
		AccountsLosingRestorability: []uuid.UUID{},
		AccountsAtRiskHash:          vault.AtRiskHash(nil),
		AccessRule:                  newVaultAccessRule(detail.Manifest.AccessRule),
		ReceivedAt:                  row.ReceivedAt,
		ExpiresAt:                   row.ExpiresAt,
		Decision:                    "",
		DecidedAt:                   detail.DecidedAt,
		RevokedAt:                   detail.RevokedAt,
		ExpiryNotice:                null.Null[ExpiryNoticeView]{},
		RevocableFrom:               null.Null[time.Time]{},
	}

	if decision, ok := detail.Decision.Get(); ok {
		projection.Decision = string(decision)
	}

	projection.Seats = newInvitationSeats(detail.Manifest, detail.Previous)

	previous, follows := detail.Previous.Get()

	if row.Kind != vault.InvitationKindReplacement || !follows {
		return projection
	}

	projection.PreviousVaultHash = detail.Manifest.PreviousVaultHash
	projection.RemovedParticipants = removedIDs(previous, detail.Manifest)
	projection.Warnings = keptRemovedWarnings(detail.Manifest, facts.RemovedByAcceptances)
	projection.AccountsLosingSigning = accountsFor(facts.AccountsAtRisk, vault.AtRiskReasonSigning)
	projection.AccountsLosingRestorability = accountsFor(facts.AccountsAtRisk, vault.AtRiskReasonRestorability)
	projection.AccountsAtRiskHash = vault.AtRiskHash(facts.AccountsAtRisk)

	if detail.ExpiryNotice != nil {
		projection.ExpiryNotice = null.From(newExpiryNotice(*detail.ExpiryNotice))
	}

	if row.ShownState == vault.ShownStateAccepted {
		projection.RevocableFrom = null.From(vault.RevocableFrom(row.ExpiresAt))
	}

	return projection
}

// newInvitationSeats lists every seat of manifest with its holder, in the
// order the manifest names its holders, and the holder previous names on the
// seat when it is another one.
func newInvitationSeats(
	manifest artifacts.VaultManifest, previous null.Null[artifacts.VaultManifest],
) []InvitationSeatView {
	seats := make([]InvitationSeatView, 0, len(manifest.Participants))

	for _, holder := range manifest.Participants {
		seat, _ := manifest.SeatOf(holder.SignerID)
		shown := InvitationSeatView{
			Seat:           seat,
			Required:       slices.Contains(manifest.AccessRule.Required, holder.SignerID),
			Holder:         newVaultParticipant(manifest, holder),
			PreviousHolder: null.Null[VaultParticipantView]{},
		}

		if before, follows := previous.Get(); follows {
			held, ok := before.HolderOf(seat)
			if ok && !sameHolder(held, holder) {
				shown.PreviousHolder = null.From(newVaultParticipant(before, held))
			}
		}

		seats = append(seats, shown)
	}

	return seats
}

// removedIDs names the holders of previous that version removes, ascending
// by signer id.
func removedIDs(previous, version artifacts.VaultManifest) []uuid.UUID {
	removed := vault.RemovedBy(previous, version)
	result := make([]uuid.UUID, 0, len(removed))

	for _, participant := range removed {
		result = append(result, participant.SignerID)
	}

	return result
}

// keptRemovedWarnings warns about every participant manifest seats that a
// version these managers accepted removes, ascending by signer id.
func keptRemovedWarnings(manifest artifacts.VaultManifest, removed []ids.SignerID) []InvitationWarningView {
	warnings := make([]InvitationWarningView, 0, len(removed))

	for _, holder := range manifest.Participants {
		if !slices.Contains(removed, ids.SignerID(holder.SignerID)) {
			continue
		}

		warnings = append(warnings, InvitationWarningView{
			Kind: warningKeepsRemovedParticipant, SignerID: holder.SignerID,
		})
	}

	slices.SortFunc(warnings, func(a, b InvitationWarningView) int { return byUUID(a.SignerID, b.SignerID) })

	return warnings
}

// newExpiryNotice names the participants whose acceptance the stored notice
// carries, ascending by signer id, once each. The node stored only the
// acceptances it verified; a decision of another kind names nobody.
func newExpiryNotice(notice vault.ExpiryNotice) ExpiryNoticeView {
	accepted := make([]uuid.UUID, 0, len(notice.Entry.Acceptances))

	for _, decision := range notice.Entry.Acceptances {
		if decision.Acceptance == nil || decision.Acceptance.Decision != artifacts.DecisionAccepted {
			continue
		}

		accepted = append(accepted, decision.Acceptance.SignerID)
	}

	slices.SortFunc(accepted, byUUID)

	return ExpiryNoticeView{ReceivedAt: notice.ReceivedAt, AcceptedBy: slices.Compact(accepted)}
}

// accountsFor names the accounts of the at-risk list listed for reason, in
// the list's order.
func accountsFor(list []vault.AtRisk, reason vault.AtRiskReason) []uuid.UUID {
	result := make([]uuid.UUID, 0, len(list))

	for _, entry := range list {
		if entry.Reason == reason {
			result = append(result, entry.AccountID.UUID())
		}
	}

	return result
}

func sameHolder(a, b artifacts.Participant) bool {
	return a.SignerID == b.SignerID &&
		a.IdentityKeyFingerprint == b.IdentityKeyFingerprint &&
		a.EncryptionKeyFingerprint == b.EncryptionKeyFingerprint
}
