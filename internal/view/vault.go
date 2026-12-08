package view

import (
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// VaultView is one incoming vault invitation as a manager sees it, mirrored from
// the manifest this signer stored when the hub announced it. The manifest
// itself is storage: what the projection carries are its hash, its roster and
// its access rule exactly as the manifest states them — the signer never
// re-derives quorums from them.
type VaultView struct {
	VaultID      uuid.UUID
	State        string
	VaultHash    string
	Participants []VaultParticipantView
	AccessRule   VaultAccessRuleView
	ReceivedAt   time.Time
	ExpiresAt    time.Time
	DecidedAt    time.Time
}

// VaultParticipantView is one co-participant of a vault as its manifest names it.
// Required is derived here from membership in the access rule's required set,
// because the manifest carries the rule once and the roster separately — a
// participant's mandatory-ness is the join of the two, not a stored column.
type VaultParticipantView struct {
	SignerID              uuid.UUID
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

// ToVaultView projects a stored vault. An undecided vault has no decision time at
// all rather than a zero a client would have to tell apart from a real one.
func ToVaultView(value *vault.Vault) VaultView {
	projection := VaultView{
		VaultID:      value.VaultID.UUID(),
		State:        string(value.State),
		VaultHash:    value.VaultHash,
		Participants: newVaultParticipants(value.Manifest),
		AccessRule:   newVaultAccessRule(value.Manifest.AccessRule),
		ReceivedAt:   value.ReceivedAt,
		ExpiresAt:    value.ExpiresAt,
		DecidedAt:    time.Time{},
	}

	if value.DecidedAt.Valid {
		projection.DecidedAt = value.DecidedAt.Val
	}

	return projection
}

func newVaultParticipants(manifest artifacts.VaultManifest) []VaultParticipantView {
	required := make(map[uuid.UUID]struct{}, len(manifest.AccessRule.Required))
	for _, id := range manifest.AccessRule.Required {
		required[id] = struct{}{}
	}

	participants := make([]VaultParticipantView, len(manifest.Participants))
	for index, participant := range manifest.Participants {
		_, isRequired := required[participant.SignerID]

		participants[index] = VaultParticipantView{
			SignerID:              participant.SignerID,
			Required:              isRequired,
			IdentityFingerprint:   string(participant.IdentityKeyFingerprint),
			EncryptionFingerprint: string(participant.EncryptionKeyFingerprint),
		}
	}

	return participants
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

// ToVaultViews projects a page of vaults in storage order.
func ToVaultViews(values []*vault.Vault) []VaultView {
	projections := make([]VaultView, len(values))
	for index, value := range values {
		projections[index] = ToVaultView(value)
	}

	return projections
}
