package encode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToVault renders one vault as the manager reads it.
func ToVault(value view.VaultView) oas.Vault {
	return oas.Vault{
		VaultID:      value.VaultID,
		State:        oas.VaultState(value.State),
		VaultHash:    oas.Hash(value.VaultHash),
		Participants: vaultParticipants(value.Participants),
		AccessRule: oas.AccessRule{
			RequiredSignerIds:   uuidsFrom(value.AccessRule.RequiredSignerIDs),
			AdditionalSignerIds: uuidsFrom(value.AccessRule.AdditionalSignerIDs),
			ThresholdK:          int64(value.AccessRule.ThresholdK),
		},
		ReceivedAt: value.ReceivedAt,
		ExpiresAt:  value.ExpiresAt,
		DecidedAt:  optDateTime(value.DecidedAt),
	}
}

// ToVaults renders a page of vaults in storage order.
func ToVaults(values []view.VaultView) []oas.Vault {
	items := make([]oas.Vault, len(values))
	for index, value := range values {
		items[index] = ToVault(value)
	}

	return items
}

// vaultParticipants renders the roster. The view has already derived each
// participant's required-ness from the rule, so this pass only widens it into
// the generated field names.
func vaultParticipants(values []view.VaultParticipantView) []oas.VaultParticipant {
	items := make([]oas.VaultParticipant, len(values))
	for index, value := range values {
		items[index] = oas.VaultParticipant{
			SignerID:              value.SignerID,
			Required:              value.Required,
			IdentityFingerprint:   oas.Fingerprint(value.IdentityFingerprint),
			EncryptionFingerprint: oas.Fingerprint(value.EncryptionFingerprint),
		}
	}

	return items
}
