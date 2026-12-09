package encode

import (
	"github.com/gokern/paging"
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

// ToVaultResponse renders one vault; an invitation is the same resource.
func ToVaultResponse(value view.VaultView) *oas.VaultResponse {
	return &oas.VaultResponse{Item: ToVault(value)}
}

// ToVaultList renders one page of vaults with the resolved page it came from.
func ToVaultList(items []view.VaultView, pager paging.PagerParams, total int) *oas.ListVaultsResponse {
	return &oas.ListVaultsResponse{Items: ToVaults(items), Pager: ToPager(pager, total)}
}

// ToInvitationList renders one page of invitations, which are vaults in the
// invited state, with the resolved page it came from.
func ToInvitationList(items []view.VaultView, pager paging.PagerParams, total int) *oas.ListInvitationsResponse {
	return &oas.ListInvitationsResponse{Items: ToVaults(items), Pager: ToPager(pager, total)}
}
