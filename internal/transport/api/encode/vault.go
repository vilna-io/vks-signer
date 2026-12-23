package encode

import (
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// ToVaultState is the state the contract shows for a vault in this domain
// state. The first-version states are shown as they are. A vault this node
// joined through a later version is shown as accepted: the managers accepted
// the version that made it a participant. A vault it is still joining is not
// a vault the contract shows, and neither is a state the domain does not
// declare; both are refused, so no value outside the contract is ever
// written.
func ToVaultState(state string) (oas.VaultState, error) {
	switch vault.State(state) {
	case vault.StateInvited:
		return oas.VaultStateInvited, nil
	case vault.StateAccepted, vault.StateJoined:
		return oas.VaultStateAccepted, nil
	case vault.StateRejected:
		return oas.VaultStateRejected, nil
	case vault.StateExpired:
		return oas.VaultStateExpired, nil
	case vault.StateJoining:
		return "", werr.Wrapf(errorz.BackendFailure, "a joining vault is not shown as a vault")
	default:
		return "", werr.Wrapf(errorz.BackendFailure, "vault state %q is not one the contract shows", state)
	}
}

// ToVault renders one vault as the manager reads it.
func ToVault(value view.VaultView) (oas.Vault, error) {
	state, err := ToVaultState(value.State)
	if err != nil {
		return oas.Vault{}, err
	}

	return oas.Vault{
		VaultID:      value.VaultID,
		State:        state,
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
	}, nil
}

// ToVaults renders a page of vaults in storage order, and fails rather than
// publish a partial page when one vault cannot be shown.
func ToVaults(values []view.VaultView) ([]oas.Vault, error) {
	items := make([]oas.Vault, len(values))

	for index, value := range values {
		item, err := ToVault(value)
		if err != nil {
			return nil, err
		}

		items[index] = item
	}

	return items, nil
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
func ToVaultResponse(value view.VaultView) (*oas.VaultResponse, error) {
	item, err := ToVault(value)
	if err != nil {
		return nil, err
	}

	return &oas.VaultResponse{Item: item}, nil
}

// ToVaultList renders one page of vaults with the resolved page it came from.
func ToVaultList(items []view.VaultView, pager paging.PagerParams, total int) (*oas.ListVaultsResponse, error) {
	rendered, err := ToVaults(items)
	if err != nil {
		return nil, err
	}

	return &oas.ListVaultsResponse{Items: rendered, Pager: ToPager(pager, total)}, nil
}

// ToInvitationList renders one page of invitations, which are vaults in the
// invited state, with the resolved page it came from.
func ToInvitationList(
	items []view.VaultView,
	pager paging.PagerParams,
	total int,
) (*oas.ListInvitationsResponse, error) {
	rendered, err := ToVaults(items)
	if err != nil {
		return nil, err
	}

	return &oas.ListInvitationsResponse{Items: rendered, Pager: ToPager(pager, total)}, nil
}
