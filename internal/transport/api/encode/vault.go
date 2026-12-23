package encode

import (
	"github.com/gokern/null"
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

// ToVault renders one vault as the manager reads it: its first version, and
// where it stands now.
func ToVault(value view.VaultView) (oas.Vault, error) {
	state, err := ToVaultState(value.State)
	if err != nil {
		return oas.Vault{}, err
	}

	sequence, err := depth(value.Sequence)
	if err != nil {
		return oas.Vault{}, err
	}

	offers, err := removalOffers(value.RemovalOffers)
	if err != nil {
		return oas.Vault{}, err
	}

	return oas.Vault{
		VaultID:      value.VaultID,
		State:        state,
		VaultHash:    oas.Hash(value.VaultHash),
		Participants: vaultParticipants(value.Participants),
		AccessRule:   accessRule(value.AccessRule),
		ReceivedAt:   value.ReceivedAt,
		ExpiresAt:    value.ExpiresAt,
		DecidedAt:    optDateTime(value.DecidedAt),

		Sequence:              sequence,
		CurrentVaultHash:      optHash(value.CurrentVaultHash),
		OwnSeat:               value.OwnSeat,
		Membership:            value.Membership,
		ReplacementInProgress: value.ReplacementInProgress,
		VersionConflict:       value.VersionConflict,
		RestoredFromBackup:    value.RestoredFromBackup,
		RemovalRecord:         optRemovalRecord(value.RemovalRecord),
		RemovalOffers:         offers,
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
// participant's seat and required-ness, so this pass only widens it into the
// generated field names.
func vaultParticipants(values []view.VaultParticipantView) []oas.VaultParticipant {
	items := make([]oas.VaultParticipant, len(values))
	for index, value := range values {
		items[index] = vaultParticipant(value)
	}

	return items
}

func vaultParticipant(value view.VaultParticipantView) oas.VaultParticipant {
	return oas.VaultParticipant{
		SignerID:              value.SignerID,
		Seat:                  value.Seat,
		Required:              value.Required,
		IdentityFingerprint:   oas.Fingerprint(value.IdentityFingerprint),
		EncryptionFingerprint: oas.Fingerprint(value.EncryptionFingerprint),
	}
}

func accessRule(value view.VaultAccessRuleView) oas.AccessRule {
	return oas.AccessRule{
		RequiredSignerIds:   uuidsFrom(value.RequiredSignerIDs),
		AdditionalSignerIds: uuidsFrom(value.AdditionalSignerIDs),
		ThresholdK:          int64(value.ThresholdK),
	}
}

func optRemovalRecord(value null.Null[view.RemovalRecordView]) oas.OptRemovalRecord {
	record, ok := value.Get()
	if !ok {
		var none oas.OptRemovalRecord

		return none
	}

	return oas.NewOptRemovalRecord(oas.RemovalRecord{
		VaultHash: oas.Hash(record.VaultHash), RecordedAt: record.RecordedAt,
	})
}

func removalOffers(values []view.RemovalOfferView) ([]oas.RemovalOffer, error) {
	offers := make([]oas.RemovalOffer, len(values))

	for index, value := range values {
		sequence, err := depth(value.Sequence)
		if err != nil {
			return nil, err
		}

		offers[index] = oas.RemovalOffer{
			VaultHash:         oas.Hash(value.VaultHash),
			PreviousVaultHash: oas.Hash(value.PreviousVaultHash),
			Sequence:          sequence,
			ReceivedAt:        value.ReceivedAt,
			Seats:             invitationSeats(value.Seats),
		}
	}

	return offers, nil
}

// ToVaultResponse renders one vault.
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
