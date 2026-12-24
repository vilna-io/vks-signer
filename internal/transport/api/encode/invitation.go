package encode

import (
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// ToInvitation renders one invitation as the manager reads it on its own:
// with the ids of the accounts that would lose signing and of those that
// would lose restorability beside their counts, and the hash of that at-risk
// list, which accepting it confirms. Kind, state, decision and warning kind
// are open strings in the contract and are written as the view spells them;
// a depth the domain could never store, more accounts than the contract
// counts, or an at-risk hash of another shape is refused, so no value outside
// the contract's bounds is ever written.
func ToInvitation(value view.InvitationView) (oas.Invitation, error) {
	item, err := toListedInvitation(value)
	if err != nil {
		return oas.Invitation{}, err
	}

	item.AccountsLosingSigning = make([]uuid.UUID, len(value.AccountsLosingSigning))
	copy(item.AccountsLosingSigning, value.AccountsLosingSigning)

	item.AccountsLosingRestorability = make([]uuid.UUID, len(value.AccountsLosingRestorability))
	copy(item.AccountsLosingRestorability, value.AccountsLosingRestorability)

	return item, nil
}

// toListedInvitation renders one invitation as a line of the managers' list:
// the counts of the accounts at risk and the at-risk hash, not their ids, so
// a page's size does not grow with a vault's accounts.
func toListedInvitation(value view.InvitationView) (oas.Invitation, error) {
	sequence, err := depth(value.Sequence)
	if err != nil {
		return oas.Invitation{}, err
	}

	losingSigning, err := accountCount(len(value.AccountsLosingSigning))
	if err != nil {
		return oas.Invitation{}, err
	}

	losingRestorability, err := accountCount(len(value.AccountsLosingRestorability))
	if err != nil {
		return oas.Invitation{}, err
	}

	if !vault.WellFormedAtRiskHash(value.AccountsAtRiskHash) {
		return oas.Invitation{}, werr.Wrapf(errorz.BackendFailure, "the at-risk hash is not of the contract's shape")
	}

	return oas.Invitation{
		InvitationID:                     value.InvitationID,
		Kind:                             value.Kind,
		VaultID:                          value.VaultID,
		Sequence:                         sequence,
		VaultHash:                        oas.Hash(value.VaultHash),
		PreviousVaultHash:                optHash(value.PreviousVaultHash),
		State:                            oas.InvitationState(value.State),
		Seats:                            invitationSeats(value.Seats),
		RemovedParticipants:              uuidsFrom(value.RemovedParticipants),
		Warnings:                         invitationWarnings(value.Warnings),
		AccountsLosingSigningCount:       losingSigning,
		AccountsLosingSigning:            nil,
		AccountsLosingRestorabilityCount: losingRestorability,
		AccountsLosingRestorability:      nil,
		AccountsAtRiskHash:               oas.Hash(value.AccountsAtRiskHash),
		AccessRule:                       accessRule(value.AccessRule),
		ReceivedAt:                       value.ReceivedAt,
		ExpiresAt:                        value.ExpiresAt,
		Decision:                         optString(value.Decision),
		DecidedAt:                        optDateTimeNull(value.DecidedAt),
		RevokedAt:                        optDateTimeNull(value.RevokedAt),
		ExpiryNotice:                     optExpiryNotice(value.ExpiryNotice),
		RevocableFrom:                    optDateTimeNull(value.RevocableFrom),
	}, nil
}

// ToInvitationResponse renders one invitation.
func ToInvitationResponse(value view.InvitationView) (*oas.InvitationResponse, error) {
	item, err := ToInvitation(value)
	if err != nil {
		return nil, err
	}

	return &oas.InvitationResponse{Item: item}, nil
}

// ToInvitationList renders one page of invitations of both kinds with the
// resolved page it came from, each as a line of the list, and fails rather
// than publish a partial page when one invitation cannot be shown.
func ToInvitationList(
	items []view.InvitationView,
	pager paging.PagerParams,
	total int,
) (*oas.ListInvitationsResponse, error) {
	rendered := make([]oas.Invitation, len(items))

	for index, item := range items {
		invitation, err := toListedInvitation(item)
		if err != nil {
			return nil, err
		}

		rendered[index] = invitation
	}

	return &oas.ListInvitationsResponse{Items: rendered, Pager: ToPager(pager, total)}, nil
}

func invitationSeats(values []view.InvitationSeatView) []oas.InvitationSeat {
	seats := make([]oas.InvitationSeat, len(values))

	for index, value := range values {
		var previousHolder oas.OptVaultParticipant
		if previous, ok := value.PreviousHolder.Get(); ok {
			previousHolder = oas.NewOptVaultParticipant(vaultParticipant(previous))
		}

		seats[index] = oas.InvitationSeat{
			Seat:           value.Seat,
			Required:       value.Required,
			Holder:         vaultParticipant(value.Holder),
			PreviousHolder: previousHolder,
		}
	}

	return seats
}

func invitationWarnings(values []view.InvitationWarningView) []oas.InvitationWarning {
	warnings := make([]oas.InvitationWarning, len(values))
	for index, value := range values {
		warnings[index] = oas.InvitationWarning{Kind: value.Kind, SignerID: value.SignerID}
	}

	return warnings
}

func optExpiryNotice(value null.Null[view.ExpiryNoticeView]) oas.OptExpiryNotice {
	notice, ok := value.Get()
	if !ok {
		var none oas.OptExpiryNotice

		return none
	}

	accepted := uuidsFrom(notice.AcceptedBy)
	if accepted == nil {
		accepted = []uuid.UUID{}
	}

	return oas.NewOptExpiryNotice(oas.ExpiryNotice{ReceivedAt: notice.ReceivedAt, AcceptedBy: accepted})
}

func optDateTimeNull(value null.Null[time.Time]) oas.OptDateTime {
	if !value.Valid {
		return oas.OptDateTime{Value: time.Time{}, Set: false}
	}

	return oas.NewOptDateTime(value.Val)
}

// accountCount is a count of accounts as the contract writes it, refused past
// the most it counts: as many as a signer may hold.
func accountCount(count int) (int64, error) {
	if count > settings.MaxMaxAccounts {
		return 0, werr.Wrapf(errorz.BackendFailure, "%d accounts are more than the contract counts", count)
	}

	return int64(count), nil
}

// depth is a version's depth as the contract writes it, refused past the
// deepest version the node stores.
func depth(value uint64) (int64, error) {
	if value > vault.MaxSequence {
		return 0, werr.Wrapf(errorz.BackendFailure, "version depth %d is deeper than any the node stores", value)
	}

	return int64(value), nil
}
