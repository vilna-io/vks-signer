package encode_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// A vault this node joined through a later version is shown as accepted.
func TestAJoinedVaultIsShownAsAccepted(t *testing.T) {
	t.Parallel()

	item, err := encode.ToVault(view.VaultView{State: string(vault.StateJoined)})

	require.NoError(t, err)
	require.Equal(t, oas.VaultStateAccepted, item.State)
}

// A vault this node is still joining, or a state the domain does not declare,
// is never written as a vault: the whole page is refused rather than carry a
// value outside the contract.
func TestAVaultTheContractDoesNotShowIsRefused(t *testing.T) {
	t.Parallel()

	for _, state := range []string{string(vault.StateJoining), "bogus"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()

			_, err := encode.ToVaultState(state)
			require.ErrorIs(t, err, errorz.BackendFailure)

			page := []view.VaultView{{State: string(vault.StateInvited)}, {State: state}}

			list, err := encode.ToVaultList(page, nil, len(page))
			require.ErrorIs(t, err, errorz.BackendFailure)
			require.Nil(t, list)

			response, err := encode.ToVaultResponse(view.VaultView{State: state})
			require.ErrorIs(t, err, errorz.BackendFailure)
			require.Nil(t, response)
		})
	}
}

// A depth the node could never store is refused rather than written, for a
// vault, its removal offers and an invitation alike.
func TestADepthPastTheDeepestStoredVersionIsRefused(t *testing.T) {
	t.Parallel()

	_, err := encode.ToVault(view.VaultView{State: string(vault.StateAccepted), Sequence: vault.MaxSequence + 1})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = encode.ToVault(view.VaultView{
		State: string(vault.StateAccepted), RemovalOffers: []view.RemovalOfferView{{Sequence: vault.MaxSequence + 1}},
	})
	require.ErrorIs(t, err, errorz.BackendFailure)

	page := []view.InvitationView{
		{Sequence: 1, AccountsAtRiskHash: emptyAtRiskHash},
		{Sequence: vault.MaxSequence + 1, AccountsAtRiskHash: emptyAtRiskHash},
	}
	list, err := encode.ToInvitationList(page, nil, len(page))
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, list)

	item, err := encode.ToInvitation(view.InvitationView{
		Sequence: vault.MaxSequence, AccountsAtRiskHash: emptyAtRiskHash,
	})
	require.NoError(t, err)
	require.Equal(t, int64(vault.MaxSequence), item.Sequence)
}

// Absent values are left out, not written as zeros; required lists are
// written empty, never null; an expiry notice with no verified acceptance is
// written with an empty list.
func TestAnInvitationLeavesOutWhatDidNotHappen(t *testing.T) {
	t.Parallel()

	item, err := encode.ToInvitation(view.InvitationView{
		Kind: "vault", State: "pending", Sequence: 0, AccountsAtRiskHash: emptyAtRiskHash,
		ExpiryNotice: null.From(view.ExpiryNoticeView{ReceivedAt: time.Unix(10, 0).UTC(), AcceptedBy: nil}),
	})
	require.NoError(t, err)

	require.False(t, item.PreviousVaultHash.Set)
	require.False(t, item.Decision.Set)
	require.False(t, item.DecidedAt.Set)
	require.False(t, item.RevokedAt.Set)
	require.False(t, item.RevocableFrom.Set)
	require.True(t, item.ExpiryNotice.Set)
	require.NotNil(t, item.ExpiryNotice.Value.AcceptedBy)

	body, err := item.MarshalJSON()
	require.NoError(t, err)
	require.Contains(t, string(body), `"removed_participants":[]`)
	require.Contains(t, string(body), `"warnings":[]`)
	require.Contains(t, string(body), `"accounts_losing_signing":[]`, "one invitation lists its accounts, none here")
	require.Contains(t, string(body), `"accounts_losing_signing_count":0`)
	require.Contains(t, string(body), `"accounts_losing_restorability":[]`)
	require.Contains(t, string(body), `"accounts_losing_restorability_count":0`)
	require.Contains(t, string(body), `"accounts_at_risk_hash":"`+emptyAtRiskHash+`"`)
	require.Contains(t, string(body), `"accepted_by":[]`)
}

// emptyAtRiskHash is the hash of the empty at-risk list.
const emptyAtRiskHash = "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b"

// One invitation carries the ids of the accounts that would lose signing and
// of those that would lose restorability, with their counts and the hash of
// the at-risk list; a line of the list carries the counts and the hash
// alone, so a page's size does not grow with a vault's accounts. A count past
// the most the contract counts, and a hash of another shape, are refused.
func TestTheListCarriesTheCountsOfAccountsAtRiskAndOneInvitationTheirIDs(t *testing.T) {
	t.Parallel()

	signing := []uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	restorability := []uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	hash := "sha256:" + strings.Repeat("5e", 32)
	value := view.InvitationView{
		Kind: "replacement", State: "pending", Sequence: 1, AccountsLosingSigning: signing,
		AccountsLosingRestorability: restorability, AccountsAtRiskHash: hash,
	}

	one, err := encode.ToInvitationResponse(value)
	require.NoError(t, err)
	require.Equal(t, signing, one.Item.AccountsLosingSigning)
	require.Equal(t, int64(2), one.Item.AccountsLosingSigningCount)
	require.Equal(t, restorability, one.Item.AccountsLosingRestorability)
	require.Equal(t, int64(3), one.Item.AccountsLosingRestorabilityCount)
	require.Equal(t, oas.Hash(hash), one.Item.AccountsAtRiskHash)

	items := []view.InvitationView{value, value}
	pager, err := (vaultservice.Pagination{}).Build()
	require.NoError(t, err)

	page, err := encode.ToInvitationList(items, pager.ToPagerParams(), len(items))
	require.NoError(t, err)
	require.Len(t, page.Items, len(items))

	for _, line := range page.Items {
		body, marshalErr := line.MarshalJSON()
		require.NoError(t, marshalErr)
		require.NotContains(t, string(body), `"accounts_losing_signing":`, "a line of the list carries no ids")
		require.NotContains(t, string(body), `"accounts_losing_restorability":`, "a line of the list carries no ids")
		require.Contains(t, string(body), `"accounts_losing_signing_count":2`)
		require.Contains(t, string(body), `"accounts_losing_restorability_count":3`)
		require.Contains(t, string(body), `"accounts_at_risk_hash":"`+hash+`"`)
	}

	for name, refused := range map[string]view.InvitationView{
		"too many losing signing":       withSigning(value, make([]uuid.UUID, settings.MaxMaxAccounts+1)),
		"too many losing restorability": withRestorability(value, make([]uuid.UUID, settings.MaxMaxAccounts+1)),
		"no hash":                       withHash(value, ""),
		"a hash of another shape":       withHash(value, "sha256:"+strings.Repeat("5E", 32)),
	} {
		_, err = encode.ToInvitation(refused)
		require.ErrorIs(t, err, errorz.BackendFailure, name)

		_, err = encode.ToInvitationList([]view.InvitationView{refused}, nil, 1)
		require.ErrorIs(t, err, errorz.BackendFailure, name)
	}
}

func withSigning(value view.InvitationView, ids []uuid.UUID) view.InvitationView {
	value.AccountsLosingSigning = ids

	return value
}

func withRestorability(value view.InvitationView, ids []uuid.UUID) view.InvitationView {
	value.AccountsLosingRestorability = ids

	return value
}

func withHash(value view.InvitationView, hash string) view.InvitationView {
	value.AccountsAtRiskHash = hash

	return value
}
