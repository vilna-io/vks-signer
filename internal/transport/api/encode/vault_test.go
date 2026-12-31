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
	require.Equal(t, oas.VaultState("accepted"), item.State)
}

// A vault this node is still joining is never written as a vault: the whole
// page is refused rather than show a vault the managers have no part in yet.
func TestAJoiningVaultIsRefused(t *testing.T) {
	t.Parallel()

	_, err := encode.ToVaultState(string(vault.StateJoining))
	require.ErrorIs(t, err, errorz.BackendFailure)

	page := []view.VaultView{{State: string(vault.StateInvited)}, {State: string(vault.StateJoining)}}

	list, err := encode.ToVaultList(page, nil, len(page))
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, list)

	response, err := encode.ToVaultResponse(view.VaultView{State: string(vault.StateJoining)})
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, response)
}

// The contract's states and vocabularies are open strings: a value it does not
// list is written as it is, for a client to show as unknown, rather than
// refuse the page it stands on.
func TestAnUnknownStateDecodes(t *testing.T) {
	t.Parallel()

	item, err := encode.ToVault(view.VaultView{State: "archived"})
	require.NoError(t, err)
	require.Equal(t, oas.VaultState("archived"), item.State)

	account := encode.ToAccount(view.AccountView{
		State: "frozen", ChainFamily: "cosmos", AddressFormat: "bech32",
	})
	require.Equal(t, oas.AccountState("frozen"), account.State)
	require.Equal(t, oas.ChainFamily("cosmos"), account.ChainFamily)
	require.Equal(t, oas.AddressFormat("bech32"), account.AddressFormat)

	body, err := account.MarshalJSON()
	require.NoError(t, err)
	require.Contains(t, string(body), `"state":"frozen"`)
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
	require.Contains(t, string(body), `"accounts_at_risk":[]`, "one invitation lists its accounts, none here")
	require.Contains(t, string(body), `"accounts_at_risk_count":0`)
	require.Contains(t, string(body), `"accounts_at_risk_hash":"`+emptyAtRiskHash+`"`)
	require.Contains(t, string(body), `"accepted_by":[]`)
}

// emptyAtRiskHash is the hash of the empty at-risk list.
const emptyAtRiskHash = "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b"

// One invitation shows the accounts at risk: their ids beside their count and
// the hash of the at-risk list; a line of the list carries the count and the
// hash alone, so a page's size does not grow with a vault's accounts. A count
// past the most the contract counts, and a hash of another shape, are
// refused.
func TestAnInvitationShowsTheAccountsAtRisk(t *testing.T) {
	t.Parallel()

	atRisk := []uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	hash := "sha256:" + strings.Repeat("5e", 32)
	value := view.InvitationView{
		Kind: "replacement", State: "pending", Sequence: 1, AccountsAtRisk: atRisk,
		AccountsAtRiskHash: hash,
	}

	one, err := encode.ToInvitationResponse(value)
	require.NoError(t, err)
	require.Equal(t, atRisk, one.Item.AccountsAtRisk)
	require.Equal(t, int64(2), one.Item.AccountsAtRiskCount)
	require.Equal(t, oas.Hash(hash), one.Item.AccountsAtRiskHash)

	body, err := one.Item.MarshalJSON()
	require.NoError(t, err)
	require.Contains(t, string(body), `"accounts_at_risk":["`+atRisk[0].String()+`","`+atRisk[1].String()+`"]`)
	require.Contains(t, string(body), `"accounts_at_risk_count":2`)

	items := []view.InvitationView{value, value}
	pager, err := (vaultservice.Pagination{}).Build()
	require.NoError(t, err)

	page, err := encode.ToInvitationList(items, pager.ToPagerParams(), len(items))
	require.NoError(t, err)
	require.Len(t, page.Items, len(items))

	for _, line := range page.Items {
		lineBody, marshalErr := line.MarshalJSON()
		require.NoError(t, marshalErr)
		require.NotContains(t, string(lineBody), `"accounts_at_risk":`, "a line of the list carries no ids")
		require.Contains(t, string(lineBody), `"accounts_at_risk_count":2`)
		require.Contains(t, string(lineBody), `"accounts_at_risk_hash":"`+hash+`"`)
	}

	for name, refused := range map[string]view.InvitationView{
		"more at risk than a signer holds": withAtRisk(value, make([]uuid.UUID, settings.MaxMaxAccounts+1)),
		"no hash":                          withHash(value, ""),
		"a hash of another shape":          withHash(value, "sha256:"+strings.Repeat("5E", 32)),
	} {
		_, err = encode.ToInvitation(refused)
		require.ErrorIs(t, err, errorz.BackendFailure, name)

		_, err = encode.ToInvitationList([]view.InvitationView{refused}, nil, 1)
		require.ErrorIs(t, err, errorz.BackendFailure, name)
	}
}

func withAtRisk(value view.InvitationView, ids []uuid.UUID) view.InvitationView {
	value.AccountsAtRisk = ids

	return value
}

func withHash(value view.InvitationView, hash string) view.InvitationView {
	value.AccountsAtRiskHash = hash

	return value
}
