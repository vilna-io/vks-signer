package encode_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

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

	page := []view.InvitationView{{Sequence: 1}, {Sequence: vault.MaxSequence + 1}}
	list, err := encode.ToInvitationList(page, nil, len(page))
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, list)

	item, err := encode.ToInvitation(view.InvitationView{Sequence: vault.MaxSequence})
	require.NoError(t, err)
	require.Equal(t, int64(vault.MaxSequence), item.Sequence)
}

// Absent values are left out, not written as zeros; required lists are
// written empty, never null; an expiry notice with no verified acceptance is
// written with an empty list.
func TestAnInvitationLeavesOutWhatDidNotHappen(t *testing.T) {
	t.Parallel()

	item, err := encode.ToInvitation(view.InvitationView{
		Kind: "vault", State: "pending", Sequence: 0,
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
	require.Contains(t, string(body), `"accounts_losing_signing":[]`)
	require.Contains(t, string(body), `"accepted_by":[]`)
}
