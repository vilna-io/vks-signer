package encode_test

import (
	"testing"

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

			invitations, err := encode.ToInvitationList(page, nil, len(page))
			require.ErrorIs(t, err, errorz.BackendFailure)
			require.Nil(t, invitations)

			response, err := encode.ToVaultResponse(view.VaultView{State: state})
			require.ErrorIs(t, err, errorz.BackendFailure)
			require.Nil(t, response)
		})
	}
}
