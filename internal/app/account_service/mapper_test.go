package account_service_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// The account a manager receives is the public shadow of its key material: the
// converged public key, which is public by definition, and the axes
// provisioning has filled. No share, no sealed material and no ciphertext is
// in the projection, and the page total rides in the envelope.
func TestToListAndCountRespProjectsThePublicShadowOnly(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountIDFromUUID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000e1"))
	vaultID := ids.VaultIDFromUUID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000c3"))
	created := time.Date(2026, time.September, 10, 12, 0, 0, 0, time.UTC)

	pager, err := (accountservice.Pagination{}).Build()
	require.NoError(t, err)

	resp := accountservice.NewRespMapper().ToListAndCountResp(
		[]*account.Account{{
			AccountID: accountID,
			VaultID:   vaultID,
			State:     account.StateProvisioning,
			KeyEpoch:  1,
			PublicKey: []byte("public"),
			CreatedAt: created,
			UpdatedAt: created,
		}},
		pager.ToPagerParams(),
		3,
	)

	require.Len(t, resp.Items, 1)
	require.Equal(t, accountID.UUID(), resp.Items[0].AccountID)
	require.Equal(t, vaultID.UUID(), resp.Items[0].VaultID)
	require.Equal(t, []byte("public"), resp.Items[0].PublicKey)
	require.Nil(t, resp.Items[0].Address, "an unprovisioned account has no address yet")
	require.Equal(t, int64(3), resp.Pager.Total)
	require.Equal(t, int64(1), resp.Pager.TotalPages)
}
