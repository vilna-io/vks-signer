package fakeaccount_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakeaccount"
)

func TestAccount(t *testing.T) {
	t.Parallel()

	t.Run("produces a valid provisioning account with the manifest's own projections", func(t *testing.T) {
		t.Parallel()

		row := fakeaccount.Account()

		require.NoError(t, row.Manifest.Validate(), "the factory produced a manifest the artifact refuses")
		require.Equal(t, account.StateProvisioning, row.State, "account.New adopts a manifest as provisioning")
		require.Equal(t, protocol.FamilyEVM, row.Family)
		require.Equal(t, protocol.AddressFormatEVM, row.AddressFormat)
		require.Equal(t, row.Manifest.Protocol.Suite, row.Suite)
		require.Equal(t, int64(0), row.KeyEpoch)
		// The stored hash is the BARE digest half; the artifact's own Hash
		// carries the sha256: prefix (the ManifestHash seam).
		require.True(t, strings.HasPrefix(account.PrefixedHash(row.AccountManifestHash), "sha256:"))
		require.Equal(t,
			strings.TrimPrefix(row.Manifest.Hash(), "sha256:"), row.AccountManifestHash,
			"the row's hash is the manifest's own identity, not a second opinion")
		require.Nil(t, row.PublicKey, "a provisioning account carries no projection yet")
		require.False(t, row.Address.Valid, "a provisioning account carries no address yet")
	})

	t.Run("produces unique accounts", func(t *testing.T) {
		t.Parallel()

		first, second := fakeaccount.Account(), fakeaccount.Account()

		require.NotEqual(t, first.AccountID, second.AccountID)
		require.NotEqual(t, first.AccountManifestHash, second.AccountManifestHash,
			"two manifests with different content hashed alike")
	})
}
