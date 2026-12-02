package fake_vault_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fake_vault"
)

func TestVault(t *testing.T) {
	t.Parallel()

	t.Run("produces a valid invited vault over a consistent manifest", func(t *testing.T) {
		t.Parallel()

		row := fake_vault.Vault()

		require.NoError(t, row.Manifest.Validate(), "the factory produced a manifest the artifact refuses")
		require.Equal(t, vault.StateInvited, row.State, "vault.New adopts a manifest as an invitation")
		require.Equal(t, row.Manifest.Hash(), row.VaultHash,
			"the row's hash is the manifest's own identity, not a second opinion")
		require.Equal(t, row.Manifest.VaultID, row.VaultID.UUID())
		require.False(t, row.ReceivedAt.After(time.Now()), "the vault was received in the future")
		require.Equal(t, row.Manifest.ExpiresAtUnixMs, row.ExpiresAt.UnixMilli(),
			"the row's expiry is not the window the manifest itself committed")
	})

	t.Run("produces unique vaults", func(t *testing.T) {
		t.Parallel()

		first, second := fake_vault.Vault(), fake_vault.Vault()

		require.NotEqual(t, first.VaultID, second.VaultID)
		require.NotEqual(t, first.VaultHash, second.VaultHash,
			"two manifests with different content hashed alike")
	})
}

func TestManifest(t *testing.T) {
	t.Parallel()

	t.Run("carries the demo access structure over distinct participants", func(t *testing.T) {
		t.Parallel()

		manifest := fake_vault.Manifest()

		require.NoError(t, manifest.Validate())
		require.Len(t, manifest.Participants, 3)
		require.Len(t, manifest.AccessRule.Required, 1)
		require.Equal(t, 1, manifest.AccessRule.Threshold)
		require.LessOrEqual(t, manifest.CreatedAtUnixMs, time.Now().UnixMilli())
		require.Greater(t, manifest.ExpiresAtUnixMs, time.Now().UnixMilli(),
			"a factory manifest must not be born expired")
	})
}
