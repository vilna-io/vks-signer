package backuptest

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// StoreSwitch writes into database, as its owner, what self holds after its
// account moved from previous to next: next's epoch, its share of next
// sealed and active, next's certificate with self's acceptance, previous's
// epoch and material retired, the account row rewritten to next (key epoch,
// manifest, manifest hash, active certificate, key, address), the acceptance
// row raised to next and both certificates in the history. Test support
// only.
//
// self holds previous as StoreNode leaves it, and next continues it at a
// higher key epoch (Recertified). The statements run in one transaction in
// the order the schema's constraints fix: the epoch row first, for the
// certificate row's key; the previous epoch and material retired before the
// new ones are active, for the one active epoch and share per account; the
// certificate row before the account row names it.
func StoreSwitch(t *testing.T, database *pgtest.Database, self Party, previous, next *Account) {
	t.Helper()

	require.Equal(t, previous.ID, next.ID, "a switch keeps its account")
	require.Greater(t, next.Manifest.KeyEpoch, previous.Manifest.KeyEpoch, "a switch moves to a higher key epoch")

	instant := now()
	pool := database.Pool(t, pgtest.Owner, storeConnections)
	defer pool.Close()

	handle := postgres.NewHandle(pool)
	material := sealedMaterial(t, self, next, instant)
	certificate := storedCertificate(t, self, next, instant)
	nextEpoch, previousEpoch := int64(next.Manifest.KeyEpoch), int64(previous.Manifest.KeyEpoch)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		client := handle.TxClient(ctx)

		var vaultUUID uuid.UUID
		require.NoError(t, client.QueryRow(ctx, `SELECT vault_id FROM accounts WHERE account_id = $1`,
			previous.ID.UUID()).Scan(&vaultUUID))

		vaultID := ids.VaultID(vaultUUID)

		row, err := account.NewAccount(vaultID, next.Manifest, instant)
		require.NoError(t, err)

		exec := func(sql string, args ...any) {
			tag, execErr := client.Exec(ctx, sql, args...)
			require.NoError(t, execErr)
			require.Equal(t, int64(1), tag.RowsAffected(), "the statement changed no row: %s", sql)
		}

		exec(`INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, $2, 'self_tested', $3, $3)`, next.ID.UUID(), nextEpoch, instant)
		exec(`UPDATE account_epochs SET state = 'retired', updated_at = $3
			WHERE account_id = $1 AND key_epoch = $2 AND state = 'active'`, previous.ID.UUID(), previousEpoch, instant)
		exec(`UPDATE key_material SET state = 'retired', updated_at = $3
			WHERE account_id = $1 AND key_epoch = $2 AND state = 'active'`, previous.ID.UUID(), previousEpoch, instant)
		exec(`UPDATE account_epochs SET state = 'active', updated_at = $3
			WHERE account_id = $1 AND key_epoch = $2`, next.ID.UUID(), nextEpoch, instant)

		require.NoError(t, material.Activate(instant))

		inserted, insertErr := postgres.NewMaterialRepo(handle).Insert(ctx, material)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		inserted, insertErr = postgres.NewCertificateRepo(handle).Insert(ctx, certificate)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		exec(`UPDATE accounts SET key_epoch = $2, manifest_canonical = $3, account_manifest_hash = $4,
				active_certificate_hash = $5, public_key = $6, address = $7, updated_at = $8
			WHERE account_id = $1 AND state = 'active'`,
			next.ID.UUID(), nextEpoch, next.Manifest.Canonical(), row.AccountManifestHash,
			next.Certificate.Hash(), next.Certificate.PublicKey, next.Certificate.Address, instant)

		raised, raiseErr := postgres.NewAcceptanceRepo(handle).Raise(ctx, account.Acceptance{
			AccountID: next.ID, VaultID: vaultID, KeyEpoch: next.Manifest.KeyEpoch,
			CertificateHash: certificate.CertificateHash, Bytes: certificate.AcceptanceBytes,
			Hash: certificate.AcceptanceHash, AcceptedAt: instant,
		})
		require.NoError(t, raiseErr)
		require.True(t, raised, "the acceptance row was not raised")

		storeHistory(ctx, t, handle, vaultID, instant, previous, next)

		return nil
	}))
}

// storeHistory stores the final certificates of certified in the account's
// history, in its unit.
func storeHistory(
	ctx context.Context, t *testing.T, handle postgres.Handle, vaultID ids.VaultID, instant time.Time,
	certified ...*Account,
) {
	t.Helper()

	histories := postgres.NewHistoryRepo(handle)

	for _, held := range certified {
		put, err := histories.Put(ctx, transfer.History{
			AccountID: held.ID, KeyEpoch: held.Manifest.KeyEpoch, VaultID: vaultID,
			VaultHash: held.Certificate.VaultHash, CertificateHash: held.Certificate.Hash(),
			File: held.Certificate.EncodeFile(), StoredAt: instant,
		})
		require.NoError(t, err)
		require.True(t, put, "the history already holds key epoch %d", held.Manifest.KeyEpoch)
	}
}
