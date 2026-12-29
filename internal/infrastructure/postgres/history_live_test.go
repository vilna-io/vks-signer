package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// history is one history row of the account at the key epoch under the
// vault, its certificate standing in as bytes the repository does not read.
// The certificate hash is unique across accounts, so it is the account's own.
func history(
	vaultID ids.VaultID, accountID ids.AccountID, keyEpoch uint64, label string, at time.Time,
) transfer.History {
	return transfer.History{
		AccountID: accountID, KeyEpoch: keyEpoch, VaultID: vaultID, VaultHash: hashOf("version " + label),
		CertificateHash: hashOf("certificate " + accountID.String() + " " + label),
		File:            []byte("certificate file " + label), StoredAt: at,
	}
}

// A history row is stored once per account and key epoch: a second insert
// at the key stores nothing and leaves the first row as it was. The API
// process cannot read the table at all.
func TestTheHistoryKeepsOneCertificatePerAccountAndEpoch(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	repo := postgres.NewHistoryRepo(store.worker)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	put := func(h transfer.History) bool {
		var stored bool

		store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
			var err error
			stored, err = repo.Put(ctx, h)

			return err
		})

		return stored
	}

	first := history(accepted.VaultID, accountID, 0, "first", store.now)
	second := history(accepted.VaultID, accountID, 0, "second", store.now.Add(time.Minute))
	require.True(t, put(first))
	require.False(t, put(second), "a second certificate of the epoch is not stored")

	stored, found, err := repo.ByHash(t.Context(), accountID, first.CertificateHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, first, *stored)

	_, found, err = repo.ByHash(t.Context(), accountID, second.CertificateHash)
	require.NoError(t, err)
	require.False(t, found, "the second certificate of the epoch was stored")

	_, err = postgres.NewHistoryRepo(store.api).States(t.Context(), accountID)
	require.Error(t, err, "the API process reads no history")
}

// A history row is found by its account and certificate hash, and by
// nothing else: another account's lookup of the hash, and a hash no row
// holds, find none.
func TestTheHistoryIsFoundByItsCertificateHash(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	repo := postgres.NewHistoryRepo(store.worker)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	stored := []transfer.History{
		history(accepted.VaultID, accountID, 0, "first", store.now),
		history(accepted.VaultID, accountID, 1, "second", store.now),
	}
	for _, h := range stored {
		store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
			put, err := repo.Put(ctx, h)
			require.True(t, put)

			return err
		})
	}

	for _, h := range stored {
		found, ok, err := repo.ByHash(t.Context(), accountID, h.CertificateHash)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, h, *found)
	}

	_, ok, err := repo.ByHash(t.Context(), ids.AccountID(uuid.Must(uuid.NewV7())), stored[0].CertificateHash)
	require.NoError(t, err)
	require.False(t, ok, "another account found the history row")

	_, ok, err = repo.ByHash(t.Context(), accountID, hashOf("certificate unknown"))
	require.NoError(t, err)
	require.False(t, ok)
}

// The states of an account's history rows read back by key epoch ascending,
// whatever order they were stored in, each with its version and certificate;
// another account's rows are not read, and an account without rows reads
// none.
func TestTheHistoryStatesAreReadInKeyEpochOrder(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	repo := postgres.NewHistoryRepo(store.worker)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	other := ids.AccountID(uuid.Must(uuid.NewV7()))

	stored := []transfer.History{
		history(accepted.VaultID, accountID, 4, "fourth", store.now),
		history(accepted.VaultID, accountID, 0, "first", store.now),
		history(accepted.VaultID, accountID, 2, "second", store.now),
		history(accepted.VaultID, other, 1, "another account", store.now),
	}
	for _, h := range stored {
		store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
			put, err := repo.Put(ctx, h)
			require.True(t, put)

			return err
		})
	}

	states, err := repo.States(t.Context(), accountID)
	require.NoError(t, err)

	want := make([]transfer.HistoryState, 0, 3)
	for _, h := range []transfer.History{stored[1], stored[2], stored[0]} {
		want = append(want, transfer.HistoryState{
			KeyEpoch: h.KeyEpoch, VaultID: h.VaultID, VaultHash: h.VaultHash, CertificateHash: h.CertificateHash,
		})
	}
	require.Equal(t, want, states)

	states, err = repo.States(t.Context(), ids.AccountID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.Empty(t, states)
}
