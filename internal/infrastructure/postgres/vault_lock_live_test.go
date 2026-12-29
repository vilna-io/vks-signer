package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The vault row lock serialises the units of one vault, and only them: an
// account inserted into the vault while another unit holds the lock does not
// wait for that unit. Key generation inserts its account under the settings
// row lock without taking the vault row, and a unit that takes the vault row
// and then the settings row would otherwise wait on it in a cycle.
func TestAnAccountInsertDoesNotWaitOnTheVaultRowLock(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)

	holder := store.secondWorker(t)
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(holder).GetLockByVaultID(ctx, parent.VaultID)

		return err
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	value, epoch := repositoryTestAccount(parent)

	created := false

	require.NoError(t, store.workerUnit.Do(ctx, func(ctx context.Context) error {
		var err error
		created, _, err = postgres.NewAccountRepo(store.worker).Create(ctx, value, epoch)

		return err
	}), "the insert does not wait for the unit holding the vault row")
	require.True(t, created)

	release()
	require.NoError(t, <-held)
}

// Two units that take one vault's row lock still run one after the other:
// the second waits until the first ends.
func TestTwoUnitsTakingTheVaultRowLockSerialise(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)

	holder := store.secondWorker(t)
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(holder).GetLockByVaultID(ctx, parent.VaultID)

		return err
	})

	waiting := unitResult(t, store.worker, func(ctx context.Context) error {
		_, _, err := store.vaults.GetLockByVaultID(ctx, parent.VaultID)

		return err
	})

	select {
	case err := <-waiting:
		require.Failf(t, "the second unit took the vault row lock while the first held it", "result: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	release()
	require.NoError(t, <-held)
	require.NoError(t, <-waiting, "the second unit takes the lock once the first ends")
}
