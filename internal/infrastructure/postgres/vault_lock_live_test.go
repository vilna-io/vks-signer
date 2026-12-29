package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
// the second waits until the first ends. The test sees the wait in the
// database, as the second unit's backend blocked by the first's, and not
// as a count of waiters: on the shared database that count would include
// other tests' waiters.
func TestTwoUnitsTakingTheVaultRowLockSerialise(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)

	var firstBackend int32

	holder := store.secondWorker(t)
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		err := holder.Client(ctx).QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&firstBackend)
		if err != nil {
			return err
		}

		_, _, err = postgres.NewVaultRepo(holder).GetLockByVaultID(ctx, parent.VaultID)

		return err
	})

	secondBackend := make(chan int32, 1)
	waiting := unitResult(t, store.worker, func(ctx context.Context) error {
		var pid int32

		err := store.worker.Client(ctx).QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid)
		if err != nil {
			return err
		}

		secondBackend <- pid

		_, _, err = store.vaults.GetLockByVaultID(ctx, parent.VaultID)

		return err
	})

	var blocked int32

	select {
	case blocked = <-secondBackend:
	case err := <-waiting:
		require.Failf(t, "the second unit ended without being blocked by the first", "result: %v", err)
	case <-time.After(5 * time.Second):
		require.Fail(t, "the second unit never started")
	}

	requireBlockedBy(t, store.owner, blocked, firstBackend)

	select {
	case err := <-waiting:
		require.Failf(t, "the second unit took the vault row lock while the first held it", "result: %v", err)
	default:
	}

	release()
	require.NoError(t, <-held)
	require.NoError(t, <-waiting, "the second unit takes the lock once the first ends")
}

// requireBlockedBy waits until the backend waiter is blocked by the backend
// holder, read through conn, and fails the test when that does not happen. The
// polls run one at a time on the test's goroutine, so none outlives it.
func requireBlockedBy(t *testing.T, conn *pgx.Conn, waiter, holder int32) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		var blocked bool

		err := conn.QueryRow(t.Context(),
			`SELECT $2::int = ANY(pg_catalog.pg_blocking_pids($1::int))`, waiter, holder).Scan(&blocked)
		require.NoError(t, err)

		if blocked {
			return
		}

		if time.Now().After(deadline) {
			require.Fail(t, "the second unit's backend is not blocked by the first unit's")
		}

		time.Sleep(10 * time.Millisecond)
	}
}
