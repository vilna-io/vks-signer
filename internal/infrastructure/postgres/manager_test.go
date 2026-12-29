package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

const idleTransactionStatus = byte('I')

// A panic in the unit's callback must leave no transaction open: the next unit
// on the same connection starts clean, and the panic still reaches the caller.
func TestDo_RollsBackWhenTheCallbackPanics(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.PanicsWithValue(t, "callback failed", func() {
		_ = manager.Do(t.Context(), func(context.Context) error { panic("callback failed") })
	})

	require.Equal(t, idleTransactionStatus, testDB.owner.PgConn().TxStatus())
	require.NoError(t, manager.Do(t.Context(), func(context.Context) error { return nil }))
}

// The same holds for the read-only unit.
func TestDoConsistentRead_RollsBackWhenTheCallbackPanics(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.PanicsWithValue(t, "callback failed", func() {
		_ = manager.DoConsistentRead(t.Context(), func(context.Context) error { panic("callback failed") })
	})

	require.Equal(t, idleTransactionStatus, testDB.owner.PgConn().TxStatus())
}

// A request cancelled inside the unit still rolls the unit back, and the
// caller still receives a storage failure that carries both the callback's own
// error and the cancellation: the cancelled context is not the context the
// rollback runs under.
func TestDo_RollsBackAfterTheRequestIsCancelled(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))
	failure := errors.New("callback failed")
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	err := manager.Do(ctx, func(context.Context) error {
		cancel()

		return failure
	})

	require.ErrorIs(t, err, failure)
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, testDB.owner.IsClosed())
	require.Equal(t, idleTransactionStatus, testDB.owner.PgConn().TxStatus())
	require.NoError(t, manager.Do(t.Context(), func(context.Context) error { return nil }))
}

// Two reads in one consistent-read unit see one snapshot: a row committed by
// another session between them is in neither, and is in the next unit.
func TestDoConsistentRead_SelectsBothReadsInOneSnapshot(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	other := testDB.clone.Conn(t, pgtest.Owner)

	var first, second int64

	require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var countErr error
		first, countErr = repo.CountUsers(ctx)
		require.NoError(t, countErr)

		now := time.Now().UTC().Truncate(time.Microsecond)
		_, insertErr := other.Exec(
			t.Context(),
			`INSERT INTO auth_users(user_id,login,role,state,password_phc,credentials_version,created_at,updated_at) VALUES($1,'late','operator','active','phc',1,$2,$2)`,
			uuid.New(),
			now,
		)
		require.NoError(t, insertErr)

		second, countErr = repo.CountUsers(ctx)

		return countErr
	}))

	require.Equal(t, first, second)

	var after int64

	require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var countErr error
		after, countErr = repo.CountUsers(ctx)

		return countErr
	}))
	require.Equal(t, first+1, after)
}

// transactionMode reads the isolation level and access mode of the transaction
// the manager opened on conn. conn is the connection the manager's unit runs on,
// so a statement issued on it is a statement of the unit.
//
//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func transactionMode(ctx context.Context, t *testing.T, conn *pgx.Conn) (string, string) {
	t.Helper()

	var isolation, readOnly string

	require.NoError(t, conn.QueryRow(ctx, "SHOW transaction_isolation").Scan(&isolation))
	require.NoError(t, conn.QueryRow(ctx, "SHOW transaction_read_only").Scan(&readOnly))

	return isolation, readOnly
}

func transactionID(ctx context.Context, t *testing.T, conn *pgx.Conn) int64 {
	t.Helper()

	var id int64

	require.NoError(t, conn.QueryRow(ctx, "SELECT txid_current()").Scan(&id))

	return id
}

func TestDoConsistentRead_AppliesReadOnlyRepeatableRead(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		isolation, readOnly := transactionMode(ctx, t, testDB.owner)
		require.Equal(t, "repeatable read", isolation)
		require.Equal(t, "on", readOnly)

		return nil
	}))
}

func TestDoConsistentRead_RejectsWrites(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	err := manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		_, execErr := testDB.owner.Exec(ctx, "CREATE TEMP TABLE manager_ro_probe (id int)")

		return execErr
	})
	require.ErrorContains(t, err, "read-only")
}

func TestDo_JoinsOpenUnit(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		outer := transactionID(ctx, t, testDB.owner)

		return manager.Do(ctx, func(ctx context.Context) error {
			require.Equal(t, outer, transactionID(ctx, t, testDB.owner), "a nested Do shares the open unit")

			return nil
		})
	}))
}

// DoConsistentRead is the outermost boundary: it asks for one snapshot, and a
// unit that is already open cannot give it one. Joining would deliver the
// ordinary two snapshots without a word, so the call is refused before the
// callback runs and the open unit is left as it was.
func TestDoConsistentRead_RefusesOpenDo(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		refused := manager.DoConsistentRead(ctx, func(context.Context) error {
			t.Error("a refused call must not run its callback")

			return nil
		})
		require.ErrorIs(t, refused, postgres.ErrNotOutermost)

		isolation, readOnly := transactionMode(ctx, t, testDB.owner)
		require.Equal(t, "read committed", isolation)
		require.Equal(t, "off", readOnly)

		return nil
	}), "the refusal leaves the open unit intact")
}

// DoOutermost is a unit of its own or nothing: inside an open unit it is
// refused before its callback runs, and the open unit is left as it was.
func TestDoOutermost_RefusesOpenDo(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		refused := manager.DoOutermost(ctx, func(context.Context) error {
			t.Error("a refused call must not run its callback")

			return nil
		})
		require.ErrorIs(t, refused, postgres.ErrNotOutermost)

		isolation, readOnly := transactionMode(ctx, t, testDB.owner)
		require.Equal(t, "read committed", isolation)
		require.Equal(t, "off", readOnly)

		return nil
	}), "the refusal leaves the open unit intact")
}

// Outside any unit DoOutermost opens a read-write unit of its own.
func TestDoOutermost_RunsAReadWriteUnit(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	ran := false

	require.NoError(t, manager.DoOutermost(t.Context(), func(ctx context.Context) error {
		ran = true

		require.True(t, postgres.InTransaction(ctx))

		isolation, readOnly := transactionMode(ctx, t, testDB.owner)
		require.Equal(t, "read committed", isolation)
		require.Equal(t, "off", readOnly)

		return nil
	}))
	require.True(t, ran)
}

// The read-write units name READ COMMITTED themselves: on a connection whose
// default is REPEATABLE READ, as an operator could set it for a LOGIN, Do and
// DoOutermost still open read committed units.
func TestDo_NamesReadCommittedWhateverTheDefault(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	_, err := testDB.owner.Exec(t.Context(), "SET default_transaction_isolation = 'repeatable read'")
	require.NoError(t, err)

	for name, unit := range map[string]func(context.Context, func(context.Context) error) error{
		"Do": manager.Do, "DoOutermost": manager.DoOutermost,
	} {
		require.NoError(t, unit(t.Context(), func(ctx context.Context) error {
			isolation, _ := transactionMode(ctx, t, testDB.owner)
			require.Equal(t, "read committed", isolation, "%s took the connection's default", name)

			return nil
		}))
	}
}

func TestDoConsistentRead_RefusesOpenConsistentRead(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		refused := manager.DoConsistentRead(ctx, func(context.Context) error {
			t.Error("a refused call must not run its callback")

			return nil
		})
		require.ErrorIs(t, refused, postgres.ErrNotOutermost)

		isolation, readOnly := transactionMode(ctx, t, testDB.owner)
		require.Equal(t, "repeatable read", isolation)
		require.Equal(t, "on", readOnly)

		return nil
	}))
}

// A Do inside a consistent read joins its snapshot and is as read-only as it:
// the repository that has to share the caller's snapshot calls Do.
func TestDo_InsideConsistentReadJoinsAndWriteFails(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	err := manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		return manager.Do(ctx, func(ctx context.Context) error {
			isolation, readOnly := transactionMode(ctx, t, testDB.owner)
			require.Equal(t, "repeatable read", isolation)
			require.Equal(t, "on", readOnly)

			_, execErr := testDB.owner.Exec(ctx, "CREATE TEMP TABLE manager_join_probe (id int)")

			return execErr
		})
	})
	require.ErrorContains(t, err, "read-only")
}

func TestInTransaction(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	manager := postgres.NewManager(postgres.NewHandle(testDB.owner))

	require.False(t, postgres.InTransaction(t.Context()))
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		require.True(t, postgres.InTransaction(ctx))

		return nil
	}))
}

// TxClient answers only the open unit's client and panics without it, so a lock
// or a multi-statement write can never run on the pool by accident.
func TestHandle_TxClientPanicsWithoutUnit(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	handle := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(handle)

	require.PanicsWithValue(t, "postgres: TxClient requires an open unit, call it inside Manager.Do", func() {
		handle.TxClient(t.Context())
	})
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		require.Equal(t, handle.Client(ctx), handle.TxClient(ctx))

		return nil
	}))
}

// Client answers the open unit's client inside a unit and the pool outside one.
func TestHandle_ClientFallsBackToPool(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	handle := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(handle)

	require.Equal(t, sqlc.DBTX(testDB.owner), handle.Client(t.Context()), "no unit: the pool")
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		require.NotEqual(t, sqlc.DBTX(testDB.owner), handle.Client(ctx), "a unit: its own client")

		return nil
	}))
}
