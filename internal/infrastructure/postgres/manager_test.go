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
)

const idleTransactionStatus = byte('I')

// A panic in the unit's callback must leave no transaction open: the next unit
// on the same connection starts clean, and the panic still reaches the caller.
func TestManagerRollsBackWhenTheCallbackPanics(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	manager := postgres.NewManager(postgres.NewDatabase(testDB.owner))

	require.PanicsWithValue(t, "callback failed", func() {
		_ = manager.Do(t.Context(), func(context.Context) error { panic("callback failed") })
	})

	require.Equal(t, idleTransactionStatus, testDB.owner.PgConn().TxStatus())
	require.NoError(t, manager.Do(t.Context(), func(context.Context) error { return nil }))
}

// The same holds for the read-only unit.
func TestManagerRollsBackAConsistentReadWhenTheCallbackPanics(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	manager := postgres.NewManager(postgres.NewDatabase(testDB.owner))

	require.PanicsWithValue(t, "callback failed", func() {
		_ = manager.DoConsistentRead(t.Context(), func(context.Context) error { panic("callback failed") })
	})

	require.Equal(t, idleTransactionStatus, testDB.owner.PgConn().TxStatus())
}

// A request cancelled inside the unit still rolls the unit back, and the
// caller still receives a storage failure that carries both the callback's own
// error and the cancellation: the cancelled context is not the context the
// rollback runs under.
func TestManagerRollsBackAfterTheRequestIsCancelled(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	manager := postgres.NewManager(postgres.NewDatabase(testDB.owner))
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
func TestManagerConsistentReadSelectsBothReadsInOneSnapshot(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewDatabase(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	other, err := pgx.Connect(t.Context(), testDB.databaseDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close(context.WithoutCancel(t.Context()))) })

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
