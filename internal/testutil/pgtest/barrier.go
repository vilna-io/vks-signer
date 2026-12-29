package pgtest

import (
	"context"
	"fmt"
	"hash/fnv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// A two-writer race is only a race if both writers are inside the insert at
// the same moment, and nothing in the product path offers a seam to arrange
// that. The barrier below is the database's own: a BEFORE INSERT trigger takes
// an advisory transaction lock that the test holds from a connection of its
// own, so every writer stops one statement short of committing and none of
// them can be told apart by having got there first.
//
// One database holds one barrier: the trigger and its function have a fixed
// name, so a second install in the same database fails on the duplicate rather
// than quietly replacing the first.
const barrierObject = "insert_barrier"

// barrierPollInterval is how often AwaitBlockedWriters asks the cluster who is
// waiting. Every writer it is counting is already stopped, so the interval
// only bounds how long the test spends after the last one arrives.
const barrierPollInterval = 10 * time.Millisecond

// InstallInsertBarrier makes every insert into table take the advisory lock it
// returns. Nothing blocks yet — a writer takes the lock and releases it at
// commit — until HoldInsertBarrier holds that key against them.
func InstallInsertBarrier(t *testing.T, database *Database, table string) int64 {
	t.Helper()

	// Derived from the database name as well as the table, so that barriers
	// on different tables of one database get different keys. Advisory locks
	// belong to one database, so clones of two packages cannot collide anyway.
	hasher := fnv.New64a()
	_, err := hasher.Write([]byte(database.Name + ":" + table))
	require.NoError(t, err)

	key := int64(hasher.Sum64())
	name := pgx.Identifier{barrierObject}.Sanitize()
	tableName := pgx.Identifier{table}.Sanitize()

	_, err = database.Owner.Exec(t.Context(), fmt.Sprintf(`
		CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $function$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d);
			RETURN NEW;
		END
		$function$;
		CREATE TRIGGER %s BEFORE INSERT ON %s
		FOR EACH ROW EXECUTE FUNCTION %s()`, name, key, name, tableName, name))
	require.NoError(t, err)

	return key
}

// HoldInsertBarrier takes the barrier's lock on the database owner's own
// connection, which is what stops every writer, and returns the release that
// lets them all through at once.
//
// The cleanup is a safety net rather than the release: a test that fails
// before releasing would otherwise leave its writers blocked until the
// connection closed.
func HoldInsertBarrier(t *testing.T, database *Database, key int64) func() {
	t.Helper()

	_, err := database.Owner.Exec(t.Context(), "SELECT pg_advisory_lock($1)", key)
	require.NoError(t, err)

	cleanupContext := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		_, unlockErr := database.Owner.Exec(cleanupContext, "SELECT pg_advisory_unlock_all()")
		if unlockErr != nil {
			t.Errorf("releasing the insert barrier: %v", unlockErr)
		}
	})

	return func() {
		var unlocked bool

		require.NoError(t, database.Owner.QueryRow(
			t.Context(), "SELECT pg_advisory_unlock($1)", key).Scan(&unlocked))
		require.True(t, unlocked, "the insert barrier was not held")
	}
}

// AwaitBlockedWriters waits until count writers are stopped at the barrier.
// It is what turns "two goroutines ran" into "two writers were inside the
// insert together": without it a test can pass having run them one after the
// other, which is the case the race is not about.
func AwaitBlockedWriters(
	t *testing.T,
	database *Database,
	count int,
	timeout time.Duration,
	message string,
) {
	t.Helper()

	require.Eventually(t, func() bool {
		var waiters int
		err := database.Owner.QueryRow(t.Context(), `
			SELECT count(*)
			FROM pg_catalog.pg_locks AS locks
			JOIN pg_catalog.pg_stat_activity AS activity ON activity.pid = locks.pid
			WHERE activity.datname = $1
			  AND locks.locktype = 'advisory'
			  AND NOT locks.granted`, database.Name).Scan(&waiters)

		return err == nil && waiters == count
	}, timeout, barrierPollInterval, message)
}

// AwaitRowLockWaiters waits until count backends of the database are waiting
// on a row lock another transaction holds: a SELECT ... FOR UPDATE, UPDATE or
// DELETE stopped behind the holder's transaction. It is how a test knows a
// second writer has reached the lock the first one holds, without sleeping.
// It reads pg_locks, as AwaitBlockedWriters does: the wait columns of
// pg_stat_activity are hidden from a role that does not own the session.
func AwaitRowLockWaiters(
	t *testing.T,
	database *Database,
	count int,
	timeout time.Duration,
	message string,
) {
	t.Helper()

	require.Eventually(t, func() bool {
		var waiters int
		err := database.Owner.QueryRow(t.Context(), `
			SELECT count(DISTINCT locks.pid)
			FROM pg_catalog.pg_locks AS locks
			JOIN pg_catalog.pg_stat_activity AS activity ON activity.pid = locks.pid
			WHERE activity.datname = $1
			  AND locks.locktype IN ('transactionid', 'tuple')
			  AND NOT locks.granted`, database.Name).Scan(&waiters)

		return err == nil && waiters == count
	}, timeout, barrierPollInterval, message)
}
