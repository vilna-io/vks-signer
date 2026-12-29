package pgtest_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

const migrationsFromHere = "../../../database/postgres/migrations"

// latestMigration is the highest version among the committed migrations.
func latestMigration(t *testing.T) int64 {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(migrationsFromHere, "*.up.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	var latest int64

	for _, file := range files {
		prefix, _, found := strings.Cut(filepath.Base(file), "_")
		require.True(t, found, file)

		version, err := strconv.ParseInt(prefix, 10, 64)
		require.NoError(t, err, file)

		latest = max(latest, version)
	}

	return latest
}

// databaseACL is the database's access list as PostgreSQL prints it.
func databaseACL(t *testing.T, conn *pgx.Conn, name string) string {
	t.Helper()

	var acl string
	require.NoError(t, conn.QueryRow(t.Context(),
		"SELECT datacl::text FROM pg_catalog.pg_database WHERE datname = $1", name).Scan(&acl))

	return acl
}

func TestACloneIsAtTheLatestMigrationAndClean(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	// golang-migrate keeps one row: the version reached and whether a run
	// stopped half-way through a migration.
	var (
		rows    int
		version int64
		dirty   bool
	)
	require.NoError(t, clone.Owner.QueryRow(t.Context(),
		"SELECT count(*), max(version), bool_or(dirty) FROM schema_migrations").Scan(&rows, &version, &dirty))
	require.Equal(t, 1, rows)
	require.Equal(t, latestMigration(t), version)
	require.False(t, dirty)
}

func TestAnEmptyCloneHasNoTableAndTheGrantsOfAClone(t *testing.T) {
	t.Parallel()

	empty := pgtest.Empty(t)
	clone := pgtest.Clone(t)

	var tables int
	require.NoError(t, empty.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'").Scan(&tables))
	require.Zero(t, tables)

	acl := databaseACL(t, clone.Owner, clone.Name)
	require.Contains(t, acl, "signer_dev_api=c/", "the provisioning grants reach the clone")
	require.NotContains(t, acl, "=Tc/", "PUBLIC has no access, as provisioning leaves it")
	require.Equal(t, acl, databaseACL(t, clone.Owner, empty.Name))
	require.Equal(t, databaseACL(t, clone.Owner, "signer_template"), acl, "a clone has its template's grants")
}

func TestATemplateRefusesConnections(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	admin := clone.AdminConn(t).Config()

	for _, template := range []string{"signer_template", "signer_template_empty"} {
		config := admin.Copy()
		config.Database = template

		conn, err := pgx.ConnectConfig(t.Context(), config)
		if err == nil {
			require.NoError(t, conn.Close(t.Context()))
		}

		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr, template)
		require.Equal(t, "55000", pgErr.Code, "%s does not accept connections", template)
	}
}

func TestTwoClonesAreIndependent(t *testing.T) {
	t.Parallel()

	first := pgtest.Clone(t)
	second := pgtest.Clone(t)

	_, err := first.Owner.Exec(t.Context(), "INSERT INTO schema_migrations (version, dirty) VALUES (0, false)")
	require.NoError(t, err)

	var rows int
	require.NoError(t, second.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM schema_migrations WHERE version = 0").Scan(&rows))
	require.Zero(t, rows)
}

func TestMigrateRunsOnTheClone(t *testing.T) {
	t.Parallel()

	empty := pgtest.Empty(t)
	empty.Migrate(t, "up")

	var version int64
	require.NoError(t, empty.Owner.QueryRow(t.Context(),
		"SELECT version FROM schema_migrations").Scan(&version))
	require.Equal(t, latestMigration(t), version)
}

func TestASecondStartFails(t *testing.T) {
	t.Parallel()

	stop, err := postgresServer.Start(t.Context())
	require.Error(t, err)
	require.Nil(t, stop)
}

func TestCloneBeforeStartNamesTheMissingStart(t *testing.T) {
	t.Parallel()

	if os.Getenv(unstartedVariable) != "" { // testinfra:allow the switch of the child process, not an address
		pgtest.Clone(t)

		return
	}

	child := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestCloneBeforeStartNamesTheMissingStart$", "-test.count=1")
	child.Env = append(os.Environ(), unstartedVariable+"=1")

	output, err := child.CombinedOutput()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "the child fails:\n%s", output)
	require.Contains(t, string(output), "testinfra.Start")
}

// tooManyConnections is the SQLSTATE PostgreSQL refuses a login with when the
// database is at its CONNECTION LIMIT.
const tooManyConnections = "53300"

// connectUncounted opens a connection with config, which no harness charge
// covers: what a test would open behind the harness's back.
func connectUncounted(t *testing.T, config *pgx.ConnConfig) error {
	t.Helper()

	conn, err := pgx.ConnectConfig(t.Context(), config.Copy())
	if err == nil {
		cleanupContext := context.WithoutCancel(t.Context())
		t.Cleanup(func() { require.NoError(t, conn.Close(cleanupContext)) })
	}

	return err
}

// requireRefusedAtTheLimit asserts that err is PostgreSQL refusing a login at
// the database's CONNECTION LIMIT.
func requireRefusedAtTheLimit(t *testing.T, err error) {
	t.Helper()

	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, tooManyConnections, pgErr.Code, pgErr.Message)
	require.Contains(t, pgErr.Message, "too many connections for database")
}

func TestADSNCarriesItsWidthAndTheCloneAdmitsTwiceItsCharge(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	pool, err := pgxpool.New(t.Context(), clone.DSN(t, pgtest.API, 2))
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	for range 2 {
		conn, acquireErr := pool.Acquire(t.Context())
		require.NoError(t, acquireErr)
		t.Cleanup(conn.Release)
	}

	busy, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err = pool.Acquire(busy)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the pool holds the width its DSN declares")
	require.EqualValues(t, 2, pool.Stat().TotalConns())

	// Charged: the owner connection and the DSN's two, so the limit is six.
	// Three more connections reach it; the next is refused.
	for range 3 {
		err = connectUncounted(t, pool.Config().ConnConfig)
		require.NoError(t, err)
	}

	err = connectUncounted(t, pool.Config().ConnConfig)
	requireRefusedAtTheLimit(t, err)
}

func TestMigrateRunsOnACloneAtItsLimit(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)
	pool := clone.Pool(t, pgtest.Worker, 4)
	require.EqualValues(t, 4, pool.Stat().MaxConns())

	for range 4 {
		conn, err := pool.Acquire(t.Context())
		require.NoError(t, err)
		t.Cleanup(conn.Release)
	}

	// Charged: the owner connection and the pool's four, so the limit is ten,
	// and five uncounted connections fill it.
	for range 5 {
		err := connectUncounted(t, pool.Config().ConnConfig)
		require.NoError(t, err)
	}

	err := connectUncounted(t, pool.Config().ConnConfig)
	requireRefusedAtTheLimit(t, err)

	clone.Migrate(t, "down", "1")
	clone.Migrate(t, "up")

	var version int64
	require.NoError(t, clone.Owner.QueryRow(t.Context(),
		"SELECT version FROM schema_migrations").Scan(&version))
	require.Equal(t, latestMigration(t), version)
}

func TestAConnIsOpenedAsItsLogin(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	for _, login := range []pgtest.Login{pgtest.Owner, pgtest.API, pgtest.Worker} {
		var user, database string
		require.NoError(t, clone.Conn(t, login).QueryRow(t.Context(),
			"SELECT current_user, current_database()").Scan(&user, &database))
		require.Equal(t, string(login), user)
		require.Equal(t, clone.Name, database)
	}
}

func TestAnAdminConnIsASuperuserOnItsCloneOnly(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)
	admin := clone.AdminConn(t)

	var (
		superuser bool
		database  string
	)
	require.NoError(t, admin.QueryRow(t.Context(),
		"SELECT rolsuper, current_database() FROM pg_catalog.pg_roles WHERE rolname = current_user").
		Scan(&superuser, &database))
	require.True(t, superuser)
	require.Equal(t, clone.Name, database)
	require.Equal(t, clone.Name, admin.Config().Database)
}

//nolint:tparallel // the subtest runs before the test's own checks: they read the pool after it ended.
func TestFixturesIsOnePoolForTheWholeTestChargedOnceToItsCreator(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	// Ten calls from a subtest, at once from its goroutines as concurrent
	// helpers make them, the first of them among the ten, and nine more from
	// the test: twenty in all.
	var pool *pgxpool.Pool

	t.Run("a helper in a subtest", func(t *testing.T) {
		pools := make([]*pgxpool.Pool, 10)

		var calls sync.WaitGroup
		for i := range pools {
			calls.Go(func() { pools[i] = clone.Fixtures(t) })
		}

		calls.Wait()

		pool = pools[0]
		require.NotNil(t, pool)

		for _, got := range pools {
			require.Same(t, pool, got)
		}
	})

	for range 9 {
		require.Same(t, pool, clone.Fixtures(t))
	}

	require.EqualValues(t, 3, pool.Stat().MaxConns())

	// Charged: the owner connection and the fixtures' three, so the limit is
	// eight; a charge per call would have raised it to 122.
	var limit int
	require.NoError(t, clone.Owner.QueryRow(t.Context(),
		"SELECT datconnlimit FROM pg_catalog.pg_database WHERE datname = $1", clone.Name).Scan(&limit))
	require.Equal(t, 8, limit)

	require.Equal(t, pgtest.Holding{Databases: 1, Connections: 4}, pgtest.ActiveLanes().Held(t),
		"the fixtures stay charged to the clone's creator after the subtest ended")

	var user string
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT current_user").Scan(&user),
		"the pool stays open after the subtest that called it ended")
	require.Equal(t, string(pgtest.Owner), user)
}

//nolint:tparallel // the subtest's database is dropped before the test asks for its pool.
func TestFixturesOfADroppedDatabaseIsRefused(t *testing.T) {
	t.Parallel()

	recorder := pgtest.ActiveLanes().RecordFailures(t)

	var dropped *pgtest.Database

	t.Run("owner", func(t *testing.T) {
		dropped = pgtest.Clone(t)
	})

	require.Nil(t, dropped.Fixtures(t))

	refusals := recorder.Refusals()
	require.Len(t, refusals, 1, "%+v", refusals)
	require.True(t, refusals[0].Fatal)
	require.Contains(t, refusals[0].Message, dropped.Name+" is dropped")
}

// sharedVersion is a schema_migrations version no migration has, minted for
// the row one test owns on the shared database.
func sharedVersion(t *testing.T) int64 {
	t.Helper()

	var version int64
	require.NoError(t, binary.Read(rand.Reader, binary.BigEndian, &version))

	return -(version & math.MaxInt32) - 1
}

// rowsOfVersions counts the schema_migrations rows of versions.
func rowsOfVersions(t *testing.T, pool *pgxpool.Pool, versions ...int64) int {
	t.Helper()

	var rows int
	require.NoError(t, pool.QueryRow(t.Context(),
		"SELECT count(*) FROM schema_migrations WHERE version = ANY($1)", versions).Scan(&rows))

	return rows
}

//nolint:tparallel // the subtests run in turn: the second reads what the first committed after it ended.
func TestTestsOnTheSharedDatabaseSeeEachOtherOnlyByKey(t *testing.T) {
	t.Parallel()

	first, second := sharedVersion(t), sharedVersion(t)

	//nolint:paralleltest // the first writes before the second reads.
	t.Run("first", func(t *testing.T) {
		pool := pgtest.Shared(t).Pool(t, pgtest.Owner, 1)

		_, err := pool.Exec(t.Context(), "INSERT INTO schema_migrations (version, dirty) VALUES ($1, false)", first)
		require.NoError(t, err)
	})

	//nolint:paralleltest // the second reads what the first committed.
	t.Run("second", func(t *testing.T) {
		pool := pgtest.Shared(t).Pool(t, pgtest.Owner, 1)

		_, err := pool.Exec(t.Context(), "INSERT INTO schema_migrations (version, dirty) VALUES ($1, false)", second)
		require.NoError(t, err)

		require.Equal(t, 1, rowsOfVersions(t, pool, second), "a test reads its own row by its key")
		require.Equal(t, 1, rowsOfVersions(t, pool, first),
			"the row another test committed is there, on the one database of the binary")

		var database string
		require.NoError(t, pool.QueryRow(t.Context(), "SELECT current_database()").Scan(&database))
		require.Equal(t, pgtest.Shared(t).Name, database)
	})
}

// connectionLimit is the CONNECTION LIMIT of the database pool is on.
func connectionLimit(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()

	var limit int
	require.NoError(t, pool.QueryRow(t.Context(),
		"SELECT datconnlimit FROM pg_catalog.pg_database WHERE datname = current_database()").Scan(&limit))

	return limit
}

// The shared database's limit is twice what its open pools are charged, so it
// is read in a sequential test: those run before any parallel test, whose
// pools on it would move the limit under the reading.
//
//nolint:paralleltest // see above.
func TestTheSharedDatabaseAdmitsTwiceTheChargesOfItsOpenPools(t *testing.T) {
	shared := pgtest.Shared(t)
	pool := shared.Pool(t, pgtest.Worker, 3)
	require.EqualValues(t, 3, pool.Stat().MaxConns())
	require.Equal(t, 6, connectionLimit(t, pool))
	require.Equal(t, pgtest.Holding{Databases: 0, Connections: 3}, pgtest.ActiveLanes().Held(t),
		"a pool is charged to the lane of its test, and the shared database to none")

	t.Run("a second pool", func(t *testing.T) {
		second := shared.Pool(t, pgtest.API, 2)
		require.Equal(t, 10, connectionLimit(t, second))
	})

	require.Equal(t, 6, connectionLimit(t, pool), "the limit comes down when a pool closes")

	// Charged: the pool's three, so the limit is six. Three more connections
	// reach it; the next is refused.
	for range 3 {
		conn, err := pool.Acquire(t.Context())
		require.NoError(t, err)
		t.Cleanup(conn.Release)
	}

	for range 3 {
		require.NoError(t, connectUncounted(t, pool.Config().ConnConfig))
	}

	requireRefusedAtTheLimit(t, connectUncounted(t, pool.Config().ConnConfig))
}

func TestTheSharedDatabaseOfAProviderWithoutItNamesTheOption(t *testing.T) {
	t.Parallel()

	_, err := pgtest.SharedOf(pgtest.Postgres(migrationsFromHere))
	require.ErrorContains(t, err, "pgtest.WithShared()")
}
