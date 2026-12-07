//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gokern/secret"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

func testPostgresConfig() config.PostgresConfig {
	return config.PostgresConfig{
		ConnectTimeout: 5 * time.Second,
		AcquireTimeout: 5 * time.Second,
		QueryTimeout:   35 * time.Second,
		StartupTimeout: 10 * time.Second,
	}
}

// testRegistry isolates each pool's collectors. Sharing a registry across
// pool tests would cause duplicate-registration panics.
func testRegistry(t *testing.T) *prometheus.Registry {
	t.Helper()

	return prometheus.NewRegistry()
}

// Every timestamptz the runtime pool decodes comes back in UTC, whatever zone
// the process happens to run in.
//
// The two services answer instants both from values they hold in memory and
// from rows they read back, and the contract renders a time.Time with its
// offset: without the scan location the same instant is answered as
// ...T09:00:00Z once and ...T12:00:00+03:00 the next time, on any host whose
// local zone is not UTC.
//
// The local zone is moved for the duration of this test because pgx decodes
// into it when nothing pins the scan location, so on a UTC machine the
// assertion below would hold either way and prove nothing.
//
//nolint:paralleltest,gosmopolitan // the local zone is process-wide state this test moves and restores.
func TestTheRuntimePoolDecodesTimestampsInUTC(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	local := time.Local
	time.Local = time.FixedZone("VKSTEST", 3*60*60)

	t.Cleanup(func() { time.Local = local })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	var decoded time.Time

	require.NoError(t, pool.QueryRow(t.Context(), "SELECT now()").Scan(&decoded))
	require.Equal(t, time.UTC, decoded.Location(),
		"a timestamptz decoded through the runtime pool carried this process's local zone")
}

// Report effective pool configuration without exposing credentials from its DSN.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestNewPoolLogsItsEffectiveConfiguration(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	line := out.String()
	require.Contains(t, line, "postgres connection established")
	require.Contains(t, line, "\"max_conns\"")
	require.Contains(t, line, "\"min_conns\"")
	require.Contains(t, line, "\"connect_timeout_ms\"")
	require.NotContains(t, line, database.DSN, "the DSN must never reach a log line")
}

// A pool that covers the declared concurrency requires no warning.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestWarnIfPoolUndersizedIsSilentWhenThePoolCoversTheDegree(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	out.Reset()

	WarnIfPoolUndersized(pool, int(pool.Config().MaxConns), "test_strand")

	require.Empty(t, out.String(), "a pool that covers the declared degree must not warn")
}

// A pool smaller than the declared degree warns, naming the strand and both
// numbers an operator compares: a worker holds
// a connection for its whole unit of work, so a pool below the degree is what
// queues.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestWarnIfPoolUndersizedWarnsWhenThePoolIsSmallerThanTheDegree(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	out.Reset()

	degree := int(pool.Config().MaxConns) + 1
	WarnIfPoolUndersized(pool, degree, "test_strand")

	line := out.String()
	require.Contains(t, line, "\"level\":\"warn\"")
	require.Contains(t, line, "\"strand\":\"test_strand\"")
	require.Contains(t, line, "\"declared_concurrency\":"+strconv.Itoa(degree))
}

// a pool at or below the declared in-flight limit gets no warning —
// every connection in it can legitimately be reached.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestWarnIfPoolUnreachableIsSilentWhenThePoolFitsWithinTheLimit(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	out.Reset()

	WarnIfPoolUnreachable(pool, int(pool.Config().MaxConns), "test_workload")

	require.Empty(t, out.String(), "a pool that fits within the limit must not warn")
}

// a pool larger than the declared in-flight limit warns — those
// surplus connections can never be reached, since a request holds one only
// while it queries and the admission cap already bounds how many run at
// once.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestWarnIfPoolUnreachableWarnsWhenThePoolExceedsTheLimit(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	out.Reset()

	limit := int(pool.Config().MaxConns) - 1
	WarnIfPoolUnreachable(pool, limit, "test_workload")

	line := out.String()
	require.Contains(t, line, "\"level\":\"warn\"")
	require.Contains(t, line, "\"workload\":\"test_workload\"")
	require.Contains(t, line, "\"in_flight_limit\":"+strconv.Itoa(limit))
}

// closePool must not wait past its own budget for a pool that cannot
// close — a checked-out connection nobody has released yet, standing in for
// a handler an HTTP server drain already abandoned. It returns having
// abandoned the wait and logged so, well inside the budget, rather than
// blocking the caller until the connection is eventually returned.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestClosePoolAbandonsAWedgedCloseWithinItsBudget(t *testing.T) {
	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	pool, err := NewPool(
		t.Context(),
		secret.Value(database.DSN),
		testPostgresConfig(),
		testRegistry(t),
	)
	require.NoError(t, err)

	// Held open on purpose: pgxpool.Pool.Close blocks until every checked-out
	// connection is returned, so an unreleased one is exactly what makes
	// Close hang past any budget.
	conn, err := pool.Acquire(t.Context())
	require.NoError(t, err)

	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	const testBudget = 100 * time.Millisecond

	start := time.Now()
	done := closePool(pool, testBudget)
	elapsed := time.Since(start)

	require.Less(t, elapsed, 2*time.Second,
		"closePool must abandon a wedged Close within its own budget, not wait for it to finish")
	require.Contains(t, out.String(), "postgres pool close timed out")

	// Release the held connection so the abandoned Close (still running in
	// its own goroutine) can finish, then wait for it: without this the
	// goroutine outlives the test and the package's own goleak barrier
	// (main_test.go) fails on it.
	conn.Release()
	<-done
}

// Pool utilization must be visible through the process's metrics registry.
func TestNewPoolRegistersItsPoolCollector(t *testing.T) {
	t.Parallel()

	database := pgtest.New(t, filepath.Join("..", "..", "database", "postgres", "migrations"))

	registry := testRegistry(t)

	pool, err := NewPool(t.Context(), secret.Value(database.DSN), testPostgresConfig(), registry)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	families, err := registry.Gather()
	require.NoError(t, err)

	names := make([]string, 0, len(families))
	for _, family := range families {
		names = append(names, family.GetName())
	}

	require.Contains(t, names, "pgx_pool_acquired_connections")
	require.Contains(t, names, "pgx_pool_idle_connections")
	require.Contains(t, names, "pgx_pool_total_connections")
	require.Contains(t, names, "pgx_pool_max_connections")
	require.Contains(t, names, "pgx_pool_acquire_total")
	require.Contains(t, names, "pgx_pool_acquire_duration_seconds_total")
	require.Contains(t, names, "pgx_pool_canceled_acquire_total")
	require.Contains(t, names, "pgx_pool_empty_acquire_total")
}

func TestNewPoolBoundsAcquisitionQueryAndCallerDeadline(t *testing.T) {
	t.Parallel()
	database := pgtest.New(t, "../../database/postgres/migrations")
	cfg := testPostgresConfig()
	// Startup uses the same tracer; do not require a cold connection within milliseconds.
	cfg.QueryTimeout = cfg.AcquireTimeout
	pool, err := NewPool(t.Context(), secret.Value(database.DSN+"&pool_max_conns=1"), cfg, testRegistry(t))
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	held, err := pool.Acquire(t.Context())
	require.NoError(t, err)
	t.Cleanup(held.Release)
	_, err = pool.Acquire(t.Context())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	held.Release()
	var ignored any
	err = pool.QueryRow(t.Context(), "SELECT pg_sleep($1)", cfg.QueryTimeout.Seconds()*2).Scan(&ignored)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = pool.QueryRow(ctx, "SELECT pg_sleep($1)", cfg.QueryTimeout.Seconds()*2).Scan(&ignored)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), cfg.QueryTimeout, "the caller deadline must win over the query budget")
}

// A server that accepts TCP but never completes startup cannot hold startup open
// for the longer connect timeout.
func TestNewPoolBoundsStartupPing(t *testing.T) {
	t.Parallel()
	listenConfig := &net.ListenConfig{}
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	cfg := testPostgresConfig()
	cfg.StartupTimeout = 30 * time.Millisecond
	start := time.Now()
	pool, err := NewPool(
		t.Context(),
		secret.Value("postgres://example:example@"+listener.Addr().String()+"/example?sslmode=disable"),
		cfg,
		testRegistry(t),
	)
	require.Nil(t, pool)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), time.Second)
}

// A DSN pgx refuses to parse fails the boot with pgx's own message, which masks
// the password, under the storage classification. Neither the raw DSN nor its
// password appears anywhere on the chain.
func TestNewPoolKeepsTheMaskedParseCauseOfAnInvalidDSN(t *testing.T) {
	t.Parallel()

	dsn := secret.Value("postgres://signer:hunter2-secret@localhost:notaport/vks")

	_, err := NewPool(t.Context(), dsn, testPostgresConfig(), testRegistry(t))

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.ErrorContains(t, err, "cannot parse")
	require.NotContains(t, err.Error(), "hunter2-secret")

	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		require.NotContains(t, fmt.Sprintf("%#v", cause), "hunter2-secret")
	}
}
