package pgtest

import (
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgservertest"
)

// serverStartTimeout bounds starting the package's PostgreSQL container: an
// image pull on a slow link is the longest legitimate wait, and a Docker
// daemon that never answers must become a failure rather than a hang.
const serverStartTimeout = 3 * time.Minute

// serverStopTimeout bounds removing the container at the end of the run.
const serverStopTimeout = 30 * time.Second

// sessionVariable is the variable testcontainers-go reads its session identity
// from. It is named here as a string so this package reads no configuration of
// its own: it only writes.
const sessionVariable = "TESTCONTAINERS_SESSION_ID"

// shared is the one PostgreSQL server a test binary uses. It starts on the
// first test that needs a database, so a package whose selected tests need none
// starts no container, and Stop removes it when the binary ends.
//
//nolint:gochecknoglobals // one server per test binary is the unit of isolation; there is no narrower owner.
var shared struct {
	once   sync.Once
	server *pgservertest.Server
	err    error
}

// startShared starts this binary's server. It takes no *testing.T: the server
// outlives the test that happens to ask for it first.
func startShared() {
	// Each test binary is its own testcontainers session and owns its reaper.
	// Binaries of one `go test ./...` run otherwise share one session derived
	// from the parent process, and racing to create or find that reaper fails
	// packages for reasons that look like flakes.
	shared.err = os.Setenv(sessionVariable, "pgtest-"+uuid.NewString())
	if shared.err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), serverStartTimeout)
	defer cancel()

	shared.server, shared.err = pgservertest.Start(ctx)
}

// serverDSN returns the administrator connection of this binary's server,
// starting the server on first use. A server that cannot start fails the test:
// a package that needs a database and cannot have one is red, never skipped.
func serverDSN(t *testing.T) string {
	t.Helper()

	shared.once.Do(startShared)

	require.NoError(t, shared.err, "starting the PostgreSQL container for this package's tests")

	return shared.server.AdminURL()
}

// Stop removes the server this binary started, if any. It is the cleanup a
// test package passes to testinfra.Main in its TestMain:
//
//	testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
//
// testinfra.Main runs it after the tests and before its leak inspection, which is when
// the container's client connections have to be closed. A stop that fails is
// returned, and testinfra.Main turns it into a failed run.
func Stop() error {
	if shared.server == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), serverStopTimeout)
	defer cancel()

	err := shared.server.Stop(ctx)
	if err != nil {
		return werr.Wrapf(err, "stopping the PostgreSQL container")
	}

	return nil
}

// Database is one throwaway database and an open connection to it as its
// owner.
type Database struct {
	AdminDSN string
	DSN      string
	Name     string
	Owner    *pgx.Conn
}

// New creates a migrated throwaway database for t and drops it at cleanup.
//
// migrationsFromHere is the relative path from the CALLING package's directory
// to database/postgres/migrations; a test package cannot learn its own
// location any other way, and hard-coding one path would break the first
// caller at a different depth.
func New(t *testing.T, migrationsFromHere string) *Database {
	t.Helper()

	// Resolve the connection before acquiring a database slot; failed tests
	// must not consume concurrency capacity.
	adminDSN := serverDSN(t)

	acquire(t)

	name := "test_sgn_state_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	admin, err := pgx.Connect(t.Context(), adminDSN)
	require.NoError(t, err)

	cleanupContext := context.WithoutCancel(t.Context())
	t.Cleanup(func() { require.NoError(t, admin.Close(cleanupContext)) })

	artifactPath, err := filepath.Abs(filepath.Join(migrationsFromHere, ".."))
	require.NoError(t, err)
	//nolint:gosec // public developer credentials in a repository-owned fixture.
	logins, err := os.ReadFile(filepath.Join(artifactPath, "..", "..", "build", "development-logins.sql"))
	require.NoError(t, err)
	_, err = admin.Exec(t.Context(), string(logins))
	require.NoError(t, err)
	_, err = admin.Exec(t.Context(), "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" OWNER signer_dev_ddl")
	require.NoError(t, err)
	t.Cleanup(func() { drop(t, cleanupContext, adminDSN, name) })
	databaseAdminDSN := DSNFor(t, adminDSN, name)
	setup, err := pgx.Connect(t.Context(), databaseAdminDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, setup.Close(cleanupContext)) })
	//nolint:gosec // operator policy in this same trusted repository.
	policy, err := os.ReadFile(filepath.Join(artifactPath, "..", "..", "build", "provision-postgres.sql"))
	require.NoError(t, err)
	_, err = setup.Exec(t.Context(), string(policy))
	require.NoError(t, err)
	require.NoError(t, setup.Close(cleanupContext))
	require.NoError(t, admin.Close(cleanupContext))
	direct, err := url.Parse(databaseAdminDSN)
	require.NoError(t, err)
	direct.User = url.UserPassword("signer_dev_ddl", "signer_dev_ddl")
	databaseDSN := direct.String()
	Migrate(t, migrationsFromHere, databaseDSN, "up")
	owner, err := pgx.Connect(t.Context(), databaseDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close(cleanupContext)) })

	return &Database{AdminDSN: adminDSN, DSN: databaseDSN, Name: name, Owner: owner}
}

// The bounds that keep a fully parallel package inside its PostgreSQL
// server's client limit.
//
// Each test binary runs its own server (startShared), so the ceiling is that
// server's max_connections, which pgservertest.MaxConnections sets, and the
// tests of one package run at once inside it. Without a bound the suite does
// not fail on any test's own logic — it fails on "sorry, too many clients
// already", which looks like a flake and is not one.
//
// A slot is held by a test, not by a database: a test of several nodes, each
// with a database of its own, holds all of them under its one slot, since a
// test needing more databases than there are slots would otherwise wait for
// itself. The ceiling is therefore concurrentTests × maxTestDatabases ×
// databaseConnections, where databaseConnections is what one database's
// fixtures hold at once: the owner connection, one Pool of
// maxTestConnections and one pool of a login role of at most four
// connections. A test that opens more pools over one database spends the
// headroom pgservertest.MaxConnections leaves above that product.
const (
	concurrentTests     = 3
	maxTestDatabases    = 8
	maxTestConnections  = 3
	databaseConnections = 1 + maxTestConnections + 4
)

// The server's limit must hold the product above.
var _ = [pgservertest.MaxConnections - concurrentTests*maxTestDatabases*databaseConnections]struct{}{}

// slots bounds how many tests of one package hold throwaway databases at a
// time.
//
// A slot is taken by the first New of a test and given back when that test
// ends, which for a test with subtests is after its last subtest ends. A
// test that holds a database therefore runs its subtests in sequence: a
// parallel subtest waits for the testing package's parallel limit, which
// tests waiting here for a slot can fill, while its parent keeps its slot,
// and once every slot is held by such a parent no test moves again. A
// subtest that creates a database takes a slot of its own, so it belongs to
// a parent that holds none, or it is a test of its own.
//
//nolint:gochecknoglobals // a package-wide resource bound has no other home.
var slots = make(chan struct{}, concurrentTests)

// holders are the tests that hold a slot now, with how many databases each
// holds under it.
//
//nolint:gochecknoglobals // the slots' owners live as long as the slots.
var holders = struct {
	sync.Mutex

	tests map[*testing.T]int
}{Mutex: sync.Mutex{}, tests: map[*testing.T]int{}}

// acquire takes a slot for t, unless t holds one already, and releases it
// when the test ends. A test that asks for more than maxTestDatabases
// databases fails rather than take the server's clients from the others.
func acquire(t *testing.T) {
	t.Helper()

	holders.Lock()
	held, holding := holders.tests[t]

	if holding {
		holders.tests[t] = held + 1
	}
	holders.Unlock()

	if holding {
		if held+1 > maxTestDatabases {
			t.Fatalf("a test holds at most %d throwaway databases; this one asked for more", maxTestDatabases)
		}

		return
	}

	select {
	case slots <- struct{}{}:
	case <-t.Context().Done():
		t.Fatal("waiting for a throwaway database slot")
	}

	holders.Lock()
	holders.tests[t] = 1
	holders.Unlock()

	t.Cleanup(func() {
		holders.Lock()
		delete(holders.tests, t)
		holders.Unlock()

		<-slots
	})
}

// Pool opens a connection pool over the throwaway database and closes it at
// cleanup.
//
// A pool rather than the single owner connection: a test about two callers
// racing each other needs two connections, and everything sharing one *pgx.Conn
// is serialized by the wire protocol before it ever reaches PostgreSQL.
func (d *Database) Pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	config, err := pgxpool.ParseConfig(d.DSN)
	require.NoError(t, err)

	// A throwaway database needs a handful of connections, not one per CPU.
	//
	// pgx sizes a pool by NumCPU, which is right for a service and wrong here:
	// the suite runs every package's live tests at once, so the default
	// multiplies by however many throwaway databases exist at that moment and
	// the SERVER runs out of clients long before any single test does. Three
	// is above what the widest test needs — the ones about two callers racing
	// each other need two.
	config.MaxConns = maxTestConnections

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	return pool
}

// DSNFor rewrites a DSN to name another database on the same server.
func DSNFor(t *testing.T, adminDSN, database string) string {
	t.Helper()

	dsn, err := url.Parse(adminDSN)
	require.NoError(t, err)
	dsn.Path = "/" + database
	query := dsn.Query()
	query.Set("default_query_exec_mode", "exec")
	dsn.RawQuery = query.Encode()

	return dsn.String()
}

// Migrate runs one migrate command against an existing database. New uses it
// to bring a fresh throwaway database up; a test ABOUT a migration uses it to
// step back and forward again, which is the only way to observe a migration's
// effect on rows that were there before it ran.
func Migrate(t *testing.T, migrationsFromHere, databaseDSN string, args ...string) {
	t.Helper()

	migrationsPath, err := filepath.Abs(migrationsFromHere)
	require.NoError(t, err)

	// The migration tool uses lib/pq, not pgx's runtime configuration dialect.
	direct, err := url.Parse(databaseDSN)
	require.NoError(t, err)
	query := direct.Query()
	query.Del("default_query_exec_mode")
	direct.RawQuery = query.Encode()

	//nolint:gosec // the path is this repository's own, the DSN is one this package built, and the arguments are literals its callers write.
	cmd := exec.CommandContext(t.Context(), "migrate",
		append([]string{"-path", migrationsPath, "-database", direct.String()}, args...)...)

	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "running signer migrations %v:\n%s", args, output)
}

// drop removes the throwaway database. The context comes second because it is
// a cleanup context: t.Context is already cancelled by the time this runs.
//
//nolint:revive // context-as-argument, for the reason above.
func drop(t *testing.T, ctx context.Context, adminDSN, name string) {
	t.Helper()

	cleanup, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)

	defer func() { require.NoError(t, cleanup.Close(ctx)) }()

	_, err = cleanup.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	require.NoError(t, err)
}
