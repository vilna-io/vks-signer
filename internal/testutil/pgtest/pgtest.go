package pgtest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// resolveAdminDSN reads the one variable this package's tests are gated on:
// a set value promises the infrastructure is there, so
// New treats it as the DSN outright and lets a connection failure past this
// point be fatal, not a second skip. An unset value is never defaulted here
// -- mise.toml's own [env] carries this developer platform's default DSN
// (the value New used to fall back to silently), so `mise run test` reads it
// unchanged; a bare `go test` outside mise, or any environment that truly
// has no admin DSN, gets the skip New reports, with the variable named in
// the message.
func resolveAdminDSN() (string, bool) {
	dsn := os.Getenv("VKS_TEST_POSTGRES_ADMIN_URL")

	return dsn, dsn != ""
}

// adminDSNOutcome is what RequireAdminDSN acts on, kept separate from the
// t.Fatal/t.Skip call itself: both end the calling goroutine, so the
// decision has to be a plain value to stay unit-testable without a
// subprocess.
type adminDSNOutcome int

const (
	adminDSNUse adminDSNOutcome = iota
	adminDSNSkip
	adminDSNFail
)

// decideAdminDSN uses an explicitly configured admin connection. A missing DSN
// fails when PostgreSQL is required; otherwise database-dependent tests skip.
func decideAdminDSN() (string, adminDSNOutcome) {
	dsn, ok := resolveAdminDSN()
	if ok {
		return dsn, adminDSNUse
	}

	if os.Getenv("VKS_TEST_REQUIRE_POSTGRES") != "" {
		return "", adminDSNFail
	}

	return "", adminDSNSkip
}

// RequireAdminDSN resolves the admin connection or skips/fails according to the
// test environment. Every disposable-database caller shares this policy.
func RequireAdminDSN(t *testing.T) string {
	t.Helper()

	dsn, outcome := decideAdminDSN()

	switch outcome {
	case adminDSNUse:
		return dsn
	case adminDSNFail:
		t.Fatal("VKS_TEST_REQUIRE_POSTGRES is set but VKS_TEST_POSTGRES_ADMIN_URL is not -- " +
			"this environment promises Postgres and must not silently skip its own tests")
	case adminDSNSkip:
		t.Skip("VKS_TEST_POSTGRES_ADMIN_URL not set")
	default:
		// Every adminDSNOutcome is a real, declared value; reaching here
		// means one was added to decideAdminDSN without a case here

		panic(fmt.Sprintf("unsupported adminDSNOutcome: %v", outcome))
	}

	return "" // unreachable: both non-Use branches above end the goroutine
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

	// Resolve the connection before acquiring a database slot; skipped or failed
	// tests must not consume concurrency capacity.
	adminDSN := RequireAdminDSN(t)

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

// The two bounds that keep a fully parallel suite inside one PostgreSQL
// server's client limit.
//
// This is a shared resource with a hard ceiling (max_connections, 100 on the
// developer server this repository targets) and `go test ./...` runs every
// package at once, each package's tests at once inside it. Without a bound the
// suite does not fail on any test's own logic — it fails on "sorry, too many
// clients already", which looks like a flake and is not one.
//
// databases is per test BINARY, so the real ceiling is this times however many
// packages Go runs in parallel; three leaves room for the six packages here
// with the pool below.
const (
	concurrentDatabases = 3
	maxTestConnections  = 3
)

// slots bounds how many throwaway databases one package holds at a time.
//
//nolint:gochecknoglobals // a package-wide resource bound has no other home.
var slots = make(chan struct{}, concurrentDatabases)

// acquire takes a slot and releases it when the test ends.
func acquire(t *testing.T) {
	t.Helper()

	select {
	case slots <- struct{}{}:
	case <-t.Context().Done():
		t.Fatal("waiting for a throwaway database slot")
	}

	t.Cleanup(func() { <-slots })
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

	config.AfterConnect = postgres.AfterConnect()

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
