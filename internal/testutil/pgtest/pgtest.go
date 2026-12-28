package pgtest

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgservertest"
)

// Database is one throwaway database and an open connection to it as its
// owner.
type Database struct {
	AdminDSN string
	DSN      string
	Name     string
	Owner    *pgx.Conn

	migrations string
}

// Clone creates a copy of the migrated template for t and drops it at cleanup.
func Clone(t *testing.T) *Database {
	t.Helper()

	return copyTemplate(t, templateName)
}

// Empty creates a copy of the template without migrations for t and drops it
// at cleanup: the database a deployment migrates, for a test of the migration
// chain itself.
func Empty(t *testing.T) *Database {
	t.Helper()

	return copyTemplate(t, emptyTemplateName)
}

// copyTemplate copies template under a fresh name, gives the copy the template's
// access list, which CREATE DATABASE does not copy, and opens its owner's
// connection.
func copyTemplate(t *testing.T, template string) *Database {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal("pgtest: no PostgreSQL provider is started in this test binary; " +
			"declare one with pgtest.Postgres and start it in TestMain with testinfra.Start")
	}

	acquire(t)

	name := "test_sgn_state_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	cleanupContext := context.WithoutCancel(t.Context())

	_, err := provider.admin.Exec(t.Context(), "CREATE DATABASE "+quoted+
		" TEMPLATE "+pgx.Identifier{template}.Sanitize()+" OWNER "+pgx.Identifier{ownerLogin}.Sanitize())
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := provider.admin.Exec(cleanupContext, "DROP DATABASE "+quoted+" WITH (FORCE)")
		require.NoError(t, dropErr)
	})

	_, err = provider.admin.Exec(t.Context(), grantsSQL(name, provider.grants[template]))
	require.NoError(t, err)

	adminDSN := provider.serverURL.String()
	databaseDSN := DSNFor(t, provider.ownerURL(name), name)
	owner, err := pgx.Connect(t.Context(), databaseDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close(cleanupContext)) })

	return &Database{
		AdminDSN: adminDSN, DSN: databaseDSN, Name: name, Owner: owner,
		migrations: provider.migrations,
	}
}

// Migrate runs one migrate command against the database as its owner. A test
// ABOUT a migration uses it to step back and forward again, which is the only
// way to observe a migration's effect on rows that were there before it ran.
func (d *Database) Migrate(t *testing.T, args ...string) {
	t.Helper()

	output, err := runMigrate(t.Context(), d.migrations, d.DSN, args...)
	require.NoError(t, err, "running signer migrations %v:\n%s", args, output)
}

// The bounds that keep a fully parallel package inside its PostgreSQL
// server's client limit.
//
// Each test binary runs its own server (Provider), so the ceiling is that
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
// A slot is taken by the first Clone or Empty of a test and given back when
// that test ends, which for a test with subtests is after its last subtest
// ends. A test that holds a database therefore runs its subtests in sequence: a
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
