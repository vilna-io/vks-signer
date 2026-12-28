package pgtest

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgservertest"
)

// Login is a development login a test connects as; each has its name as its
// password (build/development-logins.sql).
type Login string

// The development logins.
const (
	// Owner owns every test database and runs the migrations.
	Owner Login = "signer_dev_ddl"
	// API is the login of the API process.
	API Login = "signer_dev_api"
	// Worker is the login of the signer worker.
	Worker Login = "signer_dev_worker"
)

// Database is one throwaway database and an open connection to it as its
// owner.
//
// Every other connection a test opens to it comes from Fixtures, Pool, Conn,
// DSN or AdminConn, each with the width it declares, and is charged to the
// database for as long as the test that asked runs, Fixtures for as long as
// the database lives; Migrate is charged while the CLI runs. The database's
// CONNECTION LIMIT is twice the most it has had charged at once: PostgreSQL
// refuses a login beyond it with "too many connections for database", and the
// second half is room for backends that outlive their clients for a moment,
// such as one whose statement was cancelled.
type Database struct {
	Name  string
	Owner *pgx.Conn

	provider *Provider

	mu      sync.Mutex
	charged int32
	limit   int32

	fixturesMu sync.Mutex
	fixtures   *pgxpool.Pool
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
		" TEMPLATE "+pgx.Identifier{template}.Sanitize()+" OWNER "+pgx.Identifier{string(Owner)}.Sanitize()+
		" CONNECTION LIMIT "+strconv.Itoa(headroom*ownerConnections))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := provider.admin.Exec(cleanupContext, "DROP DATABASE "+quoted+" WITH (FORCE)")
		require.NoError(t, dropErr)
	})

	_, err = provider.admin.Exec(t.Context(), grantsSQL(name, provider.grants[template]))
	require.NoError(t, err)

	database := &Database{
		Name: name, Owner: nil, provider: provider,
		mu: sync.Mutex{}, charged: ownerConnections, limit: headroom * ownerConnections,
		fixturesMu: sync.Mutex{}, fixtures: nil,
	}
	t.Cleanup(database.closeFixtures)

	database.Owner, err = pgx.Connect(t.Context(), database.url(Owner).String())
	require.NoError(t, err)

	owner := database.Owner
	t.Cleanup(func() { require.NoError(t, owner.Close(cleanupContext)) })

	return database
}

// Migrate runs one migrate command against the database as its owner. A test
// ABOUT a migration uses it to step back and forward again, which is the only
// way to observe a migration's effect on rows that were there before it ran.
func (d *Database) Migrate(t *testing.T, args ...string) {
	t.Helper()

	d.reserve(t, 1)
	defer d.release(1)

	output, err := runMigrate(t.Context(), d.provider.migrations, d.url(Owner).String(), args...)
	require.NoError(t, err, "running signer migrations %v:\n%s", args, output)
}

// Fixtures is the database's one pool for building a test's initial state:
// fixtureConnections connections as the owner. The first call opens and
// charges it; it stays open until the database is dropped, so a helper that
// gets it with a subtest's t leaves it open for the rest of the test, and
// every call answers the same pool. Helpers may call it at once from several
// goroutines.
func (d *Database) Fixtures(t *testing.T) *pgxpool.Pool {
	t.Helper()

	d.fixturesMu.Lock()
	defer d.fixturesMu.Unlock()

	if d.fixtures != nil {
		return d.fixtures
	}

	d.reserve(t, fixtureConnections)

	config, err := pgxpool.ParseConfig(d.poolURL(Owner, fixtureConnections))
	require.NoError(t, err)

	d.fixtures, err = pgxpool.NewWithConfig(context.WithoutCancel(t.Context()), config)
	require.NoError(t, err)

	return d.fixtures
}

// Pool opens a pool of at most conns connections as login and closes it at
// cleanup. A test about two callers racing each other needs two connections:
// everything sharing one *pgx.Conn is serialized by the wire protocol before
// it reaches PostgreSQL.
func (d *Database) Pool(t *testing.T, login Login, conns int32) *pgxpool.Pool {
	t.Helper()

	config, err := pgxpool.ParseConfig(d.DSN(t, login, conns))
	require.NoError(t, err)

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	return pool
}

// Conn opens one connection as login and closes it at cleanup.
func (d *Database) Conn(t *testing.T, login Login) *pgx.Conn {
	t.Helper()

	d.charge(t, 1)

	return connect(t, d.url(login).String())
}

// DSN is the URL of the database for login, for code under test that opens
// its own pool. It carries pool_max_conns=conns, which pgxpool reads as the
// pool's width, and default_query_exec_mode=exec; conns stay charged until t
// ends. It is a pgxpool address only: pgx.Connect would send pool_max_conns
// to the server, which refuses it as an unknown setting.
func (d *Database) DSN(t *testing.T, login Login, conns int32) string {
	t.Helper()

	if conns < 1 {
		t.Fatalf("pgtest: a DSN of %s declares %d connections; it needs at least one", d.Name, conns)
	}

	d.charge(t, conns)

	return d.poolURL(login, conns)
}

// AdminConn opens one connection as the server's superuser to this database
// and closes it at cleanup, for a test that reads or does what only a
// superuser may. CONNECTION LIMIT does not bind a superuser; the connection is
// charged all the same.
func (d *Database) AdminConn(t *testing.T) *pgx.Conn {
	t.Helper()

	d.charge(t, 1)

	dsn := d.url(Owner)
	dsn.User = d.provider.serverURL.User

	return connect(t, dsn.String())
}

// connect opens one connection and closes it at cleanup.
func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()

	conn, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)

	cleanupContext := context.WithoutCancel(t.Context())
	t.Cleanup(func() { require.NoError(t, conn.Close(cleanupContext)) })

	return conn
}

// closeFixtures closes the Fixtures pool, if a test opened it, and stops
// counting it.
func (d *Database) closeFixtures() {
	d.fixturesMu.Lock()
	defer d.fixturesMu.Unlock()

	if d.fixtures == nil {
		return
	}

	d.fixtures.Close()
	d.release(fixtureConnections)
}

// poolURL is the database's URL for login with pool_max_conns=conns.
func (d *Database) poolURL(login Login, conns int32) string {
	dsn := d.url(login)
	query := dsn.Query()
	query.Set("pool_max_conns", strconv.Itoa(int(conns)))
	dsn.RawQuery = query.Encode()

	return dsn.String()
}

// url is the database's URL for login, in pgx's exec query mode: the product
// runs behind a transaction pooler, which prepared statements do not survive.
func (d *Database) url(login Login) *url.URL {
	dsn := *d.provider.serverURL
	dsn.Path = "/" + d.Name
	dsn.User = url.UserPassword(string(login), string(login))
	query := dsn.Query()
	query.Set("default_query_exec_mode", "exec")
	dsn.RawQuery = query.Encode()

	return &dsn
}

// The charge a database starts with, the width of its Fixtures pool and the
// factor its CONNECTION LIMIT keeps above the most it has had charged at once.
const (
	ownerConnections   = 1
	fixtureConnections = 3
	headroom           = 2
)

// charge counts conns more connections on the database until t ends.
func (d *Database) charge(t *testing.T, conns int32) {
	t.Helper()

	d.reserve(t, conns)
	t.Cleanup(func() { d.release(conns) })
}

// reserve counts conns more connections on the database and, before any of
// them opens, raises its CONNECTION LIMIT to twice the new count if that is
// above the limit it has.
func (d *Database) reserve(t *testing.T, conns int32) {
	t.Helper()

	d.mu.Lock()
	defer d.mu.Unlock()

	d.charged += conns
	if headroom*d.charged <= d.limit {
		return
	}

	limit := headroom * d.charged

	_, err := d.provider.admin.Exec(t.Context(),
		"ALTER DATABASE "+pgx.Identifier{d.Name}.Sanitize()+" CONNECTION LIMIT "+strconv.Itoa(int(limit)))
	require.NoError(t, err)

	d.limit = limit
}

// release stops counting conns connections. The limit stays: lowering it
// could refuse a test's next login while backends of connections just closed
// are still exiting.
func (d *Database) release(conns int32) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.charged -= conns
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
