package pgtest

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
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
// DSN or AdminConn, each with the width it declares, and is charged for as
// long as the test that asked runs, Fixtures for as long as the database
// lives; Migrate is charged while the CLI runs. A charge counts twice: on the
// database, whose CONNECTION LIMIT is twice the most it has had charged at
// once, and on the lane of the test, which the server's own limit is sized
// for. PostgreSQL refuses a login beyond the database's limit with "too many
// connections for database", and the second half is room for backends that
// outlive their clients for a moment, such as one whose statement was
// cancelled.
type Database struct {
	Name  string
	Owner *pgx.Conn

	provider *Provider
	creator  *testing.T

	mu      sync.Mutex
	charged int32
	limit   int32

	fixturesMu     sync.Mutex
	fixtures       *pgxpool.Pool
	fixturesCharge *claim
	dropped        bool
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
// connection. The copy and its owner connection are charged to t's lane until
// the copy is dropped; a copy that cannot be dropped keeps its charge.
func copyTemplate(t *testing.T, template string) *Database {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal("pgtest: no PostgreSQL provider is started in this test binary; " +
			"declare one with pgtest.Postgres and start it in TestMain with testinfra.Start")
	}

	charge := provider.lanes.take(t, t, amounts{databases: 1, connections: ownerConnections})
	if charge == nil {
		return nil
	}

	name := "test_sgn_state_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	cleanupContext := context.WithoutCancel(t.Context())

	_, err := provider.admin.Exec(t.Context(), "CREATE DATABASE "+quoted+
		" TEMPLATE "+pgx.Identifier{template}.Sanitize()+" OWNER "+pgx.Identifier{string(Owner)}.Sanitize()+
		" CONNECTION LIMIT "+strconv.Itoa(headroom*ownerConnections))
	if err != nil {
		charge.release()
		t.Fatalf("pgtest: creating a copy of %s: %v", template, err)
	}

	t.Cleanup(func() {
		_, dropErr := provider.admin.Exec(cleanupContext, "DROP DATABASE "+quoted+" WITH (FORCE)")
		if dropErr != nil {
			charge.keep()
			t.Errorf("pgtest: dropping %s, whose charge it keeps: %v", name, dropErr)

			return
		}

		charge.end()
	})

	_, err = provider.admin.Exec(t.Context(), grantsSQL(name, provider.grants[template]))
	require.NoError(t, err)

	database := &Database{
		Name: name, Owner: nil, provider: provider, creator: t,
		mu: sync.Mutex{}, charged: ownerConnections, limit: headroom * ownerConnections,
		fixturesMu: sync.Mutex{}, fixtures: nil, fixturesCharge: nil, dropped: false,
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

	charge := d.hold(t, t, 1)
	if charge == nil {
		return
	}

	defer func() {
		d.release(1)
		charge.release()
	}()

	output, err := runMigrate(t.Context(), d.provider.migrations, d.url(Owner).String(), args...)
	require.NoError(t, err, "running signer migrations %v:\n%s", args, output)
}

// Fixtures is the database's one pool for building a test's initial state:
// fixtureConnections connections as the owner. The first call opens it,
// whichever test or subtest makes it, and charges it to the test that created
// the database; it stays open until the database is dropped, so a helper that
// gets it with a subtest's t leaves it open for the rest of the test, and
// every call answers the same pool. Helpers may call it at once from several
// goroutines. A call after the database was dropped fails.
func (d *Database) Fixtures(t *testing.T) *pgxpool.Pool {
	t.Helper()

	d.fixturesMu.Lock()
	defer d.fixturesMu.Unlock()

	if d.dropped {
		d.provider.lanes.refuse(t, "pgtest: "+d.Name+" is dropped; its Fixtures pool was closed with it")

		return nil
	}

	if d.fixtures != nil {
		return d.fixtures
	}

	config, err := pgxpool.ParseConfig(d.poolURL(Owner, fixtureConnections))
	require.NoError(t, err)

	pool, err := pgxpool.NewWithConfig(context.WithoutCancel(t.Context()), config)
	require.NoError(t, err)

	// A refused charge returns nil, and a failed limit change ends the test
	// inside hold; either way the pool is closed on the way out.
	defer func() {
		if d.fixtures != pool {
			pool.Close()
		}
	}()

	charge := d.hold(t, d.creator, fixtureConnections)
	if charge == nil {
		return nil
	}

	d.fixtures = pool
	d.fixturesCharge = charge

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

	if !d.charge(t, 1) {
		return nil
	}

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

	if !d.charge(t, conns) {
		return ""
	}

	return d.poolURL(login, conns)
}

// AdminConn opens one connection as the server's superuser to this database
// and closes it at cleanup, for a test that reads or does what only a
// superuser may. CONNECTION LIMIT does not bind a superuser; the connection is
// charged all the same.
func (d *Database) AdminConn(t *testing.T) *pgx.Conn {
	t.Helper()

	if !d.charge(t, 1) {
		return nil
	}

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

// closeFixtures closes the Fixtures pool, if a test opened it, stops counting
// it and makes every later call fail.
func (d *Database) closeFixtures() {
	d.fixturesMu.Lock()
	defer d.fixturesMu.Unlock()

	d.dropped = true

	if d.fixtures == nil {
		return
	}

	d.fixtures.Close()
	d.release(fixtureConnections)
	d.fixturesCharge.end()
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

// The charge a database starts with and the width of its Fixtures pool.
const (
	ownerConnections   = 1
	fixtureConnections = 3
)

// charge counts conns more connections on the database, and on t's lane,
// until t ends. It reports false after it failed t.
func (d *Database) charge(t *testing.T, conns int32) bool {
	t.Helper()

	charge := d.hold(t, t, conns)
	if charge == nil {
		return false
	}

	t.Cleanup(func() {
		d.release(conns)
		charge.end()
	})

	return true
}

// hold counts conns more connections that t asks for on the lane of owner and
// on the database, raising the database's CONNECTION LIMIT before any of them
// opens. It returns nil after it failed t.
func (d *Database) hold(t, owner *testing.T, conns int32) *claim {
	t.Helper()

	charge := d.provider.lanes.take(t, owner, amounts{databases: 0, connections: int(conns)})
	if charge == nil {
		return nil
	}

	err := d.reserve(t.Context(), conns)
	if err != nil {
		charge.release()
		t.Fatalf("pgtest: %v", err)
	}

	return charge
}

// reserve counts conns more connections on the database and raises its
// CONNECTION LIMIT to twice the new count if that is above the limit it has.
func (d *Database) reserve(ctx context.Context, conns int32) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if headroom*(d.charged+conns) > d.limit {
		limit := headroom * (d.charged + conns)

		_, err := d.provider.admin.Exec(ctx,
			"ALTER DATABASE "+pgx.Identifier{d.Name}.Sanitize()+" CONNECTION LIMIT "+strconv.Itoa(int(limit)))
		if err != nil {
			return werr.Wrapf(err, "raise the connection limit of %s", d.Name)
		}

		d.limit = limit
	}

	d.charged += conns

	return nil
}

// release stops counting conns connections on the database. The limit stays:
// lowering it could refuse a test's next login while backends of connections
// just closed are still exiting.
func (d *Database) release(conns int32) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.charged -= conns
}
