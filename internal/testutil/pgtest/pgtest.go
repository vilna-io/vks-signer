package pgtest

import (
	"context"
	"fmt"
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

	// creator is the test that created the database, or nil for a database
	// of build, which a test never connects to: it copies its template.
	creator *testing.T
	build   *Build

	connections *connectionLimit

	fixturesMu      sync.Mutex
	fixtures        *pgxpool.Pool
	fixturesRelease func()
	dropped         bool
}

// Clone creates a copy of the migrated template for s and drops it when s
// ends. For a test it is charged to the test's lane until then. For a build
// it is a database of the build, charged to the build lane, which the build
// seals as a template when its function returns.
func Clone(setup Setup) *Database {
	setup.Helper()

	switch caller := setup.(type) {
	case *testing.T:
		return copyTemplate(caller, templateName, useNone)
	case *Build:
		return caller.clone()
	default:
		refuseSetup(setup, "Clone")

		return nil
	}
}

// Empty creates a copy of the template without migrations for t and drops it
// at cleanup: the database a deployment migrates, for a test of the migration
// chain itself.
func Empty(t *testing.T) *Database {
	t.Helper()

	return copyTemplate(t, emptyTemplateName, useNone)
}

// copyTemplate copies template under a fresh name, gives the copy the template's
// access list, which CREATE DATABASE does not copy, and opens its owner's
// connection. The copy and its owner connection are charged to t's lane, as a
// use of the lane, until the copy is dropped; a copy that cannot be dropped
// keeps its charge.
func copyTemplate(t *testing.T, template string, use laneUse) *Database {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal(noProviderMessage)
	}

	charge := provider.lanes.take(t, t, amounts{databases: 1, connections: ownerConnections}, use)
	if charge == nil {
		return nil
	}

	name := "test_sgn_state_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	cleanupContext := context.WithoutCancel(t.Context())

	_, err := provider.admin.Exec(t.Context(), createCopySQL(name, template))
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

	return provider.openCopy(t, name, template)
}

// createCopySQL is the statement that creates database name as a copy of
// template, owned by the owner login, with the CONNECTION LIMIT of its owner
// connection.
func createCopySQL(name, template string) string {
	return "CREATE DATABASE " + pgx.Identifier{name}.Sanitize() +
		" TEMPLATE " + pgx.Identifier{template}.Sanitize() + " OWNER " + pgx.Identifier{string(Owner)}.Sanitize() +
		" CONNECTION LIMIT " + strconv.Itoa(headroom*ownerConnections)
}

// openCopy gives the new copy name the access list of template, which CREATE
// DATABASE does not copy, and opens its owner's connection; setup's cleanups
// close the connection and the Fixtures pool. The copy belongs to setup, a
// test or a build.
func (p *Provider) openCopy(setup Setup, name, template string) *Database {
	setup.Helper()

	var (
		creator *testing.T
		build   *Build
	)

	switch owner := setup.(type) {
	case *testing.T:
		creator = owner
	case *Build:
		build = owner
	default:
	}

	_, err := p.admin.Exec(setup.Context(), grantsSQL(name, p.grantsOf(template)))
	require.NoError(setup, err)

	database := &Database{
		Name: name, Owner: nil, provider: p, creator: creator, build: build,
		connections: &connectionLimit{
			name: name, admin: p.admin,
			mu: sync.Mutex{}, charged: ownerConnections, limit: headroom * ownerConnections,
		},
		fixturesMu: sync.Mutex{}, fixtures: nil, fixturesRelease: nil, dropped: false,
	}
	setup.Cleanup(database.closeFixtures)

	database.Owner, err = pgx.Connect(setup.Context(), database.url(Owner).String())
	require.NoError(setup, err)

	owner := database.Owner
	cleanupContext := context.WithoutCancel(setup.Context())

	setup.Cleanup(func() { require.NoError(setup, owner.Close(cleanupContext)) })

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
		d.connections.release(1)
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
// goroutines. A call after the database was dropped fails. On a database of a
// build it is charged to the build lane and closed by the build's cleanups.
func (d *Database) Fixtures(setup Setup) *pgxpool.Pool {
	setup.Helper()

	switch caller := setup.(type) {
	case *testing.T:
		if !d.ofTest(caller) {
			return nil
		}

		return d.openFixtures(caller, func() func() {
			charge := d.hold(caller, d.creator, fixtureConnections)
			if charge == nil {
				return nil
			}

			return func() {
				d.connections.release(fixtureConnections)
				charge.end()
			}
		})
	case *Build:
		return d.openFixtures(caller, func() func() { return d.holdBuild(caller, fixtureConnections) })
	default:
		refuseSetup(setup, "Fixtures")

		return nil
	}
}

// Pool opens a pool of at most conns connections as login and closes it at
// cleanup. A test about two callers racing each other needs two connections:
// everything sharing one *pgx.Conn is serialized by the wire protocol before
// it reaches PostgreSQL. A build's pool is charged to the build lane and
// closed by the build's cleanups.
func (d *Database) Pool(setup Setup, login Login, conns int32) *pgxpool.Pool {
	setup.Helper()

	switch caller := setup.(type) {
	case *testing.T:
		return d.testPool(caller, login, conns)
	case *Build:
		return d.buildPool(caller, login, conns)
	default:
		refuseSetup(setup, "Pool")

		return nil
	}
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

// openFixtures opens the Fixtures pool once, charged by hold, which returns
// the charge's release or nil after it failed s.
func (d *Database) openFixtures(setup Setup, hold func() func()) *pgxpool.Pool {
	setup.Helper()

	d.fixturesMu.Lock()
	defer d.fixturesMu.Unlock()

	if d.dropped {
		d.refuse(setup, "pgtest: "+d.Name+" is dropped; its Fixtures pool was closed with it")

		return nil
	}

	if d.fixtures != nil {
		return d.fixtures
	}

	config, err := pgxpool.ParseConfig(d.poolURL(Owner, fixtureConnections))
	require.NoError(setup, err)

	pool, err := pgxpool.NewWithConfig(context.WithoutCancel(setup.Context()), config)
	require.NoError(setup, err)

	// A refused charge returns nil, and a failed limit change ends the test
	// or the build inside hold; either way the pool is closed on the way out.
	defer func() {
		if d.fixtures != pool {
			pool.Close()
		}
	}()

	release := hold()
	if release == nil {
		return nil
	}

	d.fixtures = pool
	d.fixturesRelease = release

	return d.fixtures
}

// ofTest reports whether t may connect to the database: a database of a
// build is the build's alone, and a test takes a copy of its template.
func (d *Database) ofTest(t *testing.T) bool {
	t.Helper()

	if d.build == nil {
		return true
	}

	d.provider.lanes.refuse(t, fmt.Sprintf("pgtest: %s asks for a connection to %s, a database of the build of %s; "+
		"a test copies a built template with CloneOf and connects to its copy", t.Name(), d.Name, d.build.key))

	return false
}

// refuse fails s with message: through the limiter for a test, so that a
// recorder sees it, or as the build's failure.
func (d *Database) refuse(setup Setup, message string) {
	setup.Helper()

	if t, ok := setup.(*testing.T); ok {
		d.provider.lanes.refuse(t, message)

		return
	}

	setup.Errorf("%s", message)
	setup.FailNow()
}

// testPool is Pool for a test: its DSN, charged to t until it ends.
func (d *Database) testPool(t *testing.T, login Login, conns int32) *pgxpool.Pool {
	t.Helper()

	dsn := d.DSN(t, login, conns)
	if dsn == "" {
		return nil
	}

	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	return pool
}

// buildPool is Pool for a build: charged to the build lane and closed by the
// build's cleanups.
func (d *Database) buildPool(b *Build, login Login, conns int32) *pgxpool.Pool {
	if conns < 1 {
		b.refuse(fmt.Sprintf("pgtest: a pool of %s declares %d connections; it needs at least one",
			d.Name, conns))
	}

	release := d.holdBuild(b, conns)

	config, err := pgxpool.ParseConfig(d.poolURL(login, conns))
	if err != nil {
		release()
		require.NoError(b, err)
	}

	pool, err := pgxpool.NewWithConfig(b.Context(), config)
	if err != nil {
		release()
		require.NoError(b, err)
	}

	b.Cleanup(func() {
		pool.Close()
		release()
	})

	return pool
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
	d.fixturesRelease()
}

// poolURL is the database's URL for login with pool_max_conns=conns.
func (d *Database) poolURL(login Login, conns int32) string {
	return poolURL(d.url(login), conns)
}

// url is the database's URL for login.
func (d *Database) url(login Login) *url.URL {
	return d.provider.databaseURL(d.Name, login)
}

// noProviderMessage is what a test asking for a database is told when no
// provider of its binary is started.
const noProviderMessage = "pgtest: no PostgreSQL provider is started in this test binary; " +
	"declare one with pgtest.Postgres and start it in TestMain with testinfra.Start"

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
		d.connections.release(conns)
		charge.end()
	})

	return true
}

// hold counts conns more connections that t asks for on the lane of owner and
// on the database, raising the database's CONNECTION LIMIT before any of them
// opens. It returns nil after it failed t.
func (d *Database) hold(t, owner *testing.T, conns int32) *claim {
	t.Helper()

	if !d.ofTest(t) {
		return nil
	}

	charge := d.provider.lanes.take(t, owner, amounts{databases: 0, connections: int(conns)}, useNone)
	if charge == nil {
		return nil
	}

	err := d.connections.reserve(t.Context(), conns)
	if err != nil {
		charge.release()
		t.Fatalf("pgtest: %v", err)
	}

	return charge
}

// connectionLimit is what a database is charged and the CONNECTION LIMIT it
// has, for a copy and for the shared database alike. The limit is twice the
// most that has been charged at once and is never lowered: PostgreSQL counts
// the backends of connections just closed against the limit until they have
// exited, so a lower limit could refuse a test's next login while they leave.
type connectionLimit struct {
	name  string
	admin *pgxpool.Pool

	mu      sync.Mutex
	charged int32
	limit   int32
}

// reserve counts conns more connections on the database and raises its
// CONNECTION LIMIT to twice the new count if that is above the limit it has.
// A failed raise leaves the count as it was.
func (c *connectionLimit) reserve(ctx context.Context, conns int32) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if headroom*(c.charged+conns) > c.limit {
		limit := headroom * (c.charged + conns)

		_, err := c.admin.Exec(ctx,
			"ALTER DATABASE "+pgx.Identifier{c.name}.Sanitize()+" CONNECTION LIMIT "+strconv.Itoa(int(limit)))
		if err != nil {
			return werr.Wrapf(err, "raise the connection limit of %s", c.name)
		}

		c.limit = limit
	}

	c.charged += conns

	return nil
}

// release stops counting conns connections on the database; the limit stays
// (connectionLimit).
func (c *connectionLimit) release(conns int32) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.charged -= conns
}
