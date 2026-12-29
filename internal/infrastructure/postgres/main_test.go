package postgres_test

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them. Its shared database serves the tests
// that own their keys (newTestDatabaseOnShared).
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations", pgtest.WithShared())

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Start(postgresServer))
}

// newTestDatabaseOnShared is the package's shared database, for a test that
// mints every key it reads or writes, counts and lists only its own rows and
// runs nothing over the whole database: no sweep, eviction, node-wide bound,
// singleton, migration, DDL or lock another test could take.
func newTestDatabaseOnShared(t *testing.T) *testDatabase {
	t.Helper()

	shared := pgtest.Shared(t)

	return &testDatabase{clone: nil, shared: shared, name: shared.Name, owner: sharedConn(t, shared, pgtest.Owner)}
}

// sharedConn is one connection as login to the shared database, from a pool
// of one of the test's own, held until the test ends.
func sharedConn(t *testing.T, shared *pgtest.SharedDatabase, login pgtest.Login) *pgx.Conn {
	t.Helper()

	conn, err := shared.Pool(t, login, 1).Acquire(t.Context())
	require.NoError(t, err)
	t.Cleanup(conn.Release)

	return conn.Conn()
}
