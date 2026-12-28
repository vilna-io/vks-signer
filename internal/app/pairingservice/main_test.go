package pairingservice_test

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Start(postgresServer))
}
