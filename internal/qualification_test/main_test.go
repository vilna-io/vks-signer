// Package qualification_test holds this service's large tests: proofs that only
// exist for a whole running process, here the API binary receiving a real
// SIGTERM. They run in their own task, `test:qualification`; `test` and
// `test:cover` leave this package out by path, and `check` compiles and links it
// on every change so it cannot rot unbuilt.
package qualification_test

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../database/postgres/migrations")

// TestMain starts the database server before the tests, stops it after them
// and carries the goroutine-leak barrier.
func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Start(postgresServer))
}
