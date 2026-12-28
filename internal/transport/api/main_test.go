package api_test

import (
	"testing"

	"github.com/getsentry/sentry-go"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(closeReporter), testinfra.Start(postgresServer))
}

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter() error {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return nil
}
