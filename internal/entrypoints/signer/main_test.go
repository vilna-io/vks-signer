package signer_test

import (
	"testing"

	"github.com/getsentry/sentry-go"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")

// Environment mutation requires serial tests.

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(closeReporter), testinfra.Start(postgresServer))
}

func TestRunLoadsOnlySignerConfiguration(t *testing.T) {
	const databaseSecret = "signer-bootstrap-secret-must-not-leak"

	t.Setenv("API_DATABASE_URL", "")
	// Ephemeral probe and metrics ports, so this test never fights the other
	// process's default or another run of this one for a fixed port: both
	// bind before the database failure this test drives toward.
	t.Setenv("HEALTH_PORT", "0")
	t.Setenv("METRICS_PORT", "0")
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer:"+databaseSecret+"@127.0.0.1:1/vks")
	t.Setenv("SIGNER_API_ADDRESS", "not-a-listen-address")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	err := signer.Run(t.Context())

	require.ErrorContains(t, err, "bootstrapping signer database")
	require.NotContains(t, err.Error(), "SIGNER_API_ADDRESS")
	require.NotContains(t, err.Error(), databaseSecret)
}

func TestRunWrapsSignerConfigurationFailure(t *testing.T) {
	t.Setenv("SIGNER_DATABASE_URL", "missing-scheme")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	err := signer.Run(t.Context())

	require.ErrorContains(t, err, "loading signer configuration")
	require.ErrorContains(t, err, "SIGNER_DATABASE_URL")
}

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter() error {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return nil
}
