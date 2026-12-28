package api_test

import (
	"testing"

	"github.com/getsentry/sentry-go"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/entrypoints/api"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")

// Environment mutation requires serial tests. Bind probes and metrics to
// ephemeral ports so other local processes cannot affect startup results.

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(closeReporter), testinfra.Start(postgresServer))
}

func TestRunLoadsOnlyAPIConfiguration(t *testing.T) {
	const databaseSecret = "api-bootstrap-secret-must-not-leak"

	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api:"+databaseSecret+"@127.0.0.1:1/vks")
	t.Setenv("SIGNER_DATABASE_URL", "")
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:0")
	t.Setenv("HEALTH_PORT", "0")
	t.Setenv("METRICS_PORT", "0")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	err := api.Run(t.Context())

	require.ErrorContains(t, err, "bootstrapping api database")
	require.NotContains(t, err.Error(), "SIGNER_DATABASE_URL")
	require.NotContains(t, err.Error(), databaseSecret)
}

func TestRunWrapsAPIConfigurationFailure(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "missing-scheme")
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:0")
	t.Setenv("HEALTH_PORT", "0")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	err := api.Run(t.Context())

	require.ErrorContains(t, err, "loading api configuration")
	require.ErrorContains(t, err, "API_DATABASE_URL")
}

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter() error {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return nil
}

func TestEmptyOriginsFailsBeforeAnyInfrastructureOrOwnerMutation(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:1/unreachable")
	t.Setenv("SIGNER_DATA_DIR", t.TempDir())
	err := api.Run(t.Context())
	require.ErrorContains(t, err, "loading api configuration")
	require.ErrorContains(t, err, "API_AUTH_ALLOWED_ORIGINS")
	require.NotContains(t, err.Error(), "bootstrapping api database")
}
