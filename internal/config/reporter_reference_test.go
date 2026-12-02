package config_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// The reporter environment must refuse a misspelled bucket under its public name.
func TestReporterEnvironmentRefusesUnknownBucket(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("SENTRY_ENVIRONMENT", "development")
	_, err := config.Load[config.APIEnv]()
	require.NoError(t, err, "the baseline must be valid before testing the reporter refusal")

	t.Setenv("SENTRY_ENVIRONMENT", "prod")
	_, err = config.Load[config.APIEnv]()
	require.ErrorContains(t, err, "SENTRY_ENVIRONMENT must be one of [development staging production]")
}
