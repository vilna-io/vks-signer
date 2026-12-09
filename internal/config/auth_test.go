package config_test

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// authEnvironment is the smallest environment the API process loads: its two
// required variables and the origin list it refuses to run without.
func authEnvironment(overrides map[string]string) map[string]string {
	environment := map[string]string{
		"API_DATABASE_URL":         "postgres://api@localhost/vks",
		"SIGNER_DATA_DIR":          "/var/lib/vks-signer",
		"API_AUTH_ALLOWED_ORIGINS": "https://signer.example,http://localhost:5173",
	}
	maps.Copy(environment, overrides)

	return environment
}

func TestAuthConfigurationRequiresExplicitOriginsAndCoherentDurations(t *testing.T) {
	t.Parallel()

	_, err := loadFrom[config.APIEnv](authEnvironment(nil))
	require.NoError(t, err)

	for _, origins := range []string{
		"", "*", "null", "https://*.example", "https://example/path", "https://example/", "https://example?x=1",
		"https://user@example", "ftp://example", "https://example#fragment", "https://example:", "https://example:99999",
	} {
		_, err = loadFrom[config.APIEnv](authEnvironment(map[string]string{"API_AUTH_ALLOWED_ORIGINS": origins}))
		require.Error(t, err, "%q", origins)
	}

	for name, change := range map[string]map[string]string{
		"zero temporary password": {"API_AUTH_TEMP_PASSWORD_TTL": "0s"},
		"zero session":            {"API_AUTH_SESSION_TTL": "0s"},
		"zero idle":               {"API_AUTH_SESSION_IDLE_TTL": "0s"},
		"zero limited":            {"API_AUTH_LIMITED_SESSION_TTL": "0s"},
		"zero draft":              {"API_AUTH_TOTP_DRAFT_TTL": "0s"},
		"idle above session":      {"API_AUTH_SESSION_IDLE_TTL": "13h"},
		"limited above session":   {"API_AUTH_LIMITED_SESSION_TTL": "13h"},
		"limited above temporary": {"API_AUTH_TEMP_PASSWORD_TTL": "1m"},
		"draft above limited":     {"API_AUTH_TOTP_DRAFT_TTL": "1h"},
	} {
		_, err = loadFrom[config.APIEnv](authEnvironment(change))
		require.Error(t, err, name)
	}
}
