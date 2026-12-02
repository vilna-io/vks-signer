package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

func TestAuthConfigurationRequiresExplicitOriginsAndCoherentDurations(t *testing.T) {
	t.Parallel()
	valid := config.AuthConfig{
		TempPasswordTTL:   24 * time.Hour,
		SessionTTL:        12 * time.Hour,
		SessionIdleTTL:    30 * time.Minute,
		LimitedSessionTTL: 10 * time.Minute,
		TOTPDraftTTL:      5 * time.Minute,
		AllowedOrigins:    []string{"https://signer.example", "http://localhost:5173"},
	}
	require.NoError(t, valid.Validate())
	for _, origins := range [][]string{nil, {"*"}, {"null"}, {"https://*.example"}, {"https://example/path"}, {"https://example/"}, {"https://example?x=1"}, {"https://user@example"}, {"ftp://example"}, {"https://example#fragment"}, {"https://example:"}, {"https://example:99999"}} {
		c := valid
		c.AllowedOrigins = origins
		require.Error(t, c.Validate(), "%v", origins)
	}
	for _, change := range []func(*config.AuthConfig){func(c *config.AuthConfig) { c.TempPasswordTTL = 0 }, func(c *config.AuthConfig) { c.SessionTTL = 0 }, func(c *config.AuthConfig) { c.SessionIdleTTL = 0 }, func(c *config.AuthConfig) { c.LimitedSessionTTL = 0 }, func(c *config.AuthConfig) { c.TOTPDraftTTL = 0 }, func(c *config.AuthConfig) { c.SessionIdleTTL = 13 * time.Hour }, func(c *config.AuthConfig) { c.LimitedSessionTTL = 13 * time.Hour }, func(c *config.AuthConfig) { c.TempPasswordTTL = time.Minute }, func(c *config.AuthConfig) { c.TOTPDraftTTL = time.Hour }} {
		c := valid
		change(&c)
		require.Error(t, c.Validate())
	}
}
