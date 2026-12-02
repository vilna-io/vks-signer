package bootstrap_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
)

func TestHubTransportVerifiedDefaultAndExplicitPlaintext(t *testing.T) {
	t.Parallel()
	verified, err := bootstrap.HubTransportCredentials(config.HubTransportConfig{Plaintext: false, CAFile: ""})
	require.NoError(t, err)
	require.Equal(t, "tls", verified.Info().SecurityProtocol)
	local, err := bootstrap.HubTransportCredentials(config.HubTransportConfig{Plaintext: true, CAFile: ""})
	require.NoError(t, err)
	require.Equal(t, "insecure", local.Info().SecurityProtocol)
	_, err = bootstrap.HubTransportCredentials(config.HubTransportConfig{Plaintext: true, CAFile: "ca.pem"})
	require.ErrorContains(t, err, "cannot be used")
}
func TestHubTransportRejectsUnreadableOrMalformedTrustFile(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.pem")
	_, err := bootstrap.HubTransportCredentials(config.HubTransportConfig{Plaintext: false, CAFile: missing})
	require.ErrorContains(t, err, "reading SIGNER_HUB_CA_FILE")
	require.NotContains(t, err.Error(), missing)
	malformed := filepath.Join(t.TempDir(), "malformed.pem")
	require.NoError(t, os.WriteFile(malformed, []byte("not certificates"), 0600))
	_, err = bootstrap.HubTransportCredentials(config.HubTransportConfig{Plaintext: false, CAFile: malformed})
	require.ErrorContains(t, err, "no usable certificates")
}
