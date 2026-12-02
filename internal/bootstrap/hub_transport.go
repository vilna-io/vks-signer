package bootstrap

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// HubTransportCredentials validates process transport configuration at startup.
// The enrollment credential cannot select plaintext or change certificate trust.
func HubTransportCredentials(cfg config.HubTransportConfig) (credentials.TransportCredentials, error) {
	if cfg.Plaintext {
		if cfg.CAFile != "" {
			return nil, fmt.Errorf(
				"SIGNER_HUB_CA_FILE cannot be used with SIGNER_HUB_PLAINTEXT: %w",
				errorz.BackendFailure,
			)
		}

		return insecure.NewCredentials(), nil
	}
	var tlsConfig tls.Config
	tlsConfig.MinVersion = tls.VersionTLS13
	if cfg.CAFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("loading system Hub TLS trust roots: %w", errorz.BackendFailure)
		}
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading SIGNER_HUB_CA_FILE: %w", errorz.BackendFailure)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("SIGNER_HUB_CA_FILE contains no usable certificates: %w", errorz.BackendFailure)
		}
		tlsConfig.RootCAs = roots
	}

	return credentials.NewTLS(&tlsConfig), nil
}
