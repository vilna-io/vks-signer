//nolint:testpackage // exercises the unexported verifiedTLSFailure classifier and builds the client through clientWithBudget.
package hubenrollment

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

type enrollmentServer struct {
	relayv1.UnimplementedSignerEnrollmentServiceServer

	endpoint string
	token    string
}

func (s *enrollmentServer) BeginEnrollment(
	_ context.Context,
	request *relayv1.BeginEnrollmentRequest,
) (*relayv1.BeginEnrollmentResponse, error) {
	s.token = request.GetToken()
	id := uuid.New()

	return relayv1.BeginEnrollmentResponse_builder{
		HubId:                id[:],
		HubIdentityPublicKey: make([]byte, 32),
		Endpoint:             new(s.endpoint),
		Challenge:            make([]byte, 32),
		ExpiresAtUnixMs:      new(time.Now().Add(time.Hour).UnixMilli()),
		IsCompleted:          new(false),
	}.Build(), nil
}
func startEnrollmentTLS(t *testing.T) (*enrollmentServer, *tls.Config) {
	t.Helper()

	return startEnrollmentTLSVersion(t, tls.VersionTLS13)
}

func startEnrollmentTLSVersion(t *testing.T, maxVersion uint16) (*enrollmentServer, *tls.Config) {
	t.Helper()
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(certSource.Close)
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var serverTLS tls.Config
	serverTLS.Certificates = certSource.TLS.Certificates
	serverTLS.MinVersion = tls.VersionTLS12
	serverTLS.MaxVersion = maxVersion
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&serverTLS)))
	handler := &enrollmentServer{endpoint: listener.Addr().String()}
	relayv1.RegisterSignerEnrollmentServiceServer(server, handler)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	var clientTLS tls.Config
	clientTLS.RootCAs = roots
	clientTLS.MinVersion = tls.VersionTLS13

	return handler, &clientTLS
}
func TestGRPCEnrollmentUsesSingleEndpoint(t *testing.T) {
	t.Parallel()
	handler, clientTLS := startEnrollmentTLS(t)
	client := clientWithBudget(time.Second)
	client.transport = credentials.NewTLS(clientTLS)
	response, err := client.Begin(t.Context(), handler.endpoint, "test-credential")
	require.NoError(t, err)
	require.Equal(t, handler.endpoint, response.RelayAddress)
	require.Equal(t, "test-credential", handler.token)
}
func TestTLSVerificationFailureStopsEnrollmentRetry(t *testing.T) {
	t.Parallel()
	handler, _ := startEnrollmentTLS(t)
	client := clientWithBudget(time.Second)
	_, err := client.Begin(t.Context(), handler.endpoint, "test-credential")
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient, "verified TLS failure must stop the current exchange")
	require.Empty(t, handler.token, "credential must not reach an untrusted TLS peer")
}

func TestTrustedCertificateWithWrongNameStopsEnrollmentRetry(t *testing.T) {
	t.Parallel()
	handler, clientTLS := startEnrollmentTLS(t)
	clientTLS.ServerName = "wrong-name.invalid"
	client := clientWithBudget(time.Second)
	client.transport = credentials.NewTLS(clientTLS)
	_, err := client.Begin(t.Context(), handler.endpoint, "test-credential")
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
	require.Empty(t, handler.token, "credential must not reach a peer with a mismatched name")
}

func TestTLSProtocolRejectionIsFinalBeforeCredentialReceipt(t *testing.T) {
	t.Parallel()
	handler, clientTLS := startEnrollmentTLSVersion(t, tls.VersionTLS12)
	client := clientWithBudget(time.Second)
	client.transport = credentials.NewTLS(clientTLS)
	_, err := client.Begin(t.Context(), handler.endpoint, "test-credential")
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
	require.Empty(t, handler.token)
	_, err = client.Complete(t.Context(), handler.endpoint, pairing.EnrollmentSubmission{Token: "test-credential"})
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
	require.NotContains(t, err.Error(), "test-credential")
}

func TestConnectionRefusalRemainsTransient(t *testing.T) {
	t.Parallel()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	endpoint := listener.Addr().String()
	require.NoError(t, listener.Close())
	_, err = clientWithBudget(time.Second).Begin(t.Context(), endpoint, "test-credential")
	require.ErrorIs(t, err, pairing.ErrEnrollmentTransient)
	require.NotContains(t, err.Error(), "test-credential")
}

func TestNetworkFailuresAreNotTLSRefusals(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		operation string
		failure   error
	}{
		{operation: "dial", failure: syscall.ECONNREFUSED},
		{operation: "read", failure: io.EOF},
		{operation: "write", failure: os.ErrDeadlineExceeded},
		{operation: "read", failure: context.Canceled},
	} {
		t.Run(test.operation, func(t *testing.T) {
			t.Parallel()
			failure := &net.OpError{Op: test.operation, Err: test.failure}
			require.False(t, verifiedTLSFailure(failure))
		})
	}
}
