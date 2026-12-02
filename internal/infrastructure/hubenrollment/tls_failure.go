package hubenrollment

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"

	"google.golang.org/grpc/credentials"
)

// verificationGuard records typed TLS refusals before grpc converts them to
// UNAVAILABLE. The state belongs to one RPC connection and stores no raw error.
type verificationGuard struct {
	credentials.TransportCredentials

	failed *atomic.Bool
}

func guardedTransport(transport credentials.TransportCredentials) *verificationGuard {
	return &verificationGuard{TransportCredentials: transport.Clone(), failed: &atomic.Bool{}}
}

func (g *verificationGuard) ClientHandshake(
	ctx context.Context,
	authority string,
	raw net.Conn,
) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := g.TransportCredentials.ClientHandshake(ctx, authority, raw)
	if verifiedTLSFailure(err) {
		g.failed.Store(true)
	}

	return conn, info, err
}
func (g *verificationGuard) Clone() credentials.TransportCredentials {
	return &verificationGuard{TransportCredentials: g.TransportCredentials.Clone(), failed: g.failed}
}
func verifiedTLSFailure(err error) bool {
	var verification *tls.CertificateVerificationError
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	var alert tls.AlertError

	return errors.As(err, &verification) || errors.As(err, &invalid) || errors.As(err, &unknown) ||
		errors.As(err, &hostname) ||
		errors.As(err, &record) ||
		errors.As(err, &alert) ||
		remoteTLSAlert(err)
}

// Go 1.27 TCP TLS wraps its private alert in net.OpError, unlike QUIC's
// exported tls.AlertError. Match operation metadata, never peer error prose.
func remoteTLSAlert(err error) bool {
	var operation *net.OpError
	if !errors.As(err, &operation) {
		return false
	}
	if operation == nil {
		return false
	}

	return operation.Op == "remote error"
}
