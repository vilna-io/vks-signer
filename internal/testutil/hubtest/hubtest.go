// Package hubtest serves the generated short enrollment RPCs over trusted test TLS.
package hubtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

type Hub struct {
	relayv1.UnimplementedSignerEnrollmentServiceServer

	HubID            uuid.UUID
	IdentityKey      []byte
	Challenge        []byte
	RelayAddress     string
	ExpiresAtUnixMs  int64
	IsCompleted      bool
	CompleteHubID    *uuid.UUID
	CompleteKey      []byte
	CompleteRelay    string
	BeginRelay       string
	BeginExpires     *int64
	Status           codes.Code
	Message          string
	Delay            time.Duration
	URL              string
	LastPath         string
	Requests         int
	BeganWith        string
	CompletedWith    pairing.EnrollmentSubmission
	CompleteLosses   int
	CompleteRequests int
	mu               sync.Mutex
	transport        credentials.TransportCredentials
	rejectTLS        atomic.Bool
	TLSRefusals      atomic.Int32
}

func Usable(t *testing.T) *Hub {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	var hub Hub
	hub.HubID = uuid.New()
	hub.IdentityKey = public
	hub.Challenge = make([]byte, challengeBytes)
	hub.ExpiresAtUnixMs = time.Now().Add(time.Hour).UnixMilli()

	return &hub
}
func Start(t *testing.T, h *Hub) *Hub {
	t.Helper()
	certificateSource := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certificateSource.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(certificateSource.Certificate())
	certificateSource.Close()
	var serverTLS tls.Config
	serverTLS.Certificates = cert
	serverTLS.MinVersion = tls.VersionTLS13
	serverTLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if !h.rejectTLS.Load() {
			return nil, nil //nolint:nilnil // crypto/tls defines nil as retaining the initial configuration
		}
		h.TLSRefusals.Add(1)
		rejected := serverTLS.Clone()
		rejected.MinVersion = tls.VersionTLS12
		rejected.MaxVersion = tls.VersionTLS12
		rejected.GetConfigForClient = nil

		return rejected, nil
	}
	var clientTLS tls.Config
	clientTLS.RootCAs = roots
	clientTLS.MinVersion = tls.VersionTLS13
	h.transport = credentials.NewTLS(&clientTLS)
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	h.URL = listener.Addr().String()
	h.RelayAddress = h.URL
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&serverTLS)))
	relayv1.RegisterSignerEnrollmentServiceServer(server, h)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); <-stopped })

	return h
}
func (h *Hub) Credentials() credentials.TransportCredentials { return h.transport.Clone() }

func (h *Hub) BeginEnrollment(
	ctx context.Context,
	request *relayv1.BeginEnrollmentRequest,
) (*relayv1.BeginEnrollmentResponse, error) {
	h.mu.Lock()
	h.Requests++
	h.BeganWith = request.GetToken()
	h.LastPath = relayv1.SignerEnrollmentService_BeginEnrollment_FullMethodName
	h.mu.Unlock()
	err := h.wait(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := h.RelayAddress
	if h.BeginRelay != "" {
		endpoint = h.BeginRelay
	}
	expiry := h.ExpiresAtUnixMs
	if h.BeginExpires != nil {
		expiry = *h.BeginExpires
	}

	return relayv1.BeginEnrollmentResponse_builder{
		HubId:                h.HubID[:],
		HubIdentityPublicKey: h.IdentityKey,
		Endpoint:             new(endpoint),
		Challenge:            h.Challenge,
		ExpiresAtUnixMs:      new(expiry),
		IsCompleted:          new(h.IsCompleted),
	}.Build(), nil
}

func (h *Hub) CompleteEnrollment(
	ctx context.Context,
	request *relayv1.CompleteEnrollmentRequest,
) (*relayv1.CompleteEnrollmentResponse, error) {
	id, err := uuid.FromBytes(request.GetSignerId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid signer identifier")
	}
	h.mu.Lock()
	h.Requests++
	h.CompleteRequests++
	h.CompletedWith = pairing.EnrollmentSubmission{
		Token:               request.GetToken(),
		SignerID:            ids.SignerIDFromUUID(id),
		IdentityPublicKey:   request.GetIdentityPublicKey(),
		EncryptionPublicKey: request.GetEncryptionPublicKey(),
		SignedAtUnixMs:      request.GetSignedAtUnixMs(),
		ChallengeSignature:  request.GetChallengeSignature(),
	}
	h.LastPath = relayv1.SignerEnrollmentService_CompleteEnrollment_FullMethodName
	lost := h.CompleteRequests <= h.CompleteLosses
	h.mu.Unlock()
	err = h.wait(ctx)
	if err != nil {
		return nil, err
	}
	if lost {
		return nil, status.Error(codes.Unavailable, "commit acknowledgement lost")
	}
	hubID := h.HubID
	if h.CompleteHubID != nil {
		hubID = *h.CompleteHubID
	}
	key := h.IdentityKey
	if h.CompleteKey != nil {
		key = h.CompleteKey
	}
	endpoint := h.RelayAddress
	if h.CompleteRelay != "" {
		endpoint = h.CompleteRelay
	}

	return relayv1.CompleteEnrollmentResponse_builder{
		HubId:                hubID[:],
		HubIdentityPublicKey: key,
		Endpoint:             new(endpoint),
	}.Build(), nil
}

func (h *Hub) Observed() Observation {
	h.mu.Lock()
	defer h.mu.Unlock()

	return Observation{
		Requests:         h.Requests,
		CompleteRequests: h.CompleteRequests,
		LastPath:         h.LastPath,
		BeganWith:        h.BeganWith,
		CompletedWith:    h.CompletedWith,
	}
}

// RejectTLSProtocol makes subsequent connections negotiate only TLS 1.2.
func (h *Hub) RejectTLSProtocol() { h.rejectTLS.Store(true) }

func (h *Hub) wait(ctx context.Context) error {
	if h.Delay > 0 {
		timer := time.NewTimer(h.Delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return status.Error(codes.DeadlineExceeded, "exchange did not finish")
		case <-timer.C:
		}
	}
	if h.Status != codes.OK {
		return status.Error(h.Status, h.Message)
	}

	return nil
}

const challengeBytes = 32

// Observation is a synchronized snapshot of received enrollment requests.
type Observation struct {
	Requests         int
	CompleteRequests int
	LastPath         string
	BeganWith        string
	CompletedWith    pairing.EnrollmentSubmission
}
