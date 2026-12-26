// Package relaytest is a Hub relay test double built on the relay contract's
// OWN generated server.
//
// It exists so the bytes on the wire are the published relay contract's rather
// than a second, hand-written idea of it, and so more than one package can
// drive the same double: the gRPC adapter's tests, and the session runtime's
// end-to-end test of that adapter composed underneath the supervisor.
//
// It is the one package besides internal/infrastructure/hubclient that imports
// the generated relay bindings, and that is deliberate — a double of the Hub's
// relay is written against the Hub's own server.
package relaytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	// patience bounds every wait a driving test makes on this double.
	patience = 10 * time.Second
	// lane is how many frames either direction may hold before a driving
	// test has to read them. It is generous on purpose: a test that filled it
	// would be measuring this double rather than the signer.
	lane = 64
)

// Relay serves one signer at a time over TLS with a fixture trust root.
type Relay struct {
	relayv1.UnimplementedSignerRelayServer

	transport credentials.TransportCredentials
	endOnce   sync.Once

	address  string
	server   *grpc.Server
	inbound  chan *relayv1.SignerFrame
	outbound chan *relayv1.HubFrame
	opened   chan struct{}
	ended    chan struct{}

	mu         sync.Mutex
	bundles    []*relayv1.SignerBundle
	resolved   [][][]byte
	resolveErr error

	// The support policy service on the same listener: what it answers, a
	// gate a test can hold it behind, and how many requests it received.
	policy         *relayv1.GetSupportPolicyResponse
	policyErr      error
	policyGate     chan struct{}
	policyRequests int
}

// Start listens on an ephemeral loopback port and serves until the test ends.
func Start(t *testing.T) *Relay {
	t.Helper()

	relay := &Relay{
		transport: nil, endOnce: sync.Once{},
		UnimplementedSignerRelayServer: relayv1.UnimplementedSignerRelayServer{},
		address:                        "",
		server:                         nil,
		inbound:                        make(chan *relayv1.SignerFrame, lane),
		outbound:                       make(chan *relayv1.HubFrame, lane),
		opened:                         make(chan struct{}, 1),
		ended:                          make(chan struct{}),
		mu:                             sync.Mutex{},
		bundles:                        nil,
		resolved:                       nil,
		resolveErr:                     nil,
		policy:                         nil,
		policyErr:                      nil,
		policyGate:                     nil,
		policyRequests:                 0,
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	relay.address = listener.Addr().String()
	serverTLS := selfSigned(t)
	certificate, err := x509.ParseCertificate(serverTLS.Certificates[0].Certificate[0])
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	var clientTLS tls.Config
	clientTLS.RootCAs = roots
	clientTLS.MinVersion = tls.VersionTLS13
	relay.transport = credentials.NewTLS(&clientTLS)
	relay.server = grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	relayv1.RegisterSignerRelayServer(relay.server, relay)
	relayv1.RegisterSignerSupportServiceServer(relay.server, supportService{
		UnimplementedSignerSupportServiceServer: relayv1.UnimplementedSignerSupportServiceServer{},
		relay:                                   relay,
	})

	served := make(chan struct{})

	go func() {
		defer close(served)

		_ = relay.server.Serve(listener)
	}()

	t.Cleanup(func() {
		relay.server.Stop()
		<-served
	})

	return relay
}

// Address is the host:port a signer dials.
func (r *Relay) Address() string { return r.address }

// Answer programs what the directory returns, whatever it is asked for. The
// double performs no lookup of its own: what a conforming Hub would answer is
// the driving test's decision, and the trust decision belongs to the signer.
func (r *Relay) Answer(bundles []*relayv1.SignerBundle) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.bundles = bundles
}

// AnswerError returns err for subsequent ResolveSigners requests without local
// classification, allowing tests to distinguish remote refusals from dial failures.
func (r *Relay) AnswerError(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.resolveErr = err
}

// Resolved reports every request the directory received, in order.
func (r *Relay) Resolved() [][][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([][][]byte(nil), r.resolved...)
}

// Credentials trusts only this fixture's certificate and keeps endpoint name validation.
func (r *Relay) Credentials() credentials.TransportCredentials { return r.transport.Clone() }

func (r *Relay) Connect(stream grpc.BidiStreamingServer[relayv1.SignerFrame, relayv1.HubFrame]) error {
	select {
	case r.opened <- struct{}{}:
	default:
	}

	go r.collect(stream)

	return r.deliver(stream)
}

// Opened signals each stream a signer opens after the last one a test
// awaited, for a test that must see that none was opened.
func (r *Relay) Opened() <-chan struct{} { return r.opened }

// AwaitConnection blocks until a signer has opened the stream.
func (r *Relay) AwaitConnection(t *testing.T) {
	t.Helper()

	select {
	case <-r.opened:
	case <-time.After(patience):
		t.Fatal("no signer opened the relay stream")
	}
}

// Receive returns the next frame the signer sent.
func (r *Relay) Receive(t *testing.T) *relayv1.SignerFrame {
	t.Helper()

	select {
	case frame := <-r.inbound:
		return frame
	case <-time.After(patience):
		t.Fatal("the signer sent no frame")

		return nil
	}
}

// Inbound is the lane Receive reads, for a test that routes what several
// signers send between them: a frame taken from it is not seen by Receive.
func (r *Relay) Inbound() <-chan *relayv1.SignerFrame { return r.inbound }

// ReceiveHello returns the next hello the signer sent, skipping past anything
// else on the way — a heartbeat can overtake nothing, but a test that asserted
// on frame zero would be asserting on scheduling.
func (r *Relay) ReceiveHello(t *testing.T) *relayv1.SignerHello {
	t.Helper()

	for range cap(r.inbound) {
		frame := r.Receive(t)
		if frame.WhichPayload() == relayv1.SignerFrame_SignerHello_case {
			return frame.GetSignerHello()
		}
	}

	t.Fatal("the signer never sent a hello")

	return nil
}

// Send queues one frame for the connected signer.
func (r *Relay) Send(t *testing.T, frame *relayv1.HubFrame) {
	t.Helper()

	select {
	case r.outbound <- frame:
	case <-time.After(patience):
		t.Fatal("the relay could not queue a frame for the signer")
	}
}

// End closes the stream from the Hub's side, which is an ordinary disconnect.
func (r *Relay) End() { r.endOnce.Do(func() { close(r.ended) }) }

// ServePolicy makes the support policy service answer with policy and
// signature, exactly as given: whether they verify is the signer's to decide.
// Until a test calls it, or ServePolicyError, the service answers
// UNIMPLEMENTED, as a Hub that does not offer it does.
func (r *Relay) ServePolicy(policy, signature []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.policy = relayv1.GetSupportPolicyResponse_builder{Policy: policy, IdentitySignature: signature}.Build()
	r.policyErr = nil
}

// ServePolicyError makes the support policy service fail with err.
func (r *Relay) ServePolicyError(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.policy = nil
	r.policyErr = err
}

// HoldPolicy makes every later policy request wait until the returned release
// is called, or until the request's own context ends. Release is safe to call
// more than once.
func (r *Relay) HoldPolicy() func() {
	gate := make(chan struct{})

	r.mu.Lock()
	r.policyGate = gate
	r.mu.Unlock()

	var once sync.Once

	return func() { once.Do(func() { close(gate) }) }
}

// PolicyRequests reports how many policy requests the service received.
func (r *Relay) PolicyRequests() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.policyRequests
}

// collect moves everything the signer sends onto the lane a driving test
// reads.
func (r *Relay) collect(stream grpc.BidiStreamingServer[relayv1.SignerFrame, relayv1.HubFrame]) {
	for {
		frame, err := stream.Recv()
		if err != nil {
			return
		}

		if frame.WhichPayload() == relayv1.SignerFrame_SignerBundleRequest_case {
			if !r.answerLookup(stream.Context(), frame.GetSignerBundleRequest()) {
				return
			}

			continue
		}

		select {
		case r.inbound <- frame:
		case <-stream.Context().Done():
			return
		}
	}
}

// deliver writes whatever a driving test queued, until the stream ends.
func (r *Relay) deliver(stream grpc.BidiStreamingServer[relayv1.SignerFrame, relayv1.HubFrame]) error {
	for {
		select {
		case frame := <-r.outbound:
			err := stream.Send(frame)
			if err != nil {
				return werr.Wrapf(err, "sending a frame to the signer")
			}
		case <-stream.Context().Done():
			return nil
		case <-r.ended:
			return nil
		}
	}
}

// selfSigned mints a loopback certificate explicitly trusted by the test client.
func selfSigned(t *testing.T) *tls.Config {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	//nolint:exhaustruct_v5 // a certificate template names only the fields it sets.
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake-hub"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)

	var config tls.Config

	//nolint:exhaustruct_v5 // a served certificate needs its chain and its key and nothing else.
	config.Certificates = []tls.Certificate{{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}}
	config.MinVersion = tls.VersionTLS13

	return &config
}

func (r *Relay) resolve(request *relayv1.SignerBundleRequest) *relayv1.HubFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = append(r.resolved, request.GetSignerIds())
	if status.Code(r.resolveErr) == codes.Unavailable {
		r.End()

		return nil
	}
	result := relayv1.SignerBundleResult_builder{RequestId: request.GetRequestId(), Response: nil, Error: nil}.Build()
	if r.resolveErr != nil {
		code := relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_INTERNAL
		if status.Code(r.resolveErr) == codes.NotFound {
			code = relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND
		}
		if status.Code(r.resolveErr) == codes.InvalidArgument {
			code = relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_INVALID_ARGUMENT
		}
		result.SetError(code)
	} else {
		result.SetResponse(relayv1.SignerBundleResponse_builder{Bundles: r.bundles}.Build())
	}
	frame := &relayv1.HubFrame{}
	frame.SetSignerBundleResult(result)

	return frame
}

// Connect is the contract's one bidirectional stream. It moves frames between
// the driving test and the wire and does no protocol work of its own: what a
// conforming Hub would answer is the test's decision, frame by frame.
func (r *Relay) answerLookup(ctx context.Context, request *relayv1.SignerBundleRequest) bool {
	response := r.resolve(request)
	if response == nil {
		return false
	}
	select {
	case r.outbound <- response:
		return true
	case <-ctx.Done():
		return false
	}
}

// supportService is the support policy service of the same double. It is a
// type of its own because the generated servers of two services cannot both be
// embedded in one value.
type supportService struct {
	relayv1.UnimplementedSignerSupportServiceServer

	relay *Relay
}

func (s supportService) GetSupportPolicy(
	ctx context.Context,
	_ *relayv1.GetSupportPolicyRequest,
) (*relayv1.GetSupportPolicyResponse, error) {
	s.relay.mu.Lock()
	s.relay.policyRequests++
	gate := s.relay.policyGate
	policy := s.relay.policy
	policyErr := s.relay.policyErr
	s.relay.mu.Unlock()

	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}

	switch {
	case policyErr != nil:
		return nil, policyErr
	case policy == nil:
		return nil, status.Error(codes.Unimplemented, "the support policy is not offered")
	default:
		return policy, nil
	}
}
