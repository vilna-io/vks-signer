//nolint:testpackage // exercises the unexported Stream internals (newStream, the connection/inbound/done fields) over a scripted wire stream.
package hubclient

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The chain a refusal actually travels: protobuf in, this package's decoder,
// the session's reader, its writer, this package's encoder, protobuf out.
//
// Every other test of the optional key epoch drives one link of it. This one
// drives all of them, because the field's whole point is what the HUB reads —
// and between the decode that failed and the frame the Hub receives sit two
// packages that could each fill the absence in.

// wireStream is the gRPC bidi stream under a real hubclient.Stream: the test
// pushes what the Hub sends and reads what the signer wrote, both as the
// generated messages the wire carries.
type wireStream struct {
	grpc.ClientStream

	inbound chan *relayv1.HubFrame
	done    chan struct{}

	mu   sync.Mutex
	sent []*relayv1.SignerFrame
	// written is closed when the first frame after the hello arrives, which
	// is the refusal this test is about.
	written   chan struct{}
	writeOnce sync.Once
}

func newWireStream() *wireStream {
	return &wireStream{
		ClientStream: nil,
		inbound:      make(chan *relayv1.HubFrame, 8),
		done:         make(chan struct{}),
		mu:           sync.Mutex{}, sent: nil,
		written: make(chan struct{}), writeOnce: sync.Once{},
	}
}

func (w *wireStream) Send(frame *relayv1.SignerFrame) error {
	w.mu.Lock()
	w.sent = append(w.sent, frame)
	refusal := frame.GetProtocolError() != nil
	w.mu.Unlock()

	if refusal {
		w.writeOnce.Do(func() { close(w.written) })
	}

	return nil
}

func (w *wireStream) Recv() (*relayv1.HubFrame, error) {
	select {
	case frame := <-w.inbound:
		return frame, nil
	case <-w.done:
		return nil, io.EOF
	}
}

//nolint:nilnil // the grpc client-stream contract: no headers is not a failure.
func (*wireStream) Header() (metadata.MD, error) { return nil, nil }
func (*wireStream) Trailer() metadata.MD         { return nil }
func (*wireStream) CloseSend() error             { return nil }
func (*wireStream) Context() context.Context     { return context.Background() }
func (*wireStream) SendMsg(any) error            { return nil }
func (*wireStream) RecvMsg(any) error            { return nil }

func (w *wireStream) refusals() []*relayv1.ProtocolError {
	w.mu.Lock()
	defer w.mu.Unlock()

	out := make([]*relayv1.ProtocolError, 0, len(w.sent))

	for _, frame := range w.sent {
		if frame.GetProtocolError() != nil {
			out = append(out, frame.GetProtocolError())
		}
	}

	return out
}

func (w *wireStream) hello(t *testing.T) *relayv1.SignerHello {
	t.Helper()

	var hello *relayv1.SignerHello

	require.Eventually(t, func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()

		for _, frame := range w.sent {
			if frame.GetSignerHello() != nil {
				hello = frame.GetSignerHello()

				return true
			}
		}

		return false
	}, 10*time.Second, 5*time.Millisecond, "the signer never sent its hello")

	return hello
}

// A refusal for a frame whose PAYLOAD did not decode names no key epoch on the
// wire, and the absence survives every layer between the failure and the Hub.
//
// Epoch zero is the real epoch of every initial key generation, so a present
// zero here is not a smaller claim than a wrong one: it tells the Hub this
// signer read an epoch out of bytes it could not read at all, and the Hub
// correlates the refusal to work that has nothing to do with it.
func TestARefusalForAnUndecodableFrameCarriesNoKeyEpochToTheHub(t *testing.T) {
	t.Parallel()

	wire := newWireStream()
	hub := sessiontest.NewHub(t)

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.New())

	connection, err := grpc.NewClient(
		"passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)

	stream := newStream(connection, wire, func() {}, []pairing.BackendDescriptor{{
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, Curve: protocol.CurveSecp256k1,
		Backend: "cb-mpc-go", Version: "test",
	}})

	supervisor := announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       sessiontest.Dialer{Stream: stream},
		Pairings:     sessiontest.NewPairings(hub),
		Transactions: sessiontest.Transactions{},
		Identity:     sessiontest.Identity{SignerID: signerID, Public: public, Private: private},
		Control:      sessiontest.Silent{},
		MPC:          unusedRelayPlane{},
		Drain:        sessiontest.NoDrain{},
		Settings:     sessiontest.NewSettings(),
		Config:       sessiontest.Config(),
	}, nil)

	runContext, cancel := context.WithCancel(t.Context())
	tasks := taskgroup.New()
	tasks.Add(supervisor.Task(func() {}))

	finished := make(chan error, 1)
	go func() { finished <- tasks.Run(runContext) }()

	t.Cleanup(func() {
		cancel()
		close(wire.done)

		select {
		case shutdownErr := <-finished:
			t.Logf("Transport joined during cleanup: %v", shutdownErr)
		case <-time.After(30 * time.Second):
			t.Error("the transport did not stop")
		}
	})

	// The handshake, over the real codec in both directions.
	sent := wire.hello(t)
	answered := hub.Hello(signerID, sent.GetHubNonce())
	wire.inbound <- helloWire(t, answered)

	require.Eventually(t, func() bool {
		return supervisor.Status() == announcementresponder.StatusConnected
	}, 10*time.Second, 5*time.Millisecond, "the session never established")

	// A relay envelope whose message id is not a UUID: the routing fields
	// survive the failure, the signed header is never read, and the class the
	// decoder preserves is what makes an attempt-scoped answer possible at all.
	attemptID, accountID := uuid.New(), uuid.New()
	bad := &relayv1.HubFrame{}
	bad.SetMpcRelay(relayv1.RelayEnvelope_builder{
		MessageId: []byte{0x01, 0x02, 0x03},
		AttemptId: attemptID[:],
		AccountId: accountID[:],
		KeyEpoch:  new(uint64(0)),
	}.Build())

	wire.inbound <- bad

	select {
	case <-wire.written:
	case <-time.After(10 * time.Second):
		t.Fatal("the refusal never reached the wire")
	}

	refusals := wire.refusals()
	require.Len(t, refusals, 1)

	refusal := refusals[0]
	require.Equal(t, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_INVALID_ENVELOPE, refusal.GetCode())
	require.False(t, refusal.HasKeyEpoch(),
		"a frame this signer could not read was reported to the Hub as naming an epoch")

	// The labels the Hub needs to find its own frame are still there, which is
	// what makes the absence a decision rather than an empty answer.
	require.Equal(t, attemptID[:], refusal.GetAttemptId())
	require.Equal(t, accountID[:], refusal.GetAccountId())
}

func helloWire(t *testing.T, hello *pairing.HubHello) *relayv1.HubFrame {
	t.Helper()

	hubID, signerID := hello.HubID.UUID(), hello.SignerID.UUID()
	frame := &relayv1.HubFrame{}
	frame.SetHubHello(relayv1.HubHello_builder{
		HubId:                hubID[:],
		SignerId:             signerID[:],
		HubIdentityPublicKey: hello.HubIdentityPublicKey,
		Nonce:                hello.Nonce,
		SentAtUnixMs:         new(hello.SentAtUnixMs),
		ProtocolVersion:      new(uint64(hello.ProtocolVersion)),
		IdentitySignature:    hello.IdentitySignature,
	}.Build())

	return frame
}

// unusedRelayPlane is the relay plane for a test that drives no attempt: an
// undecodable frame is refused by the session itself and reaches no worker.
type unusedRelayPlane struct{}

func (unusedRelayPlane) Deliver(
	context.Context, pairing.Envelope,
) (*pairing.SignerFrame, error) {
	panic("an undecodable frame reached the relay plane")
}

func (unusedRelayPlane) Stored(context.Context, pairing.RelayReceipt) error {
	panic("an undecodable frame reached the relay plane")
}

func (unusedRelayPlane) Attach(workersannouncementresponder.Link) workersannouncementresponder.Attachment {
	return sessiontest.IdleAttachment{Withdrawn: nil}
}

func (unusedRelayPlane) Terminate(context.Context, pairing.ProtocolError) error {
	panic("an undecodable frame reached the relay plane")
}

func (unusedRelayPlane) ExtendLease(context.Context, ids.AttemptID, int64) error {
	panic("an undecodable frame reached the relay plane")
}

func (unusedRelayPlane) Abort(context.Context, pairing.CeremonyAbort) error {
	panic("an undecodable frame reached the relay plane")
}
