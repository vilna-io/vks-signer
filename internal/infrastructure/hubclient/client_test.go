package hubclient_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
)

const dialBound = 5 * time.Second

// uuidBytes is one identifier as the wire carries it.
func uuidBytes(id ids.SignerID) []byte {
	raw := id.UUID()

	return raw[:]
}

// testDescriptors is one complete backend descriptor for the dialer's own
// tests, which are about the channel rather than about what the hello reports.
func testDescriptors() []pairing.BackendDescriptor {
	return []pairing.BackendDescriptor{{
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, Curve: protocol.CurveSecp256k1,
		Backend: "cb-mpc-go", Version: "cb-mpc/v0.0.0+cb-mpc-go/v0.0.0",
	}}
}

// The adapter against the contract's own generated server, over real TLS with
// a self-signed certificate: the shape a paired Hub actually serves. What a
// mapping test cannot show is that the two ends agree on the wire at all.
func TestTheAdapterSpeaksToTheContractsOwnServer(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	signerID := ids.SignerID(uuid.New())

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	defer func() { require.NoError(t, stream.Close()) }()

	relay.AwaitConnection(t)

	err = stream.Send(pairing.SignerFrame{
		Kind: pairing.SignerFrameHello,
		Hello: &pairing.SignerHello{
			SignerID: signerID, SessionGeneration: 41, IdentitySignature: []byte("signature"),
		},
	})
	require.NoError(t, err)

	hello := relay.ReceiveHello(t)
	require.Equal(t, signerID.UUID(), uuid.Must(uuid.FromBytes(hello.GetSignerId())))
	require.Equal(t, uint64(41), hello.GetSessionGeneration())

	answer := &relayv1.HubFrame{}
	answer.SetHeartbeat(relayv1.Heartbeat_builder{
		SignerId: hello.GetSignerId(), SessionGeneration: new(uint64(41)),
	}.Build())
	relay.Send(t, answer)

	received, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameHeartbeat, received.Kind)
	require.Equal(t, uint64(41), received.Heartbeat.SessionGeneration)
	require.Equal(t, signerID, received.Heartbeat.SignerID)
}

// Over the wire, as a newer Hub would send them: a frame whose payload is a
// case this contract does not declare passes validation and reads as the
// unknown kind, and a protocol error with no code keeps its class. Neither is
// the unmappable sentinel that ends the process.
func TestFramesANewerHubSendsReachTheSessionWithTheirClass(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	defer func() { require.NoError(t, stream.Close()) }()

	relay.AwaitConnection(t)

	later := &relayv1.HubFrame{}
	raw := protowire.AppendTag(nil, 1000, protowire.BytesType)
	require.NoError(t, proto.Unmarshal(protowire.AppendBytes(raw, []byte("a later frame")), later))
	relay.Send(t, later)

	received, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameUnknown, received.Kind)

	codeless := &relayv1.HubFrame{}
	codeless.SetProtocolError(relayv1.ProtocolError_builder{Message: new("no code")}.Build())
	relay.Send(t, codeless)

	received, err = stream.Recv()
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.HubFrameError, received.Kind)
}

// A hub hello that breaks the protobuf contract on the wire keeps its kind and
// reports the undecodable sentinel, never the unmappable one that ends the
// process: the session gives up the attempt and connects again.
func TestAHubHelloOutsideTheContractKeepsItsKindOnTheWire(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	defer func() { require.NoError(t, stream.Close()) }()

	relay.AwaitConnection(t)

	frame := &relayv1.HubFrame{}
	frame.SetHubHello(relayv1.HubHello_builder{HubId: []byte{1, 2, 3, 4, 5}}.Build())
	relay.Send(t, frame)

	received, err := stream.Recv()
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.HubFrameHello, received.Kind)
}

// A Hub that ends the stream reports an unwrapped io.EOF, which is what lets
// the session tell an ordinary end from a failure.
func TestAnEndedStreamReportsAnOrdinaryEnd(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	defer func() { require.NoError(t, stream.Close()) }()

	relay.AwaitConnection(t)
	relay.End()

	_, err = stream.Recv()

	require.ErrorIs(t, err, io.EOF, "an ended stream must report an ordinary end")
}

// gRPC connects lazily: opening a stream on a channel whose far end is not
// there succeeds immediately and fails at the first read. A supervisor built
// on that would report CONNECTED to a Hub that does not exist, so the dial
// bound is spent proving the far end answered.
func TestConnectingToNothingFailsInsideTheDialBound(t *testing.T) {
	t.Parallel()

	const bound = 300 * time.Millisecond

	// Port 1 on loopback is refused immediately on every platform this runs
	// on; the bound is what catches a platform where it is dropped instead.
	started := time.Now()
	_, err := hubclient.New(bound, testDescriptors()).Connect(t.Context(), "127.0.0.1:1")

	require.Error(t, err)
	require.Less(t, time.Since(started), 10*bound, "the dial was not bounded")
}

// The harder half of the same property. A refused port fails fast on its own,
// so it proves nothing about the bound; a listener that accepts the connection
// and then says nothing does -- the channel sits in CONNECTING, gRPC's own
// connect timeout is twenty seconds away, and only this adapter's own bound
// ends the wait.
func TestConnectingToASilentListenerFailsInsideTheDialBound(t *testing.T) {
	t.Parallel()

	const bound = 500 * time.Millisecond

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer func() { require.NoError(t, listener.Close()) }()

	accepted := make(chan net.Conn, 1)

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	t.Cleanup(func() {
		select {
		case conn := <-accepted:
			require.NoError(t, conn.Close())
		default:
		}
	})

	started := time.Now()
	_, err = hubclient.New(bound, testDescriptors()).Connect(t.Context(), listener.Addr().String())

	require.Error(t, err, "a listener that never speaks was reported as a live Hub session")
	require.Less(t, time.Since(started), 20*bound, "the dial was not bounded by this adapter")
}

// Close is idempotent and safe from any goroutine, because it is what unblocks
// a blocked read during shutdown.
func TestClosingTwiceIsHarmless(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	relay.AwaitConnection(t)

	require.NoError(t, stream.Close())
	require.NoError(t, stream.Close())
}

// A blocked read ends when the stream closes, which is how the shutdown
// sequence reaches a reader that is inside a read.
func TestClosingUnblocksABlockedRead(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	relay.AwaitConnection(t)

	unblocked := make(chan error, 1)

	go func() {
		_, recvErr := stream.Recv()
		unblocked <- recvErr
	}()

	require.NoError(t, stream.Close())

	select {
	case recvErr := <-unblocked:
		require.Error(t, recvErr)
	case <-time.After(dialBound):
		t.Fatal("a blocked read survived the stream closing")
	}
}

// The directory runs on the SAME channel as the stream,
// and it asks for exactly the identities it was given — no more, no
// fewer, in the order it was given them. A Hub that answers a different set is
// refused by pairing.VerifyRoster, but only if this call asked the question
// the roster check expects an answer to.
func TestTheDirectoryAsksForExactlyTheSignersItWasGiven(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	left := ids.SignerID(uuid.New())
	right := ids.SignerID(uuid.New())

	relay.Answer([]*relayv1.SignerBundle{
		relayv1.SignerBundle_builder{
			SignerId:            uuidBytes(left),
			IdentityPublicKey:   bytes.Repeat([]byte{1}, 32),
			EncryptionPublicKey: bytes.Repeat([]byte{2}, 32),
		}.Build(),
		relayv1.SignerBundle_builder{
			SignerId:            uuidBytes(right),
			IdentityPublicKey:   bytes.Repeat([]byte{3}, 32),
			EncryptionPublicKey: bytes.Repeat([]byte{4}, 32),
		}.Build(),
	})

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	t.Cleanup(func() { _ = stream.Close() })

	driveDirectory(t, stream)
	bundles, err := stream.ResolveSigners(t.Context(), []ids.SignerID{left, right})
	require.NoError(t, err)

	asked := relay.Resolved()
	require.Len(t, asked, 1)
	require.Equal(t, [][]byte{uuidBytes(left), uuidBytes(right)}, asked[0])

	require.Len(t, bundles, 2)
	require.Equal(t, left, bundles[0].SignerID)
	require.Equal(t, bytes.Repeat([]byte{1}, 32), []byte(bundles[0].IdentityPublicKey))
	require.Equal(t, bytes.Repeat([]byte{2}, 32), []byte(bundles[0].EncryptionPublicKey))
}

// A bundle nobody can name is refused outright rather than dropped: a shorter
// answer is indistinguishable from a Hub omitting a participant, and that is
// the one shape the roster check cannot tell apart from a broken response.
func TestADirectoryAnswerWithAMalformedIdentifierIsRefused(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	relay.Answer([]*relayv1.SignerBundle{
		relayv1.SignerBundle_builder{
			SignerId:            []byte{0x01, 0x02},
			IdentityPublicKey:   []byte("identity"),
			EncryptionPublicKey: []byte("encryption"),
		}.Build(),
	})

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	t.Cleanup(func() { _ = stream.Close() })

	driveDirectory(t, stream)
	bundles, err := stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})

	require.Error(t, err)
	require.Nil(t, bundles)
}

// A transport failure must retain its directory-unreachable classification through
// the actual gRPC client stack.
func TestAResolveTheHubNeverAnsweredIsDirectoryUnreachable(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	relay.AnswerError(status.Error(codes.Unavailable, "no connection is available"))

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	t.Cleanup(func() { _ = stream.Close() })

	driveDirectory(t, stream)
	bundles, err := stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})

	require.Nil(t, bundles)
	require.ErrorIs(t, err, pairing.ErrDirectoryUnreachable)
}

// An explicit remote refusal is not a connectivity failure. Classifying it as
// unreachable would incorrectly preserve an attempt that should terminate.
func TestAResolveTheHubAnsweredWithARefusalIsNotDirectoryUnreachable(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	relay.AnswerError(status.Error(codes.NotFound, "no such signer"))

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	t.Cleanup(func() { _ = stream.Close() })

	driveDirectory(t, stream)
	bundles, err := stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})

	require.Nil(t, bundles)
	require.Error(t, err)
	require.NotErrorIs(t, err, pairing.ErrDirectoryUnreachable,
		"a Hub answer the resolve call actually received was classified as an unreached connection")
}

// driveDirectory runs the adapter's one reader and writer, as the production session does.
func driveDirectory(t *testing.T, stream *hubclient.Stream) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{}, 2)
	source := stream
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			select {
			case <-ctx.Done():
				return
			case frame := <-source.DirectoryRequests():
				if stream.Send(frame) != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			_, err := stream.Recv()
			if err != nil {
				_ = stream.Close()

				return
			}
		}
	}()
	t.Cleanup(func() { cancel(); _ = stream.Close(); <-done; <-done })
}

// The stream receives frames up to the relay contract's message size limit,
// 4 MiB, and a larger frame fails the receive at the transport, which ends
// the stream, as the contract says.
func TestTheStreamReceivesFramesUpToTheContractsSizeLimit(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	stream, err := hubclient.NewWithTransport(dialBound, testDescriptors(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	defer func() { require.NoError(t, stream.Close()) }()

	relay.AwaitConnection(t)

	sized := func(size int) *relayv1.HubFrame {
		frame := &relayv1.HubFrame{}
		raw := protowire.AppendTag(nil, 1000, protowire.BytesType)
		raw = protowire.AppendBytes(raw, make([]byte, size))
		require.NoError(t, proto.Unmarshal(raw, frame))

		return frame
	}

	const limit = 4 << 20

	relay.Send(t, sized(limit-16))

	received, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameUnknown, received.Kind)

	relay.Send(t, sized(limit))

	_, err = stream.Recv()
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
}
