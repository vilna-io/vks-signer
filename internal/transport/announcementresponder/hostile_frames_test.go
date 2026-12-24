package announcementresponder_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// unsupportedPayloads are the payloads the contract declares and this build
// does not handle: the backup inventory request and share restore.
func unsupportedPayloads() []protoreflect.Name {
	return []protoreflect.Name{"backup_inventory_request", "share_restore_request", "share_restore_bundle"}
}

// Whatever the Hub sends once the handshake is done, the process stays up and
// so does the session. Every frame here travels the real wire, the adapter's
// validation and decoding, and the session's reader: each payload this build
// does not handle, empty and breaking the contract's rules, is answered as
// unsupported; every other payload breaking the contract's rules, and a
// directory answer no lookup waits for, is refused as that one frame.
func TestNothingTheHubSendsAfterTheHandshakeEndsTheProcess(t *testing.T) {
	t.Parallel()

	relay, self := connectedOverTheWire(t)

	unsupported := 0

	for _, name := range unsupportedPayloads() {
		field := relaytest.HubFramePayload(t, name)
		relay.Send(t, relaytest.EmptyPayload(t, field))
		relay.Send(t, relaytest.RuleBreakingPayload(t, field))

		unsupported += 2
	}

	for _, field := range relaytest.HubFramePayloads(t) {
		name := field.Name()
		if name == "hub_hello" || name == "update_required" || isUnsupportedPayload(name) {
			// A hello or a refusal inside a session ends the session by
			// design (reader_test.go, lifecycle_test.go).
			continue
		}

		wire := relaytest.RuleBreakingPayload(t, field)
		if protovalidate.Validate(wire) != nil {
			relay.Send(t, wire)
		}
	}

	relay.Send(t, unmatchedDirectoryAnswer())
	relay.Send(t, laterContractFrame(t))

	unsupported++

	awaitUnsupportedOnTheWire(t, relay, unsupported)
	requireSameSession(t, relay, self)
	require.NoError(t, self.stop(t))
}

// A Hub sending refused frames as fast as it can buys a few log lines, not
// one per frame: each plane has its budget, and the frames are still read,
// answered or dropped one by one while the session carries on.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFloodOfRefusedFramesStaysInsideTheLogBudget(t *testing.T) {
	logs := captureLogs(t)

	relay, self := connectedOverTheWire(t)
	before := len(strings.Split(logs.String(), "\n"))

	const each = 40

	floods := []*relayv1.HubFrame{
		relaytest.RuleBreakingPayload(t, relaytest.HubFramePayload(t, "heartbeat")),
		relaytest.RuleBreakingPayload(t, relaytest.HubFramePayload(t, "relay_stored")),
		relaytest.RuleBreakingPayload(t, relaytest.HubFramePayload(t, "ceremony_abort")),
		unmatchedDirectoryAnswer(),
		relaytest.EmptyPayload(t, relaytest.HubFramePayload(t, "backup_inventory_request")),
		relaytest.EmptyPayload(t, relaytest.HubFramePayload(t, "backup_round_start")),
	}

	for range each {
		for _, frame := range floods {
			relay.Send(t, frame)
		}
	}

	relay.Send(t, laterContractFrame(t))
	awaitUnsupportedOnTheWire(t, relay, each+1)
	requireSameSession(t, relay, self)

	lines := len(strings.Split(logs.String(), "\n")) - before
	require.Less(t, lines, each, "%d refused frames earned %d log lines", each*len(floods), lines)
	require.NoError(t, self.stop(t))
}

// connectedOverTheWire is a supervisor over the real adapter, with its
// handshake against the contract's own server done.
func connectedOverTheWire(t *testing.T) (*relaytest.Relay, *harness) {
	t.Helper()

	relay := relaytest.Start(t)

	self := newHarness(t, nil, nil)
	self.pairings.endpoint = relay.Address()
	self.pairings.appear()
	self.expectSession(t)
	self.useDialer(
		t,
		entrypoint.NewHubDialer(hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
	)

	self.start(t)

	relay.AwaitConnection(t)

	hello := relay.ReceiveHello(t)
	relay.Send(t, relaytest.HubHelloFrame(self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).sign(t)))

	self.awaitStatus(t, announcementresponder.StatusConnected)

	return relay, self
}

// awaitUnsupportedOnTheWire reads what the signer sent until want
// UNSUPPORTED_MESSAGE answers have arrived, within wireWait: heartbeats keep
// every single read inside its patience, so only an overall deadline ends
// the wait for answers that never come.
func awaitUnsupportedOnTheWire(t *testing.T, relay *relaytest.Relay, want int) {
	t.Helper()

	deadline := time.Now().Add(wireWait)

	seen := 0
	for seen < want {
		if !time.Now().Before(deadline) {
			t.Fatalf("the signer sent %d of %d unsupported answers", seen, want)
		}

		frame := relay.Receive(t)
		if frame.WhichPayload() == relayv1.SignerFrame_ProtocolError_case &&
			frame.GetProtocolError().GetCode() == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSUPPORTED_MESSAGE {
			seen++
		}
	}
}

// requireSameSession fails if the process ended or the session was replaced.
func requireSameSession(t *testing.T, relay *relaytest.Relay, self *harness) {
	t.Helper()

	requireStillRunning(t, self)
	require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())

	select {
	case <-relay.Opened():
		t.Fatal("the session ended and the signer connected again")
	default:
	}
}

// unmatchedDirectoryAnswer answers a lookup the signer never made.
func unmatchedDirectoryAnswer() *relayv1.HubFrame {
	request := uuid.New()
	wire := &relayv1.HubFrame{}
	wire.SetSignerBundleResult(relayv1.SignerBundleResult_builder{
		RequestId: request[:],
		Error:     new(relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND),
	}.Build())

	return wire
}

// laterContractFrame is a frame whose payload is a case a later contract
// added: answered as unsupported, it marks that everything sent before it was
// read.
func laterContractFrame(t *testing.T) *relayv1.HubFrame {
	t.Helper()

	later := &relayv1.HubFrame{}
	raw := protowire.AppendTag(nil, 1000, protowire.BytesType)
	require.NoError(t, proto.Unmarshal(protowire.AppendBytes(raw, []byte("a later frame")), later))

	return later
}

func isUnsupportedPayload(name protoreflect.Name) bool {
	return slices.Contains(unsupportedPayloads(), name)
}

// A vault revision frame whose reaction answers nothing and fails nothing --
// a frame handled as ignored -- releases its key and sends nothing: the same
// frame later is worked again, and the session never answers either.
func TestAVaultFrameHandledWithNoAnswerSendsNothingAndReleasesItsKey(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	self.expectSession(t)

	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	notice := pairing.HubFrame{Kind: pairing.HubFrameControl, Control: &pairing.Control{
		Class:  pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{ManifestCanonical: []byte("a version"), Outcome: pairing.NoticeOutcomeProposed},
	}}

	for round := 1; round <= 2; round++ {
		stream.push(t, notice)
		require.Eventually(t, func() bool { return self.controls.finishedCount() == round },
			patience, tick/2, "the notice was not worked %d times", round)
	}

	require.Never(t, func() bool { return countFrames(stream, pairing.SignerFrameError) > 0 },
		10*tick, tick, "a reaction that answered nothing was answered anyway")
	require.Equal(t, 1, dialer.callCount(), "a reaction that answered nothing ended the session")
	requireStillRunning(t, self)
}
