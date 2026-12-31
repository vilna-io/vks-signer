package announcementresponder_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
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
// does not handle: none, since every payload has its handler. A payload
// placed here is answered as unsupported by the tests below.
func unsupportedPayloads() []protoreflect.Name {
	return nil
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
		laterContractFrame(t),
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

// wireWait bounds a wait for a frame on the real wire as a whole: heartbeats
// keep every single read inside its patience, so a frame that never comes
// would otherwise be waited for until the test binary's own timeout.
const wireWait = 4 * patience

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
//
// The fake counts the notice as worked inside its reaction, before the
// strand returns and the queue releases the key, and the same notice offered
// while its key is held merges into the one being worked, by design. So the
// second notice is offered once the bubble settled, as a hub repeats what is
// still due: by then the first reaction returned, and a key that was never
// released would leave the count at one.
func TestAVaultFrameHandledWithNoAnswerSendsNothingAndReleasesItsKey(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		notice := pairing.HubFrame{Kind: pairing.HubFrameControl, Control: &pairing.Control{
			Class: pairing.ControlVaultRevisionNotice,
			Notice: &pairing.VaultNotice{
				ManifestCanonical: []byte("a version"), Outcome: pairing.NoticeOutcomeProposed,
			},
		}}

		stream.push(t, notice)
		synctest.Wait()
		require.Equal(t, 1, self.controls.finishedCount(), "the notice was not worked")

		stream.push(t, notice)
		synctest.Wait()
		require.Equal(t, 2, self.controls.finishedCount(),
			"the same notice was never worked again: its key was not released")

		time.Sleep(10 * tick)
		synctest.Wait()
		require.Zero(t, countFrames(stream, pairing.SignerFrameError),
			"a reaction that answered nothing was answered anyway")
		require.Equal(t, 1, dialer.callCount(), "a reaction that answered nothing ended the session")
		requireStillRunning(t, self)
	})
}

// A key generation spends no key epoch, so the contract refuses a manifest
// at key epoch zero that lists a proof of a spent one: the frame is refused
// at the transport, no reaction runs for it, so no key generation starts,
// and the session stays up.
func TestProofsOnAKeyGenerationManifestAreRefused(t *testing.T) {
	t.Parallel()

	relay, self := connectedOverTheWire(t)

	accountID, attemptID := uuid.New(), uuid.New()
	wire := &relayv1.HubFrame{}
	wire.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attemptID[:],
		StartsAtUnixMs: new(time.Now().UnixMilli()), ManifestCanonical: []byte("account manifest"),
		KeyEpoch: new(uint64(0)), AttemptDeadlineUnixMs: new(time.Now().Add(time.Minute).UnixMilli()),
		SpentEpochProofs: []*relayv1.CertificateAcceptance{relayv1.CertificateAcceptance_builder{
			Canonical: []byte("a proof"), IdentitySignature: bytes.Repeat([]byte{1}, 64),
		}.Build()},
	}.Build())

	invalid, refused := errors.AsType[*protovalidate.ValidationError](protovalidate.Validate(wire))
	require.True(t, refused, "the contract admits proofs on a key generation manifest")
	require.Len(t, invalid.Violations, 1)
	require.Equal(t, "spent_epoch_proofs_only_for_transfer", invalid.Violations[0].Proto.GetRuleId())

	relay.Send(t, wire)
	relay.Send(t, laterContractFrame(t))

	// The frame of a later contract is answered only once everything sent
	// before it was read.
	awaitUnsupportedOnTheWire(t, relay, 1)
	require.Empty(t, self.controls.announced(), "a refused key generation manifest reached the reaction")
	requireSameSession(t, relay, self)
	require.NoError(t, self.stop(t))
}
