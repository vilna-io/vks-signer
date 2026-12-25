package announcementresponder_test

import (
	"bytes"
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

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// unsupportedPayloads are the payloads the contract declares and this build
// does not handle: the backup inventory request.
func unsupportedPayloads() []protoreflect.Name {
	return []protoreflect.Name{"backup_inventory_request"}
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

// Whatever restore frames a hub sends to a node that announced share
// restore, the process and the session stay up: malformed and oversized
// frames, a request whose manifest does not decode, a request for an
// account the node holds no base of, a bundle that matches no try, and a
// flood of bundles of one account past the backup lane's capacity. Every
// answer is an error frame naming an attempt, or nothing; no part and no
// attestation is sent; and the log stays within the budget.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestHostileRestoreFramesNeverEndTheProcess(t *testing.T) {
	logs := captureLogs(t)
	relay, self := connectedWithRestores(t)
	before := len(strings.Split(logs.String(), "\n"))

	for _, name := range []protoreflect.Name{"share_restore_request", "share_restore_bundle"} {
		field := relaytest.HubFramePayload(t, name)
		relay.Send(t, relaytest.EmptyPayload(t, field))
		relay.Send(t, relaytest.RuleBreakingPayload(t, field))
	}

	stranger := ids.AccountID(uuid.Must(uuid.NewV7()))

	oversized := restoreRequestOf(stranger, time.Now().Add(10*time.Minute))
	oversized.Manifest = bytes.Repeat([]byte{0x4d}, account.MaxManifestCanonicalBytes+1)
	relay.Send(t, relaytest.ShareRestoreRequestFrame(oversized))

	undecodable := restoreRequestOf(stranger, time.Now().Add(10*time.Minute))
	undecodable.Manifest = []byte(hostileBytes)
	relay.Send(t, relaytest.ShareRestoreRequestFrame(undecodable))

	relay.Send(t, relaytest.ShareRestoreRequestFrame(restoreRequestOf(stranger, time.Now().Add(10*time.Minute))))

	flooded := ids.AccountID(uuid.Must(uuid.NewV7()))
	for range 3 * self.config.BackupQueueCapacity {
		relay.Send(t, relaytest.ShareRestoreBundleFrame(unmatchedBundle(flooded)))
	}

	// The last request of the flooded account is answered only once every
	// frame of the account before it was handled; the lane may be full when
	// it is offered, so it is sent again until it is answered.
	var answered []*relayv1.SignerFrame

	deadline := time.Now().Add(wireWait)

	for marker := restoreRequestOf(flooded, time.Now().Add(-time.Minute)); ; {
		require.True(t, time.Now().Before(deadline), "the flooded account's last request was never answered")

		relay.Send(t, relaytest.ShareRestoreRequestFrame(marker))

		frame, done := receiveUntilAnswered(t, relay, marker.AttemptID, &answered)
		if done {
			require.Equal(t, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ATTEMPT_EXPIRED,
				frame.GetProtocolError().GetCode())

			break
		}

		marker.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	}

	// Besides the markers, only the request whose manifest does not decode
	// earns an error frame: every other frame decodes to nothing or is one
	// the node cannot judge.
	stale := 0

	for _, frame := range answered {
		require.False(t, frame.HasShareRestorePart(), "a hostile frame was answered with a part")
		require.False(t, frame.HasShareRestoreAttestation(), "a hostile frame was answered with an attestation")

		if !frame.HasProtocolError() {
			continue
		}

		refusal := frame.GetProtocolError()
		require.NotEmpty(t, refusal.GetAttemptId(), "an error frame names no attempt")

		if refusal.GetCode() == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ATTEMPT_EXPIRED {
			require.Equal(t, flooded.UUID().String(), uuidOf(t, refusal.GetAccountId()))

			continue
		}

		require.Equal(t, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT, refusal.GetCode())
		require.Equal(t, undecodable.AttemptID.UUID().String(), uuidOf(t, refusal.GetAttemptId()),
			"a frame other than the undecodable manifest's was answered with an error")

		stale++
	}

	require.Equal(t, 1, stale, "the request whose manifest does not decode was not answered once")

	requireSameSession(t, relay, self)
	require.NotContains(t, logs.String(), hostileBytes, "a log line names a byte the hub sent")

	lines := len(strings.Split(logs.String(), "\n")) - before
	require.Less(t, lines, 3*self.config.BackupQueueCapacity,
		"%d hostile restore frames earned %d log lines", 3*self.config.BackupQueueCapacity, lines)
	require.NoError(t, self.stop(t))
}

// unmatchedBundle is a well-formed bundle of accountID under a fresh attempt
// that no try of the node matches.
func unmatchedBundle(accountID ids.AccountID) pairing.RestoreBundle {
	signed := pairing.SignedArtifact{Canonical: []byte(hostileBytes), IdentitySignature: bytes.Repeat([]byte{1}, 64)}

	return pairing.RestoreBundle{
		AccountID: accountID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest:    transferManifestOf(accountID).Canonical(),
		Certificate: pairing.CertificateFrame{Canonical: []byte(hostileBytes), Acceptances: nil},
		Backup:      signed, Parts: []pairing.SignedArtifact{signed},
		RecoveryKeys: []pairing.SignedArtifact{signed, signed}, DeadlineUnixMs: time.Now().Add(time.Hour).UnixMilli(),
	}
}

// receiveUntilAnswered reads what the signer sends, keeping every frame,
// until the error frame naming attemptID arrives, reporting false when it
// did not arrive within a few heartbeats.
func receiveUntilAnswered(
	t *testing.T, relay *relaytest.Relay, attemptID ids.AttemptID, kept *[]*relayv1.SignerFrame,
) (*relayv1.SignerFrame, bool) {
	t.Helper()

	until := time.Now().Add(patience)
	wanted := attemptID.UUID()

	for time.Now().Before(until) {
		frame := relay.Receive(t)
		if frame.HasProtocolError() && bytes.Equal(frame.GetProtocolError().GetAttemptId(), wanted[:]) {
			return frame, true
		}

		*kept = append(*kept, frame)
	}

	return nil, false
}
