package announcementresponder_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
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
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// unsupportedPayloads are the payloads the contract declares and this build
// does not handle: none, since the backup inventory request has its handler.
// A payload placed here is answered as unsupported by the tests below.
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
		relaytest.EmptyPayload(t, relaytest.HubFramePayload(t, "backup_inventory_request")),
		relaytest.EmptyPayload(t, relaytest.HubFramePayload(t, "backup_round_start")),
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
// second notice is pushed again, as a hub repeats what is still due, until it
// is worked: a key that was never released would leave the count at one
// however often it is pushed.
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

	stream.push(t, notice)
	require.Eventually(t, func() bool { return self.controls.finishedCount() == 1 },
		patience, tick/2, "the notice was not worked")

	deadline := time.After(patience)

	for self.controls.finishedCount() < 2 {
		stream.push(t, notice)

		select {
		case <-time.After(5 * tick):
		case <-deadline:
			t.Fatal("the same notice was never worked again: its key was not released")
		}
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

// Whatever inventory requests a hub sends to a node that announced share
// backups, the process and the session stay up: empty and rule-breaking
// requests decode to nothing and cost the budget nothing; requests for
// vaults the node holds no seat in are answered with nothing; and a flood of
// requests for accounts of the node's own vault is answered with one list
// each until the process's budget of inventory requests is spent, after
// which a request is dropped unanswered and logged within the budget. No log
// line names an id the hub sent.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestHostileInventoryRequestsNeverEndTheProcess(t *testing.T) {
	logs := captureLogs(t)
	relay, self, vaultID := connectedWithInventories(t)
	before := len(strings.Split(logs.String(), "\n"))

	field := relaytest.HubFramePayload(t, "backup_inventory_request")
	for range 20 {
		relay.Send(t, relaytest.EmptyPayload(t, field))
		relay.Send(t, relaytest.RuleBreakingPayload(t, field))
	}

	const strangers = 4

	named := make([]string, 0, strangers)

	for range strangers {
		stranger := ids.VaultID(uuid.Must(uuid.NewV7()))
		named = append(named, stranger.String())
		relay.Send(t, relaytest.BackupInventoryRequestFrame(stranger, ids.AccountID(uuid.Must(uuid.NewV7()))))
	}

	// The node's own vault, one account at a time: every request is answered
	// with an empty list until the budget is spent, and the requests for the
	// strangers' vaults, sent first, were served first.
	const budget = 128

	lists := 0

	for {
		require.LessOrEqual(t, lists, budget, "more lists were sent than the budget allows")

		accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
		named = append(named, accountID.String())
		relay.Send(t, relaytest.BackupInventoryRequestFrame(vaultID, accountID))

		if !awaitInventoryOf(t, relay, logs, accountID) {
			break
		}

		lists++
	}

	require.Equal(t, budget-strangers, lists, "the strangers' requests and the lists did not share one budget")

	requireSameSession(t, relay, self)

	for _, id := range named {
		require.NotContains(t, logs.String(), id, "a log line names an id the hub sent")
	}

	lines := len(strings.Split(logs.String(), "\n")) - before
	require.Less(t, lines, 40, "%d hostile inventory requests earned %d log lines", 40+strangers+budget, lines)
	require.NoError(t, self.stop(t))
}

// awaitInventoryOf reads what the signer sends until the inventory of
// accountID arrives, reporting true, or the drop of an inventory request
// past the budget is logged, reporting false. Any other list fails.
func awaitInventoryOf(
	t *testing.T, relay *relaytest.Relay, logs *syncBuffer, accountID ids.AccountID,
) bool {
	t.Helper()

	deadline := time.Now().Add(wireWait)
	wanted := accountID.UUID()

	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), `"reason":"inventory_too_soon"`) {
			return false
		}

		frame := relay.Receive(t)
		if !frame.HasBackupInventory() {
			continue
		}

		listed := frame.GetBackupInventory()
		require.True(t, bytes.Equal(wanted[:], listed.GetAccountId()), "a list of another account was sent")
		require.Empty(t, listed.GetBackups(), "a list of an account the node holds no copy of names copies")

		return true
	}

	t.Fatal("neither a list nor the drop of the request arrived")

	return false
}

// connectedWithInventories is a session over the real adapter of a node
// seated in a vault it joined, its hello announcing what this build
// announces, with the product's backup plane over a database of its own;
// it returns the vault.
func connectedWithInventories(t *testing.T) (*relaytest.Relay, *harness, ids.VaultID) {
	t.Helper()

	parties := backuptest.NewParties(t, 4)
	self := parties[3]
	first := backuptest.FirstVersionV2(t, parties[:3], backuptest.AnyTwo(parties[:3]))
	entry := backuptest.Successor(t, first, parties[:2], self, parties[2].ID)

	database := pgtest.New(t, migrationsFromHere)
	backuptest.StoreFinalSuccessor(t, database, self, entry)

	announcement, err := entrypoint.ProvideAnnouncement("v1.2.3", entrypoint.ProvideChainSet())
	require.NoError(t, err)

	relay, session := connectedWithPlane(t, self, composedBackupPlane(t, database, self, announcement), announcement)

	return relay, session, ids.VaultID(first.VaultID)
}

// Whatever self-test requests a hub sends a node that holds a try, the
// process and the session stay up: a challenge above key epoch zero that
// does not decode, a challenge past its bound, a challenge of an account
// the node does not hold, a quorum of six, a quorum with the holder the
// transfer removes, the attempt of the live try itself, a thousand
// requests of the try under fresh attempts, and a thousand aborts naming
// the self-tests. Every answer is an error frame or nothing, the log stays
// within its budgets, and no payload is answered as unsupported.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestHostileSelfTestFramesNeverEndTheProcess(t *testing.T) {
	logs := captureLogs(t)
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, b, lost := world.Parties[0], world.Parties[1], world.Parties[2]
	world.Replace(t, lost)

	relay, self := connectedAsFullNode(t, a)

	manifest := world.Manifest(1)
	tryAttempt := ids.AttemptID(uuid.Must(uuid.NewV7()))
	relay.Send(t, transferManifestFrame(manifest, tryAttempt, world.Account.Certificate.KeyEpoch,
		time.Now().Add(10*time.Minute).UnixMilli()))
	awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasKeyAttestation)

	before := len(strings.Split(logs.String(), "\n"))
	wire := collectWire(relay)
	deadline := time.Now().Add(2 * time.Minute).UnixMilli()
	quorum := sortedSigners(a.ID, b.ID)
	request := func(challenge []byte, attemptID ids.AttemptID, members ...ids.SignerID) *relayv1.HubFrame {
		return activationRequestFrame(challenge, attemptID, members, deadline)
	}
	honest := func(attemptID ids.AttemptID) []byte { return tryChallenge(t, world, manifest, attemptID).Canonical() }
	fresh := func() ids.AttemptID { return ids.AttemptID(uuid.Must(uuid.NewV7())) }

	const (
		floods     = 1000
		undecoding = 100
	)

	// Frames the node judges one by one: each refusal is awaited before the
	// next frame, so the floods below cannot crowd it out of the lane.
	removed := fresh()
	relay.Send(t, request(honest(removed), removed, sortedSigners(a.ID, lost.ID)...))
	requireRefusedOnTheWire(t, wire, removed, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT)

	relay.Send(t, request(honest(tryAttempt), tryAttempt, quorum...))
	requireRefusedOnTheWire(t, wire, tryAttempt, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT)

	relay.Send(t, request(bytes.Repeat([]byte{0x41}, account.MaxActivationChallengeCanonicalBytes+1),
		fresh(), quorum...))

	strangerAttempt := fresh()
	stranger := tryChallenge(t, world, manifest, strangerAttempt)
	stranger.AccountID = uuid.Must(uuid.NewV7())
	relay.Send(t, request(stranger.Canonical(), strangerAttempt, quorum...))

	six := make([]ids.SignerID, 0, 6)
	for range 6 {
		six = append(six, ids.SignerID(uuid.Must(uuid.NewV7())))
	}

	sixAttempt := fresh()
	relay.Send(t, request(honest(sixAttempt), sixAttempt, sortedSigners(six...)...))

	for range undecoding {
		relay.Send(t, request([]byte(hostileBytes), fresh(), quorum...))
	}

	flooded := make([]ids.AttemptID, 0, floods)

	for range floods {
		attemptID := fresh()
		flooded = append(flooded, attemptID)
		relay.Send(t, request(honest(attemptID), attemptID, quorum...))
	}

	for _, attemptID := range flooded {
		relay.Send(t, ceremonyAbortFrame(attemptID, world.Account.ID, manifest.Hash()))
	}

	// A request without a deadline is refused before the budget: once one
	// is answered, the control lane has reached it. The lane may be full
	// when it is offered, so it is sent again until it is refused, a tick
	// apart and at most resends times: a lane that never drains fails here.
	const resends = int(wireWait / tick)

	for sent, marker := 1, fresh(); ; sent, marker = sent+1, fresh() {
		require.LessOrEqual(t, sent, resends, "the control lane never took a request without a deadline")

		relay.Send(t, activationRequestFrame(honest(marker), marker, quorum, 0))

		refusal, answered := wire.awaitErrorFrame(marker, patience)
		require.True(t, answered, "a request without a deadline was not answered")

		if refusal.GetCode() == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT {
			break
		}

		time.Sleep(tick)
	}

	relay.Send(t, laterContractFrame(t))
	require.True(t, wire.awaitUnsupported(patience), "the frame of a later contract was never answered")
	requireSameSession(t, relay, self)
	require.Empty(t, unsupportedPayloads())
	require.NoError(t, self.stop(t))

	for _, frame := range wire.stop() {
		if !frame.HasProtocolError() {
			requireQuietFrame(t, frame)
		}
	}

	require.NotContains(t, logs.String(), hostileBytes, "a log line names a byte the hub sent")

	lines := len(strings.Split(logs.String(), "\n")) - before
	require.Less(t, lines, hostileSelfTestLogLines,
		"%d hostile self-test frames earned %d log lines", 2*floods+undecoding+6, lines)
}

// requireRefusedOnTheWire waits for the error frame naming attemptID and
// checks its code.
func requireRefusedOnTheWire(
	t *testing.T, wire *wireCollector, attemptID ids.AttemptID, code relayv1.ProtocolErrorCode,
) {
	t.Helper()

	refusal, answered := wire.awaitErrorFrame(attemptID, patience)
	require.True(t, answered, "the request was not answered")
	require.Equal(t, code, refusal.GetCode(),
		"the request was answered %v: %s", refusal.GetCode(), refusal.GetMessage())
}

// hostileSelfTestLogLines bounds the log lines of the hostile self-test
// frames above, two thousand and more: the budgets of the control lane's
// refusals and overloads, the self-test drop log, the relay lane's and the
// backup lane's, eight lines each and a tally, spent once, and a few lines
// of the session's own.
const hostileSelfTestLogLines = 64

// sortedSigners is signers in id order, as the hub sends a quorum.
func sortedSigners(signers ...ids.SignerID) []ids.SignerID {
	return slices.SortedFunc(slices.Values(signers), ids.SignerID.Compare)
}

// ceremonyAbortFrame is the hub's abort of attemptID of the account under
// manifestHash.
func ceremonyAbortFrame(attemptID ids.AttemptID, accountID ids.AccountID, manifestHash string) *relayv1.HubFrame {
	attempt, named := attemptID.UUID(), accountID.UUID()

	frame := &relayv1.HubFrame{}
	frame.SetCeremonyAbort(relayv1.CeremonyAbort_builder{
		AttemptId: attempt[:], AccountId: named[:], AccountManifestHash: []byte(manifestHash),
	}.Build())

	return frame
}

// wireCollector keeps everything a signer sends while a test floods it,
// so the relay's lane never fills behind a test that is still sending.
type wireCollector struct {
	mu     sync.Mutex
	frames []*relayv1.SignerFrame
	added  chan struct{}
	done   chan struct{}
	ended  sync.WaitGroup
}

// collectWire starts keeping what the signer on relay sends.
func collectWire(relay *relaytest.Relay) *wireCollector {
	collector := &wireCollector{
		mu: sync.Mutex{}, frames: nil, added: make(chan struct{}, 1), done: make(chan struct{}),
		ended: sync.WaitGroup{},
	}
	inbound := relay.Inbound()

	collector.ended.Go(func() {
		for {
			select {
			case frame := <-inbound:
				collector.mu.Lock()
				collector.frames = append(collector.frames, frame)
				collector.mu.Unlock()

				select {
				case collector.added <- struct{}{}:
				default:
				}
			case <-collector.done:
				return
			}
		}
	})

	return collector
}

// await waits up to within for a kept frame that found accepts.
func (c *wireCollector) await(within time.Duration, found func(*relayv1.SignerFrame) bool) bool {
	until := time.After(within)

	for {
		c.mu.Lock()
		hit := slices.ContainsFunc(c.frames, found)
		c.mu.Unlock()

		if hit {
			return true
		}

		select {
		case <-c.added:
		case <-until:
			return false
		}
	}
}

// awaitErrorFrame waits up to within for an error frame naming attemptID,
// and returns its error.
func (c *wireCollector) awaitErrorFrame(attemptID ids.AttemptID, within time.Duration) (*relayv1.ProtocolError, bool) {
	if !c.await(within, func(frame *relayv1.SignerFrame) bool { return namesAttempt(frame, attemptID) }) {
		return nil, false
	}

	return c.errorFor(attemptID)
}

// awaitUnsupported waits up to within for an UNSUPPORTED_MESSAGE answer.
func (c *wireCollector) awaitUnsupported(within time.Duration) bool {
	return c.await(within, func(frame *relayv1.SignerFrame) bool {
		return frame.GetProtocolError().GetCode() == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSUPPORTED_MESSAGE
	})
}

// errorFor is the first kept error frame naming attemptID.
func (c *wireCollector) errorFor(attemptID ids.AttemptID) (*relayv1.ProtocolError, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, frame := range c.frames {
		if namesAttempt(frame, attemptID) {
			return frame.GetProtocolError(), true
		}
	}

	return nil, false
}

// stop ends the keeping and returns every frame kept.
func (c *wireCollector) stop() []*relayv1.SignerFrame {
	close(c.done)
	c.ended.Wait()

	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.frames)
}

func namesAttempt(frame *relayv1.SignerFrame, attemptID ids.AttemptID) bool {
	wanted := attemptID.UUID()

	return frame.HasProtocolError() && bytes.Equal(frame.GetProtocolError().GetAttemptId(), wanted[:])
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

// Proofs of a spent key epoch a hostile hub names beside a transfer earn
// the frame its error frame and nothing more: a manifest with five proofs of
// random bytes; a manifest at a key epoch the contract allows and the node
// refuses, beside a valid proof that raises nothing, which is told after the
// node's stored acceptance; and a request whose proof is of another
// account. The session stays up, and no try or audit event is stored.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestHostileProofsCostTheirFrameAnErrorFrame(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, b, lost := world.Parties[0], world.Parties[1], world.Parties[2]
	seat := world.SeatOf(t, lost)
	world.Replace(t, lost)

	relay, session := connectedAsTransferNode(t, a)
	deadline := time.Now().Add(10 * time.Minute).UnixMilli()
	base := world.Account.Certificate.KeyEpoch
	events := rowCount(t, a, "SELECT count(*) FROM audit_events")

	random := make([]pairing.SignedArtifact, 0, account.MaxSpentEpochProofs)
	for range account.MaxSpentEpochProofs {
		random = append(random, pairing.SignedArtifact{
			Canonical: randomBytes(t, account.MaxAcceptanceBytes/2), IdentitySignature: randomBytes(t, 64),
		})
	}

	noise := ids.AttemptID(uuid.Must(uuid.NewV7()))
	frame := transferManifestFrame(world.Manifest(1), noise, base, deadline)
	frame.GetAccountManifest().SetSpentEpochProofs(relaytest.SpentEpochProofs(random))
	relay.Send(t, frame)
	requireStaleOnTheWire(t, relay, noise)

	far := ids.AttemptID(uuid.Must(uuid.NewV7()))
	frame = transferManifestFrame(world.Manifest(40), far, base, deadline)
	frame.GetAccountManifest().SetSpentEpochProofs(relaytest.SpentEpochProofs([]pairing.SignedArtifact{
		transfertest.SpentEpochProof(t, b.Party, world.Account.ID, 2),
	}))
	relay.Send(t, frame)

	told := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasCertificateAcceptance).GetCertificateAcceptance()
	stored, found, err := postgres.NewAcceptanceRepo(a.Owner).Get(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "the node holds no acceptance of the account")

	mark, err := artifact.Decode(stored.Bytes)
	require.NoError(t, err)
	require.Equal(t, mark.Canonical, told.GetCanonical(), "the told mark is not the stored acceptance")
	require.Equal(t, mark.IdentitySignature, told.GetIdentitySignature())
	requireStaleOnTheWire(t, relay, far)

	request := pairing.RestoreRequest{
		AccountID: world.Account.ID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest: world.Manifest(1).Canonical(), Seat: seat, BackupHash: heldCopyHash(t, a, world.Account.ID, seat),
		DeadlineUnixMs: deadline, IncludeBackup: false, Certificate: nil,
		SpentEpochProofs: []pairing.SignedArtifact{
			transfertest.SpentEpochProof(t, b.Party, ids.AccountID(uuid.Must(uuid.NewV7())), 2),
		},
	}
	relay.Send(t, relaytest.ShareRestoreRequestFrame(request))
	requireStaleOnTheWire(t, relay, request.AttemptID)

	require.Zero(t, rowCount(t, a, "SELECT count(*) FROM transfer_tries"), "a refused frame stored a try")
	require.Equal(t, events, rowCount(t, a, "SELECT count(*) FROM audit_events"), "a refused frame was audited")
	requireSameSession(t, relay, session)
	require.NoError(t, session.stop(t))
}

// requireStaleOnTheWire waits, past what a quiet session sends, for the
// STALE_ATTEMPT error frame naming attemptID.
func requireStaleOnTheWire(t *testing.T, relay *relaytest.Relay, attemptID ids.AttemptID) {
	t.Helper()

	wanted := attemptID.UUID()
	refusal := awaitOnlySignerFrame(t, relay, func(frame *relayv1.SignerFrame) bool {
		return frame.HasProtocolError() && bytes.Equal(frame.GetProtocolError().GetAttemptId(), wanted[:])
	}).GetProtocolError()
	require.Equal(t, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT, refusal.GetCode(),
		"the frame was answered %v: %s", refusal.GetCode(), refusal.GetMessage())
}

// randomBytes is n bytes from the system's random source.
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	value := make([]byte, n)
	_, err := rand.Read(value)
	require.NoError(t, err)

	return value
}
