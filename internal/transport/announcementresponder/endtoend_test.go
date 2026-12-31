package announcementresponder_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubsupport"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Everything above runs on an in-memory stream, which is what makes the
// classification tests deterministic. This one runs the SAME supervisor over
// the real gRPC adapter against the contract's own generated server: TLS with
// a self-signed certificate, protobuf on the wire, and a Hub hello signed the
// way a conforming Hub signs it.
//
// What it adds is the agreement no unit test can show — that the fencing, the
// signing, the mapping and the session cadence line up end to end.
//
// The tests in this file run over a real socket, so outside a synctest bubble:
// a goroutine blocked in a socket read never lets a bubble settle. Their waits
// are real, each on a channel the relay or a double closes, and patience is
// only their hang guard.
func TestTheSupervisorRunsAgainstTheContractsOwnRelayServer(t *testing.T) {
	t.Parallel()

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
	require.Equal(t, self.identity.meta.SignerID.UUID().String(),
		mustUUID(t, hello.GetSignerId()), "the wire hello names another signer")
	require.Equal(t, uint64(self.pairings.generation), hello.GetSessionGeneration())
	require.Equal(t, uint64(protocol.SignerProtocolV1), hello.GetProtocolVersion())
	require.Equal(t, testAnnouncement().Release.String(), hello.GetReleaseVersion())
	require.Len(t, hello.GetCapabilities(), len(testAnnouncement().Capabilities))

	// The Hub's own check over the real wire: the announcement verifies as
	// sent, and a release or capability list changed on the way does not.
	require.NoError(t, relaytest.VerifySignerHello(hello, self.identity.meta.IdentityPublicKey))

	tampered, ok := proto.Clone(hello).(*relayv1.SignerHello)
	require.True(t, ok)
	tampered.SetReleaseVersion("9.9.9")
	require.Error(t, relaytest.VerifySignerHello(tampered, self.identity.meta.IdentityPublicKey),
		"a Hub accepted a hello whose release changed after signing")

	tampered, ok = proto.Clone(hello).(*relayv1.SignerHello)
	require.True(t, ok)
	tampered.SetCapabilities(hello.GetCapabilities()[1:])
	require.Error(t, relaytest.VerifySignerHello(tampered, self.identity.meta.IdentityPublicKey),
		"a Hub accepted a hello whose capabilities changed after signing")
	require.Len(t, hello.GetHubNonce(), 32, "the wire hello carries no freshness challenge")
	require.Equal(t, defaultSignerName, hello.GetName(),
		"the announced name did not survive real protobuf")

	relay.Send(t, relaytest.HubHelloFrame(self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).
		answering(defaultSignerName, pairing.SignerNameAccepted).sign(t)))

	self.awaitStatus(t, announcementresponder.StatusConnected)

	// And the answer came back the same way, through the generated decoder.
	awaitOutside(t, self.changed, func() bool { return len(self.settings.recorded()) > 0 },
		"the Hub's answer never reached the settings row")
	require.Equal(t,
		hubNameAnswer{name: defaultSignerName, status: domainsettings.HubNameStatusAccepted},
		self.settings.recorded()[0])

	// The session is live: it beats on its own timer, over real protobuf.
	beat := receiveHeartbeat(t, relay)
	require.Equal(t, hello.GetSessionGeneration(), beat.GetSessionGeneration())

	// And it stops cleanly, closing the real channel underneath it.
	require.NoError(t, self.stop(t))
	require.Equal(t,
		[]string{"withdraw-readiness", "abort-native-mpc", "quarantine-material"},
		self.steps.recorded())
}

// A refusal travels the real wire as well: the Hub's UpdateRequired, signed
// with the pinned key over this attempt's challenge, decodes through the
// generated bindings and the adapter, verifies, is recorded, and switches the
// worker to the refused retry -- no second connection follows inside the
// ordinary backoff, and the process stays up.
func TestARefusalOverTheRealWireIsVerifiedAndSlowsTheRetry(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	self := newHarness(t, nil, nil)
	self.pairings.endpoint = relay.Address()
	self.pairings.appear()
	self.useDialer(
		t,
		entrypoint.NewHubDialer(hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
	)

	self.start(t)

	relay.AwaitConnection(t)

	hello := relay.ReceiveHello(t)
	shape := self.hub.refusal(self.identity.meta.SignerID, hello.GetHubNonce())
	relay.Send(t, relaytest.UpdateRequiredFrame(*shape.frame(t).UpdateRequired))

	awaitOutside(t, self.changed, func() bool { return len(self.support.recorded()) > 0 },
		"the refusal over the wire was not recorded")

	records := self.support.recorded()
	require.Equal(t, &pairing.SupportRefusal{
		MinimumRelease: shape.body.MinimumRelease,
		Reason:         shape.body.Reason,
		Detail:         shape.body.Detail,
	}, records[0].answer.Refusal)

	// The ordinary backoff in this suite is two ticks; the refused interval
	// is an hour. Nothing comes in a window ten times the ordinary backoff:
	// an absence has no event to wait on, so this window is real time.
	select {
	case <-relay.Opened():
		t.Fatal("a verified refusal over the wire was retried at the reconnect pace")
	case <-time.After(20 * tick):
	}

	// The refused attempt ended right after its record, long before the
	// window above closed, so the poll returns at once; it only keeps a
	// supervisor goroutine that a loaded runner delayed from failing the test.
	self.awaitStatus(t, announcementresponder.StatusBackoff)

	requireStillRunning(t, self)
	require.NoError(t, self.stop(t))
}

// The policy travels the real wire too: the contract's own SignerSupportService
// on the relay listener, the real adapter over the same TLS trust as the
// session, and the session's verification of what came back.
func TestThePolicyIsFetchedFromTheContractsOwnSupportService(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)

	self := newHarness(t, nil, nil)
	self.pairings.endpoint = relay.Address()
	self.pairings.appear()
	self.expectSession(t)

	served := self.hub.policy(t, 1_800_000_000_000)
	relay.ServePolicy(served.signed.Canonical, served.signed.IdentitySignature)

	self.policy = hubsupport.NewWithTransport(relay.Credentials())
	self.useDialer(
		t,
		entrypoint.NewHubDialer(hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
	)

	self.start(t)

	relay.AwaitConnection(t)

	hello := relay.ReceiveHello(t)
	relay.Send(t, relaytest.HubHelloFrame(self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).sign(t)))

	self.awaitStatus(t, announcementresponder.StatusConnected)
	awaitOutside(t, self.changed, func() bool { return self.support.storedPolicy() != nil },
		"the policy the relay served was never stored")
	require.Equal(t, served.signed, self.support.storedPolicy().Signed)
	require.Equal(t, 1, relay.PolicyRequests())

	require.NoError(t, self.stop(t))
}

func receiveHeartbeat(t *testing.T, relay *relaytest.Relay) *relayv1.Heartbeat {
	t.Helper()

	for range 32 {
		frame := relay.Receive(t)
		if frame.WhichPayload() == relayv1.SignerFrame_Heartbeat_case {
			return frame.GetHeartbeat()
		}
	}

	t.Fatal("the session never beat over the real wire")

	return nil
}

func mustUUID(t *testing.T, raw []byte) string {
	t.Helper()

	require.Len(t, raw, 16)

	parsed, err := uuidFromBytes(raw)
	require.NoError(t, err)

	return parsed
}

// endToEndBackends is one complete descriptor: the adapter drops incomplete
// entries and refuses a hello that would announce none, and this test is about
// the session rather than about the report.
func endToEndBackends() []pairing.BackendDescriptor {
	return []pairing.BackendDescriptor{{
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, Curve: protocol.CurveSecp256k1,
		Backend: "cb-mpc-go", Version: "cb-mpc/v0.0.0+cb-mpc-go/v0.0.0",
	}}
}

func TestDirectoryReplyBypassesBusyControlStrandsOnAuthenticatedStream(t *testing.T) {
	t.Parallel()
	relay := relaytest.Start(t)
	self := newHarness(t, nil, nil)
	self.controls.block = make(chan struct{})
	self.pairings.endpoint = relay.Address()
	self.pairings.appear()
	attached := make(chan workersannouncementresponder.Link, 1)
	self.mpc.EXPECT().
		Attach(mock.Anything).
		Run(func(link workersannouncementresponder.Link) { attached <- link }).
		Return(sessiontest.IdleAttachment{Withdrawn: nil}).
		Once()
	self.useDialer(
		t,
		entrypoint.NewHubDialer(hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
	)
	self.start(t)
	relay.AwaitConnection(t)
	hello := relay.ReceiveHello(t)
	relay.Send(
		t,
		relaytest.HubHelloFrame(
			self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).
				answering(defaultSignerName, pairing.SignerNameAccepted).
				sign(t),
		),
	)
	// The session attaches its MPC strand only after CONNECTED is published.
	var link workersannouncementresponder.Link

	select {
	case link = <-attached:
	case <-time.After(patience):
		t.Fatal("the connected session never attached its MPC strand")
	}

	require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	for index := range 2 {
		frame := &relayv1.HubFrame{}
		frame.SetVaultInvitation(relayv1.VaultInvitation_builder{ManifestCanonical: []byte{byte(index + 1)}}.Build())
		relay.Send(t, frame)
	}
	awaitOutside(t, self.changed, func() bool { return len(self.controls.announced()) == 2 },
		"the two invitations never reached the control strands")
	signerID := ids.SignerID(uuid.New())
	raw := signerID.UUID()
	relay.Answer(
		[]*relayv1.SignerBundle{
			relayv1.SignerBundle_builder{
				SignerId:            raw[:],
				IdentityPublicKey:   make([]byte, 32),
				EncryptionPublicKey: make([]byte, 32),
			}.Build(),
		},
	)
	// A lookup over the real socket: its wait is real, and a second bounds a
	// reply that has a loopback connection to cross.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	bundles, err := link.Directory.ResolveSigners(ctx, []ids.SignerID{signerID})
	require.NoError(t, err, "directory request/reply must use existing writer/reader while both control strands wait")
	require.Len(t, bundles, 1)
	require.Equal(t, signerID, bundles[0].SignerID)
	close(self.controls.block)
	require.NoError(t, self.stop(t))
}
