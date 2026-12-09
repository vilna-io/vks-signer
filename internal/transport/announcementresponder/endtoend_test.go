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

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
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
	require.Equal(t, uint64(1), hello.GetProtocolVersion())
	require.Len(t, hello.GetHubNonce(), 32, "the wire hello carries no freshness challenge")
	require.Equal(t, defaultSignerName, hello.GetName(),
		"the announced name did not survive real protobuf")

	relay.Send(t, hubHelloFrame(t, self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).
		answering(defaultSignerName, pairing.SignerNameAccepted).sign(t)))

	self.awaitStatus(t, announcementresponder.StatusConnected)

	// And the answer came back the same way, through the generated decoder.
	require.Eventually(t, func() bool { return len(self.settings.recorded()) > 0 },
		patience, tick/2, "the Hub's answer never reached the settings row")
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

// hubHelloFrame renders a product-shaped Hub hello onto the wire. The test
// builds it here rather than through the adapter, because the adapter maps
// only the direction a signer sends.
func hubHelloFrame(t *testing.T, hello pairing.HubHello) *relayv1.HubFrame {
	t.Helper()

	hubID := hello.HubID.UUID()
	signerID := hello.SignerID.UUID()

	frame := &relayv1.HubFrame{}
	frame.SetHubHello(relayv1.HubHello_builder{
		HubId:                hubID[:],
		SignerId:             signerID[:],
		HubIdentityPublicKey: hello.HubIdentityPublicKey,
		Nonce:                hello.Nonce,
		SentAtUnixMs:         new(hello.SentAtUnixMs),
		ProtocolVersion:      new(uint64(hello.ProtocolVersion)),
		IdentitySignature:    hello.IdentitySignature,
		SignerName:           new(hello.SignerName),
		SignerNameStatus:     signerNameStatusOnTheWire(hello.SignerNameStatus).Enum(),
	}.Build())

	return frame
}

// signerNameStatusOnTheWire is the one place a TEST has to speak the contract's
// name-status enum: the production adapter only ever decodes it, so there is no
// encoder to borrow.
func signerNameStatusOnTheWire(status pairing.SignerNameStatus) relayv1.SignerNameStatus {
	switch status {
	case pairing.SignerNameAccepted:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_ACCEPTED
	case pairing.SignerNameConflict:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_CONFLICT
	case pairing.SignerNameUnspecified:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED
	}

	return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED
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
		hubHelloFrame(
			t,
			self.hub.hello(self.identity.meta.SignerID, hello.GetHubNonce()).
				answering(defaultSignerName, pairing.SignerNameAccepted).
				sign(t),
		),
	)
	self.awaitStatus(t, announcementresponder.StatusConnected)
	link := <-attached
	for index := range 2 {
		frame := &relayv1.HubFrame{}
		frame.SetVaultInvitation(relayv1.VaultInvitation_builder{ManifestCanonical: []byte{byte(index + 1)}}.Build())
		relay.Send(t, frame)
	}
	require.Eventually(t, func() bool { return len(self.controls.announced()) == 2 }, patience, tick/2)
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
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	bundles, err := link.Directory.ResolveSigners(ctx, []ids.SignerID{signerID})
	require.NoError(t, err, "directory request/reply must use existing writer/reader while both control strands wait")
	require.Len(t, bundles, 1)
	require.Equal(t, signerID, bundles[0].SignerID)
	close(self.controls.block)
	require.NoError(t, self.stop(t))
}
