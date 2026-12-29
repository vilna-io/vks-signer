package announcementresponder_test

import (
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The relay plane answers through the same seam the control plane does, and
// the runtime's whole job on it is routing: hand the unit over, send back what
// came, and stay silent when nothing came.

// An admitted envelope earns its acknowledgement on the wire. Nothing else in
// this package could show it: the seam returns the frame and the session is
// what sends it, so a runtime that dropped the answer would leave the Hub
// redelivering an envelope this signer had already taken.
func TestAnAdmittedEnvelopeIsAcknowledgedOnTheWire(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		message := ids.MessageID(uuid.New())
		attempt := ids.AttemptID(uuid.New())

		answer := &pairing.SignerFrame{
			Kind:          pairing.SignerFrameRelayAccepted,
			RelayAccepted: &pairing.RelayReceipt{MessageID: message, AttemptID: attempt},
		}
		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := self.relayDeliveries(t, envelope, answer)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})

		takeSettled(t, delivered, "the envelope was never delivered")

		accepted := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameRelayAccepted
		}, "an admitted envelope was never acknowledged")

		require.Equal(t, message, accepted.RelayAccepted.MessageID)
		require.Equal(t, attempt, accepted.RelayAccepted.AttemptID,
			"an acknowledgement naming the wrong attempt completes nothing on the Hub")
	})
}

// A relay refusal carries this session's own identity, exactly as a control
// refusal does. The relay plane knows the attempt; only the session knows the
// connection.
func TestARelayRefusalCarriesThisSessionsIdentity(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		attempt := ids.AttemptID(uuid.New())

		answer := &pairing.SignerFrame{
			Kind: pairing.SignerFrameError,
			Error: &pairing.ProtocolError{
				Code: pairing.ErrorEnvelopeReplay, Message: "this message id already arrived",
				AttemptID: attempt,
			},
		}
		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := self.relayDeliveries(t, envelope, answer)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})

		takeSettled(t, delivered, "the envelope was never delivered")

		refusal := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorEnvelopeReplay
		}, "a relay refusal never reached the Hub")

		require.Equal(t, attempt, refusal.Error.AttemptID)
		require.Equal(t, self.identity.meta.SignerID, refusal.Error.SignerID, "the refusal names no signer")
		require.NotZero(t, refusal.Error.SessionGeneration, "the refusal names no session generation")
	})
}

// A relay reaction that answers nothing sends nothing. That silence is the
// contract for a saturated queue or an attempt that closed underneath the
// delivery: the Hub redelivers while the attempt is inside its deadline, and
// an acknowledgement here would tell it the message had been taken.
func TestASilentRelayReactionAcknowledgesNothing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := self.relayDeliveries(t, envelope, nil)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})

		takeSettled(t, delivered, "the envelope was never delivered")

		// Long enough for a frame to have been written if one were going to be.
		require.Never(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameRelayAccepted || frame.Kind == pairing.SignerFrameError {
					return true
				}
			}

			return false
		}, tick*4, tick/2, "a silent relay reaction still answered the Hub")
	})
}

// The session is published to the relay plane for its own life and no longer.
//
// It is what lets a native attempt outlive a reconnect: the plane keeps its
// attempts and its unconfirmed envelopes, and each new session hands it a way
// to send them again. A publication that was never withdrawn would leave a
// dead session's writer as the path every later envelope took.
func TestTheSessionIsPublishedToTheRelayPlaneForItsOwnLifeOnly(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		// This test pins the attach/withdraw pair itself, so it arms its own
		// expectation rather than the harness's session count: one publication,
		// whose withdrawal is an event the test can wait on.
		attached := make(chan workersannouncementresponder.Link, 1)
		withdrawn := make(chan struct{}, 1)
		self.mpc.EXPECT().Attach(mock.Anything).
			Run(func(link workersannouncementresponder.Link) { attached <- link }).
			Return(sessiontest.IdleAttachment{Withdrawn: func() { withdrawn <- struct{}{} }}).Once()

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		published := takeSettled(t, attached, "the connected session never attached its MPC strand")
		require.NotNil(t, published.Send, "the published session carries no outbound path")
		require.NotNil(t, published.Directory, "the published session carries no directory")
		require.Empty(t, withdrawn, "the session was withdrawn while it was still live")

		_ = self.stop(t)

		takeSettled(t, withdrawn, "the ended session was never withdrawn from the relay plane")
	})
}

// Directory lookup must use the session's existing gRPC channel rather than
// opening a separate connection.
func TestThePublishedDirectoryIsThisSessionsOwnChannel(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		attached := make(chan workersannouncementresponder.Link, 1)
		self.mpc.EXPECT().Attach(mock.Anything).
			Run(func(link workersannouncementresponder.Link) { attached <- link }).
			Return(sessiontest.IdleAttachment{Withdrawn: nil}).Once()

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		peer := ids.SignerID(uuid.New())

		link := takeSettled(t, attached, "the connected session never attached its MPC strand")

		_, err := link.Directory.ResolveSigners(t.Context(), []ids.SignerID{peer})
		require.NoError(t, err)

		require.Equal(t, [][]ids.SignerID{{peer}}, stream.resolvedIdentities(),
			"the lookup did not run on this session's own channel")
	})
}
