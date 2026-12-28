package announcementresponder_test

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/panics"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// useVaultSessions composes the supervisor anew with the vault plane behind
// it. It belongs before start, like the seams it sits beside.
func (h *harness) useVaultSessions(sessions announcementresponder.VaultSessions) {
	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       h.dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      h.controls,
		MPC:          h.mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Policy:       h.policy,
		Vault:        sessions,
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

func lineageRequest(vaultID ids.VaultID) pairing.SignerFrame {
	return pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultLineageRequest,
		LineageRequest: &pairing.VaultLineageRequest{VaultID: vaultID},
	}
}

// vaultAttach is one publication of a session to the vault plane: the link
// and the context it was published under.
type vaultAttach struct {
	ctx  context.Context //nolint:containedctx // recorded to assert the session's own lifetime.
	link workersannouncementresponder.Link
}

// The session publishes itself to the vault plane once, for exactly as long
// as it runs: what the plane sends reaches this session's wire, and once the
// session has ended the attachment is withdrawn and its link takes nothing.
func TestTheVaultStrandAttachesForTheSessionsLifetime(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		attached := make(chan vaultAttach, 1)
		withdrawn := make(chan struct{}, 1)

		sessions := announcementresponder.NewMockVaultSessions(t)
		sessions.EXPECT().Attach(mock.Anything, mock.Anything).
			Run(func(ctx context.Context, link workersannouncementresponder.Link) {
				attached <- vaultAttach{ctx: ctx, link: link}
			}).
			Return(sessiontest.IdleAttachment{Withdrawn: func() { withdrawn <- struct{}{} }}).Once()
		self.useVaultSessions(sessions)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		published := <-attached
		require.NotNil(t, published.link.Send, "the published session carries no outbound path")
		require.Empty(t, withdrawn, "the session was withdrawn while it was still live")

		vaultID := ids.VaultID(uuid.New())
		require.True(t, published.link.Send(lineageRequest(vaultID)))

		sent := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameVaultLineageRequest
		}, "the request never reached the Hub")
		require.Equal(t, vaultID, sent.LineageRequest.VaultID)

		require.NotNil(t, published.link.Await, "the published session carries no waiting path")

		paced := ids.VaultID(uuid.New())
		require.True(t, published.link.Await(t.Context(), lineageRequest(paced)))

		sent = awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameVaultLineageRequest && frame.LineageRequest.VaultID == paced
		}, "the waiting path never reached the Hub")
		require.Equal(t, paced, sent.LineageRequest.VaultID)

		_ = self.stop(t)

		takeSettled(t, withdrawn, "the ended session was never withdrawn from the vault plane")

		require.Error(t, published.ctx.Err(), "the plane was attached under a context that outlived the session")
		require.False(t, published.link.Send(lineageRequest(vaultID)), "an ended session's link still takes frames")
		require.False(t, published.link.Await(t.Context(), lineageRequest(vaultID)),
			"an ended session's waiting path still takes frames")
	})
}

// The waiting path parks on the writer, not on the workers' lane: with a Hub
// that stopped reading it waits until its own context ends, and the workers'
// lane keeps the room it had.
func TestTheVaultWaitingPathParksOnTheWriterAlone(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		attached := make(chan workersannouncementresponder.Link, 1)

		sessions := announcementresponder.NewMockVaultSessions(t)
		sessions.EXPECT().Attach(mock.Anything, mock.Anything).
			Run(func(_ context.Context, link workersannouncementresponder.Link) { attached <- link }).
			Return(sessiontest.IdleAttachment{Withdrawn: nil}).Once()
		self.useVaultSessions(sessions)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		link := <-attached

		stream.blockSends()

		waitCtx, stopWaiting := context.WithCancel(t.Context())
		parked := make(chan bool, 1)

		// The pump holds one frame in flight; the next waits on the writer.
		go func() {
			taken := true
			for taken {
				taken = link.Await(waitCtx, lineageRequest(ids.VaultID(uuid.New())))
			}

			parked <- true
		}()

		require.True(t, link.Send(lineageRequest(ids.VaultID(uuid.New()))),
			"a parked waiting path took the room of the workers' lane")

		stopWaiting()

		takeSettled(t, parked, "the waiting path did not end with its context")
	})
}

// A worker that asks through the vault link never waits for a Hub that has
// stopped reading: once the outbound lane is full, the link refuses at once.
func TestTheVaultLinkNeverWaitsOnASlowHub(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		attached := make(chan workersannouncementresponder.Link, 1)

		sessions := announcementresponder.NewMockVaultSessions(t)
		sessions.EXPECT().Attach(mock.Anything, mock.Anything).
			Run(func(_ context.Context, link workersannouncementresponder.Link) { attached <- link }).
			Return(sessiontest.IdleAttachment{Withdrawn: nil}).Once()
		self.useVaultSessions(sessions)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		link := <-attached

		stream.blockSends()

		refused := make(chan struct{})

		go func() {
			defer close(refused)

			// The lane holds the configured capacity and the pump one more in
			// flight; well past both, the link must have said no.
			for range 4 * (self.config.ControlQueueCapacity + 2) {
				if !link.Send(lineageRequest(ids.VaultID(uuid.New()))) {
					return
				}
			}
		}()

		takeSettled(t, refused, "the vault link waited on a Hub that stopped reading")

		require.False(t, link.Send(lineageRequest(ids.VaultID(uuid.New()))))
	})
}

// A session composed with no vault plane runs as before: nothing attaches
// and nothing is sent for it.
func TestASessionWithoutAVaultPlaneRuns(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.useVaultSessions(nil)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.NoError(t, self.stop(t))
	})
}

// panickingVaultStore is a vault plane store whose conflict read panics.
type panickingVaultStore struct{}

func (panickingVaultStore) RestoredVaults(context.Context) ([]ids.VaultID, error) { return nil, nil }

func (panickingVaultStore) Conflicts(context.Context) ([]vault.VaultConflict, error) {
	panic("a vault attach pass panicked")
}

// A panic in the vault plane's attach pass, which runs on a goroutine of its
// own, ends the process through the supervisor's own sequence, as a strand's
// panic does, rather than killing it where it stands: the supervisor returns
// the contained panic, the session's withdrawal returned, and nothing was
// retried as a network failure.
func TestAPanicInTheVaultAttachPassEndsTheProcessRatherThanCrashingIt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)
		self.useVaultSessions(workersannouncementresponder.NewVaultPlane(panickingVaultStore{}, time.Now))

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)

		err := self.failure(t)

		require.True(t, panics.Is(err), "the attach pass's panic did not end the process as a contained panic")
		require.ErrorContains(t, err, "a vault attach pass panicked")
		require.Equal(t, 1, dialer.callCount(), "the panic was retried as if it were a network failure")
	})
}
