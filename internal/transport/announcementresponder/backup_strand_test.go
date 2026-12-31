package announcementresponder_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// useBackupSessions composes the supervisor anew with the backup plane
// behind it. It belongs before start, like the seams it sits beside.
func (h *harness) useBackupSessions(t *testing.T, session *fakeBackupSession) {
	t.Helper()

	h.useBackupSessionsBeside(t, h.mpc, session)
}

// useBackupSessionsBeside is useBackupSessions with mpc answering the relay
// lane.
func (h *harness) useBackupSessionsBeside(
	t *testing.T, mpc announcementresponder.MPCReactions, session *fakeBackupSession,
) {
	t.Helper()

	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       h.dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      h.controls,
		MPC:          mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Backup:       backupSessions{session: session},
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

// backupSessions is the backup plane as the supervisor sees it: every
// session attaches the one fake.
type backupSessions struct{ session *fakeBackupSession }

func (b backupSessions) Attach() workersannouncementresponder.BackupSession { return b.session }

// fakeBackupSession is the backup plane of one session as the strand sees
// it: every frame it was handed, and what it answers.
type fakeBackupSession struct {
	mu      sync.Mutex
	handled []pairing.BackupFrame
	handle  func(ctx context.Context, frame pairing.BackupFrame, call int) error
	reached chan pairing.BackupFrame
}

func newFakeBackupSession(
	handle func(ctx context.Context, frame pairing.BackupFrame, call int) error,
) *fakeBackupSession {
	return &fakeBackupSession{reached: make(chan pairing.BackupFrame, 2048), handle: handle}
}

func (f *fakeBackupSession) Handle(ctx context.Context, frame pairing.BackupFrame) error {
	f.mu.Lock()
	f.handled = append(f.handled, frame)
	call := len(f.handled)
	f.mu.Unlock()

	f.reached <- frame

	return f.handle(ctx, frame, call)
}

// handledCount is how many frames the strand handed the plane.
func (f *fakeBackupSession) handledCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.handled)
}

// awaitHandled takes the one more frame the strand handed the plane.
func (f *fakeBackupSession) awaitHandled(t *testing.T) pairing.BackupFrame {
	t.Helper()

	return takeSettled(t, f.reached, "the backup strand never handed the frame on")
}

// connectedWithBackups is a connected session whose backup plane is session.
func connectedWithBackups(
	t *testing.T, session *fakeBackupSession, tune func(*announcementresponder.Config),
) (*harness, *fakeDialer, *fakeStream) {
	t.Helper()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, tune)
	self.pairings.appear()
	self.expectMaybeSessions(t)
	self.useBackupSessions(t, session)

	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	return self, dialer, stream
}

// marker is a frame this build does not know: the session answers it as
// unsupported, so its answer on the wire says every frame before it was read
// and routed.
func marker(t *testing.T, stream *fakeStream) {
	t.Helper()

	before := countFrames(stream, pairing.SignerFrameError)
	stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameUnknown})
	synctest.Wait()
	require.Greater(t, countFrames(stream, pairing.SignerFrameError), before, "the marker was never answered")
}

// Nothing a try abort's handling does ends the process: the node's own
// failure leaves the session going on, and a panic ends that session alone;
// the supervisor connects again and the next session's strand takes aborts.
func TestHandlingATryAbortNeverEndsTheProcess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(_ context.Context, _ pairing.BackupFrame, call int) error {
				switch call {
				case 1:
					return errors.New("the node's own failure")
				case 3:
					panic("a backup handler panicked")
				default:
					return nil
				}
			},
		)

		self, dialer, stream := connectedWithBackups(t, session, nil)
		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).Return(nil).Maybe()

		stream.push(t, abortHubFrame(abortOf()))
		session.awaitHandled(t)

		carried := abortOf()
		stream.push(t, abortHubFrame(carried))
		require.Equal(t, carried.AttemptID, session.awaitHandled(t).Abort.AttemptID,
			"the session did not go on after a handler failed")

		// A session that ended after the failure would redial within one
		// backoff step, so that step passes before the dials are counted.
		time.Sleep(self.config.BackoffMax)
		synctest.Wait()
		require.Equal(t, 1, dialer.callCount(), "a handler failure ended the session")

		stream.push(t, abortHubFrame(abortOf()))
		session.awaitHandled(t)

		next := self.redialed(t, 1)
		requireStillRunning(t, self)

		self.handshake(t, next)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		after := abortOf()
		next.push(t, abortHubFrame(after))
		require.Equal(t, after.AttemptID, session.awaitHandled(t).Abort.AttemptID,
			"the next session did not handle try aborts")
		requireStillRunning(t, self)
		require.NoError(t, self.stop(t))
	})
}

// The lane's drops and the failures of try aborts each have a budget of
// their own: a hub flooding the lane spends the drops' eight lines and leaves
// the first failures spoken, eight of them, then one tally at the 1024th
// failure. No line echoes anything the hub sent.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestFailedTryAbortsAreLoggedWithinABudget(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		session := newFakeBackupSession(
			func(_ context.Context, _ pairing.BackupFrame, call int) error {
				if call == 1 {
					<-release
				}

				return errors.New("the database is away")
			})

		// Room for the abort being handled and the next one: an abort sent
		// once the last one reached the plane always finds its place.
		self, _, stream := connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupQueueCapacity = 2
		})
		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).Return(nil).Maybe()

		sent := make([]pairing.CeremonyAbort, 0, 1100)

		hostile := func() pairing.HubFrame {
			abort := abortOf()
			sent = append(sent, abort)

			return abortHubFrame(abort)
		}

		send := func(count int) {
			for range count {
				stream.push(t, hostile())
				session.awaitHandled(t)
			}

			synctest.Wait()
		}

		lines := func(text string) int { return strings.Count(logs.String(), text) }

		// The strand holds the first abort and the lane one more: the next 40
		// are dropped.
		send(1)
		stream.push(t, hostile())

		for range 40 {
			stream.push(t, hostile())
		}

		marker(t, stream)
		require.Equal(t, 8, lines("dropping the abort"), "the drops were not logged within their budget")
		require.Zero(t, lines("try abort failed"))

		close(release)
		session.awaitHandled(t)

		send(98)
		require.Equal(t, 8, lines("try abort failed"), "the failures were not logged within their budget")
		require.Zero(t, lines("keeps sending"))

		send(1024 - 100)
		require.Equal(t, 8, lines("try abort failed"))
		require.Equal(t, 1, lines("keeps sending"), "the 1024th failure was not reported exactly once")

		for line := range strings.SplitSeq(logs.String(), "\n") {
			for _, abort := range sent[:50] {
				require.NotContains(t, line, abort.AttemptID.String(), "a log line names the attempt the hub sent")
				require.NotContains(t, line, abort.AccountID.String(), "a log line names the account the hub sent")
			}

			require.NotContains(t, line, sent[0].AccountManifestHash, "a log line names the hash the hub sent")
		}
	})
}

// abortOf is the hub's abort of a fresh attempt the node holds nothing of.
func abortOf() pairing.CeremonyAbort {
	return pairing.CeremonyAbort{
		AttemptID:           ids.AttemptID(uuid.Must(uuid.NewV7())),
		AccountID:           ids.AccountID(uuid.New()),
		AccountManifestHash: "sha256:" + strings.Repeat("ab", 32),
	}
}

func abortHubFrame(abort pairing.CeremonyAbort) pairing.HubFrame {
	return pairing.HubFrame{Kind: pairing.HubFrameCeremonyAbort, CeremonyAbort: &abort}
}

// An abort reaches the MPC lane as it does in any build, and it is also
// offered to the backup strand as the abort of a try it may name: the abort
// of a live key generation still ends the native run, and the strand is
// handed the same abort.
func TestAnAbortOfALiveCeremonyKeepsItsPath(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		plane := newComposed(t, self)
		session := newFakeBackupSession(func(context.Context, pairing.BackupFrame, int) error { return nil })
		self.useBackupSessionsBeside(t, plane.worker, session)
		self.pairings.appear()
		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		abort := pairing.CeremonyAbort{
			AttemptID:           plane.binding.AttemptID,
			AccountID:           plane.binding.AccountID,
			AccountManifestHash: plane.binding.AccountManifestHash,
		}
		stream.push(t, abortHubFrame(abort))

		synctest.Wait()
		require.Len(t, plane.ended.taken(), 1, "the abort of a live key generation did not reach the MPC strand")

		_, err := plane.live.Receive(plane.peer.signerID)
		require.Error(t, err, "the native run kept waiting after the Hub declared the attempt over")

		offered := session.awaitHandled(t)
		require.Equal(t, pairing.BackupClassTryAbort, offered.Class)
		require.Equal(t, abort.AccountID, offered.AccountID)
		require.NotNil(t, offered.Abort)
		require.Equal(t, abort, *offered.Abort)
	})
}

// A hub flooding a session with aborts of attempts the node holds nothing of
// costs the backup strand at most the lane's capacity in lookups: the rest
// are dropped at the lane, within the lane's log budget and naming nothing
// the hub sent, and the MPC lane goes on serving envelopes.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFloodOfAbortsCostsAtMostTheQueue(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		session := newFakeBackupSession(
			func(_ context.Context, _ pairing.BackupFrame, call int) error {
				if call == 1 {
					<-release
				}

				return nil
			})

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		capacity := self.config.BackupQueueCapacity

		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).Return(nil).Maybe()

		delivered := make(chan pairing.Envelope, 1)
		self.mpc.EXPECT().Deliver(mock.Anything, mock.Anything).
			Run(func(_ context.Context, envelope pairing.Envelope) { delivered <- envelope }).Return(nil, nil).Once()

		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.useBackupSessions(t, session)
		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		sent := make([]pairing.CeremonyAbort, 0, 1000)

		first := abortOf()
		sent = append(sent, first)
		stream.push(t, abortHubFrame(first))
		session.awaitHandled(t)

		for range 999 {
			abort := abortOf()
			sent = append(sent, abort)
			stream.push(t, abortHubFrame(abort))
		}

		marker(t, stream)
		close(release)

		// The strand drains what the lane held; nothing else arrives.
		synctest.Wait()
		require.Equal(t, capacity, session.handledCount(), "the strand did not drain what the lane held")
		stream.push(t, envelopeFrame(0))
		takeSettled(t, delivered, "the MPC lane stopped serving envelopes after the flood")
		require.Equal(t, capacity, session.handledCount(),
			"more aborts reached the backup strand than the lane holds")

		drops := 0

		for line := range strings.SplitSeq(logs.String(), "\n") {
			if strings.Contains(line, "dropping the abort") {
				drops++
			}

			for _, abort := range sent {
				require.NotContains(t, line, abort.AttemptID.String(), "a log line names the attempt the hub sent")
				require.NotContains(t, line, abort.AccountID.String(), "a log line names the account the hub sent")
			}

			require.NotContains(t, line, first.AccountManifestHash, "a log line names the hash the hub sent")
		}

		require.Equal(t, 8, drops, "the dropped aborts were not logged within the lane's budget")
	})
}

// A try abort the node failed to handle is logged as what it is: no round,
// and nothing said to be due, since no hub repeats an abort and the try
// ends on its own when it is replaced or its window ends.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFailedTryAbortIsNotLoggedAsDue(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(context.Context, pairing.BackupFrame, int) error { return errors.New("the database is away") })

		self, _, stream := connectedWithBackups(t, session, nil)
		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).Return(nil).Maybe()

		abort := abortOf()
		stream.push(t, abortHubFrame(abort))
		session.awaitHandled(t)

		var line string

		requireSettled(t, func() bool {
			for candidate := range strings.SplitSeq(logs.String(), "\n") {
				if strings.Contains(candidate, "try abort failed") {
					line = candidate

					return true
				}
			}

			return false
		}, "the failed try abort was not logged")

		require.NotContains(t, line, "stays due", "a failed try abort was logged as due")
		require.NotContains(t, line, "round_id", "a failed try abort was logged with a round")
		require.NotContains(t, line, abort.AttemptID.String())
		require.NotContains(t, line, abort.AccountID.String())
		require.Contains(t, line, string(pairing.BackupClassTryAbort))
	})
}
