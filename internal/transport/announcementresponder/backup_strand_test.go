package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// backupAnnouncement is what a build that announces share backups says in
// its hello.
func backupAnnouncement() pairing.Announcement {
	announcement := testAnnouncement()
	announcement.Capabilities = append(announcement.Capabilities, support.AccountBackupV1)
	slices.Sort(announcement.Capabilities)

	return announcement
}

// restoreAnnouncement is what a build that announces share backups and
// share restore says in its hello.
func restoreAnnouncement() pairing.Announcement {
	announcement := backupAnnouncement()
	announcement.Capabilities = append(announcement.Capabilities, support.AccountRestoreV1)
	slices.Sort(announcement.Capabilities)

	return announcement
}

// useBackupSessions composes the supervisor anew with the backup plane
// behind it, under a hello with the given announcement. It belongs before
// start, like the seams it sits beside.
func (h *harness) useBackupSessions(t *testing.T, session *fakeBackupSession, announcement pairing.Announcement) {
	t.Helper()

	h.useBackupSessionsBeside(t, h.mpc, session, announcement)
}

// useBackupSessionsBeside is useBackupSessions with mpc answering the relay
// lane.
func (h *harness) useBackupSessionsBeside(
	t *testing.T, mpc announcementresponder.MPCReactions, session *fakeBackupSession,
	announcement pairing.Announcement,
) {
	t.Helper()

	sessions := announcementresponder.NewMockBackupSessions(t)
	sessions.EXPECT().Attach(mock.Anything).
		RunAndReturn(func(workersannouncementresponder.Link) workersannouncementresponder.BackupSession {
			session.attaches.Add(1)

			return session
		}).Maybe()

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
		Backup:       sessions,
		Config:       h.config,
		Announcement: announcement,
	}, nil)
}

// fakeBackupSession is the backup plane of one session as the strand sees
// it: every frame it was handed, every key pass, and what it answers.
type fakeBackupSession struct {
	mu       sync.Mutex
	handled  []pairing.BackupFrame
	handle   func(ctx context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, pairing.FrameVerdict, error)
	reached  chan pairing.BackupFrame
	passes   atomic.Int64
	attaches atomic.Int64
}

func newFakeBackupSession(
	handle func(ctx context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, pairing.FrameVerdict, error),
) *fakeBackupSession {
	return &fakeBackupSession{reached: make(chan pairing.BackupFrame, 2048), handle: handle}
}

func (f *fakeBackupSession) Handle(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	f.mu.Lock()
	f.handled = append(f.handled, frame)
	call := len(f.handled)
	f.mu.Unlock()

	f.reached <- frame

	return f.handle(ctx, frame, call)
}

func (f *fakeBackupSession) KeyPass(context.Context) error {
	f.passes.Add(1)

	return nil
}

func (f *fakeBackupSession) rounds() []ids.RoundID {
	f.mu.Lock()
	defer f.mu.Unlock()

	rounds := make([]ids.RoundID, 0, len(f.handled))
	for _, frame := range f.handled {
		rounds = append(rounds, frame.RoundID)
	}

	return rounds
}

// awaitHandled takes the one more frame the strand handed the plane.
func (f *fakeBackupSession) awaitHandled(t *testing.T) pairing.BackupFrame {
	t.Helper()

	return takeSettled(t, f.reached, "the backup strand never handed the frame on")
}

// awaitHandledRound offers frame, as a hub repeats what is still due, once the
// bubble settled: the place the last frame held is given back only once its
// handling returned, and by then it has.
func (f *fakeBackupSession) awaitHandledRound(t *testing.T, stream *fakeStream, frame pairing.BackupFrame) {
	t.Helper()

	synctest.Wait()
	stream.push(t, backupHubFrame(frame))

	reached := takeSettled(t, f.reached, "the strand never handed the repeated frame on")
	require.Equal(t, frame.RoundID, reached.RoundID)
}

// hostileBytes marks what a hub sent inside a frame, so a log line that
// echoes it is found.
const hostileBytes = "HOSTILE-HUB-BYTES"

func roundStart() pairing.BackupFrame {
	return pairing.BackupFrame{
		Class:     pairing.BackupClassRoundStart,
		AccountID: ids.AccountID(uuid.New()),
		RoundID:   ids.RoundID(uuid.Must(uuid.NewV7())),
		VaultHash: "sha256:" + strings.Repeat("7e", 32),
		RecoveryKeys: []pairing.SignedArtifact{
			{Canonical: []byte(hostileBytes), IdentitySignature: bytes.Repeat([]byte{0x01}, 64)},
		},
	}
}

func backupHubFrame(frame pairing.BackupFrame) pairing.HubFrame {
	return pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &frame}
}

// copyFor is the copy a test's plane answers a round start with: the round id
// as its bytes, so the frame on the wire names the round it answers.
func copyFor(frame pairing.BackupFrame) *pairing.SignerFrame {
	return &pairing.SignerFrame{
		Kind:     pairing.SignerFrameShareBackup,
		Artifact: &pairing.SignedArtifact{Canonical: frame.RoundID[:], IdentitySignature: bytes.Repeat([]byte{2}, 64)},
	}
}

// connectedWithBackups is a connected session whose backup plane is session.
func connectedWithBackups(
	t *testing.T, session *fakeBackupSession, tune func(*announcementresponder.Config),
) (*harness, *fakeDialer, *fakeStream) {
	t.Helper()

	return connectedAnnouncing(t, session, tune, backupAnnouncement())
}

// connectedAnnouncing is a connected session whose backup plane is session,
// under a hello with the given announcement.
func connectedAnnouncing(
	t *testing.T, session *fakeBackupSession, tune func(*announcementresponder.Config),
	announcement pairing.Announcement,
) (*harness, *fakeDialer, *fakeStream) {
	t.Helper()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, tune)
	self.pairings.appear()
	self.expectMaybeSessions(t)
	self.useBackupSessions(t, session, announcement)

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

func TestAFullBackupQueueStillCompletesARound(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		session := newFakeBackupSession(
			func(
				_ context.Context, frame pairing.BackupFrame, call int,
			) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				if call == 1 {
					<-release
				}

				return copyFor(frame), pairing.FrameVerdict{}, nil
			},
		)

		_, _, stream := connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupQueueCapacity = 1
		})

		busy, dropped := roundStart(), roundStart()

		stream.push(t, backupHubFrame(busy))
		session.awaitHandled(t)

		stream.push(t, backupHubFrame(dropped))
		marker(t, stream)

		// The strand is still inside the first frame, so this is decided: the
		// start offered to the full queue was dropped, not kept for later.
		require.Equal(t, []ids.RoundID{busy.RoundID}, session.rounds(),
			"the start offered while the queue was full was kept")

		close(release)

		// The hub repeats the start. Offered once the bubble settled, after the
		// strand gave the first frame's place back, the one repeat is handled
		// after the first frame and its copy is sent.
		session.awaitHandledRound(t, stream, dropped)

		sent := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameShareBackup &&
				bytes.Equal(frame.Artifact.Canonical, dropped.RoundID[:])
		}, "the copy of the repeated start never reached the Hub")
		require.NotNil(t, sent.Artifact)

		require.Equal(t, []ids.RoundID{busy.RoundID, dropped.RoundID}, session.rounds(),
			"the repeated start was not handled once, after the first frame")
	})
}

// Until the hello announces share backups the session takes no part in
// them: whatever backup frames a hub sends -- each class, more of them than
// the lane holds, and one outside the contract -- none reaches the plane,
// no backup strand attaches or runs a key pass, and nothing is logged.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestNothingOfABackupFrameRunsBeforeShareBackupsAreAnnounced(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(
				_ context.Context, frame pairing.BackupFrame, _ int,
			) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				return copyFor(frame), pairing.FrameVerdict{}, nil
			})

		_, _, stream := connectedAnnouncing(t, session, nil, testAnnouncement())
		before := len(logs.String())

		for _, class := range pairing.BackupClassValues() {
			for range testConfig().BackupQueueCapacity + 4 {
				frame := roundStart()
				frame.Class = class
				stream.push(t, backupHubFrame(frame))
			}
		}

		stream.pushRefused(t, pairing.HubFrame{Kind: pairing.HubFrameBackup},
			werr.Wrapf(pairing.ErrUndecodableFrame, "a backup frame outside the contract"))
		marker(t, stream)

		require.Empty(t, session.rounds(), "a backup frame reached the plane before share backups were announced")
		require.Zero(t, session.attaches.Load(), "a backup strand attached before share backups were announced")
		require.Zero(t, session.passes.Load(), "a key pass ran before share backups were announced")
		require.Zero(t, countFrames(stream, pairing.SignerFrameShareBackup))

		for line := range strings.SplitSeq(logs.String()[before:], "\n") {
			if line == "" {
				continue
			}

			require.Contains(t, line, "does not recognise", "a line other than the marker's was logged: %s", line)
		}
	})
}

func TestABackupFrameNeverEndsTheProcess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(
				_ context.Context, frame pairing.BackupFrame, call int,
			) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				switch call {
				case 1:
					return nil, pairing.FrameVerdict{}, errors.New("the node's own failure")
				case 3:
					panic("a backup handler panicked")
				default:
					return copyFor(frame), pairing.FrameVerdict{}, nil
				}
			},
		)

		self, dialer, stream := connectedWithBackups(t, session, nil)

		stream.push(t, backupHubFrame(roundStart()))
		session.awaitHandled(t)

		carried := roundStart()
		stream.push(t, backupHubFrame(carried))
		session.awaitHandled(t)

		awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameShareBackup &&
				bytes.Equal(frame.Artifact.Canonical, carried.RoundID[:])
		}, "the session did not go on after a handler failed")

		// The answer above was sent on the first stream; a session that ended
		// after it would redial within one backoff step, so that step passes
		// before the dials are counted.
		time.Sleep(self.config.BackoffMax)
		synctest.Wait()
		require.Equal(t, 1, dialer.callCount(), "a handler failure ended the session")

		stream.push(t, backupHubFrame(roundStart()))
		session.awaitHandled(t)

		next := self.redialed(t, 1)
		requireStillRunning(t, self)

		self.handshake(t, next)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		after := roundStart()
		next.push(t, backupHubFrame(after))
		require.Equal(t, after.RoundID, session.awaitHandled(t).RoundID)

		awaitFrame(t, next, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameShareBackup &&
				bytes.Equal(frame.Artifact.Canonical, after.RoundID[:])
		}, "the next session did not handle backup frames")
		requireStillRunning(t, self)
		require.NoError(t, self.stop(t))
	})
}

// The lane's drops and the stages' refusals each have a budget of their
// own: a hub flooding the lane spends the drops' lines and leaves the first
// refusals of a stage spoken. Neither line echoes anything the hub sent but
// the class and the round.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestBackupRefusalsAreLoggedWithinABudget(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		session := newFakeBackupSession(
			func(
				_ context.Context, _ pairing.BackupFrame, call int,
			) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				if call == 1 {
					<-release
				}

				return nil, pairing.FrameVerdict{Refused: true, Reason: backup.RefusalNoStart.String()}, nil
			})

		// Room for the frame being handled and the next one: a frame sent once
		// the last one reached the plane always finds its place.
		_, _, stream := connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupQueueCapacity = 2
		})

		sent := make([]pairing.BackupFrame, 0, 1100)

		hostile := func() pairing.BackupFrame {
			frame := roundStart()
			frame.Class = pairing.BackupClassShareBackups
			frame.Backups = []pairing.SignedArtifact{
				{Canonical: []byte(hostileBytes), IdentitySignature: bytes.Repeat([]byte{0x03}, 64)},
			}
			sent = append(sent, frame)

			return frame
		}

		send := func(count int) {
			for range count {
				stream.push(t, backupHubFrame(hostile()))
				session.awaitHandled(t)
			}
		}

		lines := func(text string) int {
			count := 0

			for line := range strings.SplitSeq(logs.String(), "\n") {
				if strings.Contains(line, text) {
					count++
				}
			}

			return count
		}

		// The strand holds the first frame and the lane one more: the next 40
		// are dropped.
		send(1)
		stream.push(t, backupHubFrame(hostile()))

		for range 40 {
			stream.push(t, backupHubFrame(hostile()))
		}

		marker(t, stream)
		require.Equal(t, 8, lines("dropping the backup frame"), "the drops were not logged within their budget")
		require.Zero(t, lines("refusing a backup frame"))

		close(release)
		session.awaitHandled(t)

		// A refusal is logged after its handler returned, which is done once
		// the bubble settled.
		send(98)
		synctest.Wait()
		require.Equal(t, 8, lines("refusing a backup frame"), "the refusals were not logged within their budget")
		require.Zero(t, lines("keeps sending backup frames"))

		send(1024 - 100)
		synctest.Wait()
		require.Equal(t, 8, lines("refusing a backup frame"))
		require.Equal(t, 1, lines("keeps sending backup frames"), "the 1024th refusal was not reported exactly once")

		for line := range strings.SplitSeq(logs.String(), "\n") {
			require.NotContains(t, line, hostileBytes, "a log line echoes the bytes the hub sent")
			require.NotContains(t, line, sent[0].VaultHash, "a log line echoes the vault hash the hub sent")

			for _, frame := range sent[:50] {
				require.NotContains(t, line, frame.AccountID.String(), "a log line echoes the account the hub named")
			}
		}

		require.Contains(t, logs.String(), sent[0].RoundID.String(), "a refusal line does not name its round")
		require.Contains(t, logs.String(), string(backup.RefusalNoStart), "a refusal line does not name its reason")
	})
}

func TestTheKeyPassRunsAtAttachAndAtItsInterval(t *testing.T) {
	t.Parallel()

	t.Run("at attach", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			const interval = 10 * tick

			session := newFakeBackupSession(nil)
			connectedWithBackups(t, session, func(config *announcementresponder.Config) {
				config.BackupKeyPassInterval = interval
			})

			requireSettled(t, func() bool { return session.passes.Load() == 1 },
				"no key pass ran when the session attached")

			// The last instant before the interval: still the one pass.
			time.Sleep(interval - time.Nanosecond)
			synctest.Wait()
			require.Equal(t, int64(1), session.passes.Load(), "a key pass ran before its interval")
			require.Equal(t, int64(1), session.attaches.Load())
		})
	})

	t.Run("at its interval", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			session := newFakeBackupSession(nil)
			connectedWithBackups(t, session, func(config *announcementresponder.Config) {
				config.BackupKeyPassInterval = tick
			})

			// One pass at attach and one per interval after it: at 0, 1, 2 and 3
			// ticks, no fake time having passed since the attach, and no more.
			time.Sleep(3 * tick)
			requireSettled(t, func() bool { return session.passes.Load() == 4 },
				"the key pass did not run exactly at attach and at each of three intervals")
		})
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

// An abort reaches the MPC lane as it does in any build, and in a session
// that announced share restore it is also offered to the backup strand as
// the abort of a try it may name: the abort of a live key generation still
// ends the native run, and the strand is handed the same abort.
func TestAnAbortOfALiveCeremonyKeepsItsPath(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		plane := newComposed(t, self)
		session := newFakeBackupSession(
			func(context.Context, pairing.BackupFrame, int) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				return nil, pairing.FrameVerdict{}, nil
			})
		self.useBackupSessionsBeside(t, plane.worker, session, restoreAnnouncement())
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

// A session whose hello did not announce share restore offers no abort to
// the backup strand: the abort goes to the MPC lane alone.
func TestNoAbortReachesTheBackupStrandUntilShareRestoreIsAnnounced(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(context.Context, pairing.BackupFrame, int) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				return nil, pairing.FrameVerdict{}, nil
			})

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		aborted := make(chan pairing.CeremonyAbort, 1)
		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).
			Run(func(_ context.Context, abort pairing.CeremonyAbort) { aborted <- abort }).Return(nil).Once()

		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.useBackupSessions(t, session, backupAnnouncement())
		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		abort := abortOf()
		stream.push(t, abortHubFrame(abort))
		require.Equal(t, abort, takeSettled(t, aborted, "the abort never reached the MPC lane"))
		marker(t, stream)

		require.Empty(t, session.rounds(), "an abort reached the backup strand before share restore was announced")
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
			func(
				_ context.Context, _ pairing.BackupFrame, call int,
			) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				if call == 1 {
					<-release
				}

				return nil, pairing.FrameVerdict{}, nil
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
		self.useBackupSessions(t, session, restoreAnnouncement())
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
		require.Len(t, session.rounds(), capacity, "the strand did not drain what the lane held")
		stream.push(t, envelopeFrame(0))
		takeSettled(t, delivered, "the MPC lane stopped serving envelopes after the flood")
		require.Len(t, session.rounds(), capacity, "more aborts reached the backup strand than the lane holds")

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
			func(context.Context, pairing.BackupFrame, int) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				return nil, pairing.FrameVerdict{}, errors.New("the database is away")
			})

		self, _, stream := connectedAnnouncing(t, session, nil, restoreAnnouncement())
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

// refusingRounds is backup rounds whose every stage refuses, an answer
// beside the refusal included, which no stage of the product gives.
type refusingRounds struct{}

func (refusingRounds) Start(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return refusedRound(), nil
}

func (refusingRounds) Verify(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return refusedRound(), nil
}

func (refusingRounds) Confirm(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return refusedRound(), nil
}

func (refusingRounds) Inventory(
	context.Context, ids.VaultID, ids.AccountID,
) (*pairing.InventoryList, transfer.Reason, error) {
	return nil, transfer.ReasonNotMember, nil
}

func refusedRound() backup.Outcome {
	return backup.Outcome{
		Answer:  &backup.Signed{Canonical: []byte(hostileBytes), IdentitySignature: bytes.Repeat([]byte{4}, 64)},
		Refused: true, Reason: backup.RefusalNoStart,
	}
}

// quietKeys is recovery keys with nothing due and nothing held.
type quietKeys struct{}

func (quietKeys) IssueDue(context.Context, int) ([]backup.OwnKey, error) { return nil, nil }

func (quietKeys) Newest(context.Context) ([]backup.OwnKey, error) { return nil, nil }

// The strand sends every answer the plane gives, a refused restore frame's
// error frame included; a refused round frame still sends nothing, through
// the product's own plane, and its refusal is logged.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestARoundRefusalStillSendsNothing(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		plane := workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
			Announced: true, Restore: false, Rounds: refusingRounds{}, Keys: quietKeys{},
			Transfers: nil, Restores: nil, Now: nil,
		})

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
			Dialer:       self.dialer,
			Pairings:     self.pairings,
			Transactions: &passthroughTransactions{inside: atomic.Int64{}},
			Identity:     self.identity,
			Control:      self.controls,
			MPC:          self.mpc,
			Drain:        self.drain,
			Settings:     self.settings,
			Support:      self.support,
			Backup:       announcementresponder.ProvideBackupSessions(plane),
			Config:       self.config,
			Announcement: backupAnnouncement(),
		}, nil)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		for _, class := range []pairing.BackupClass{
			pairing.BackupClassRoundStart, pairing.BackupClassShareBackups, pairing.BackupClassRoundResult,
		} {
			frame := roundStart()
			frame.Class = class
			stream.push(t, backupHubFrame(frame))
		}

		synctest.Wait()
		require.Equal(t, 3, strings.Count(logs.String(), "refusing a backup frame"), "the refusals were not logged")
		marker(t, stream)

		answers := []pairing.SignerFrameKind{pairing.SignerFrameShareBackup, pairing.SignerFrameBackupAttestation}
		for _, kind := range answers {
			require.Zero(t, countFrames(stream, kind), "a refused round frame was answered with a %s", kind)
		}

		requireStillRunning(t, self)
	})
}

// restoreRequestFrame is a restore request of a fresh account and attempt.
func restoreRequestFrame() pairing.BackupFrame {
	accountID := ids.AccountID(uuid.New())

	return pairing.BackupFrame{
		Class: pairing.BackupClassRestoreRequest, AccountID: accountID,
		Request: &pairing.RestoreRequest{
			AccountID: accountID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
			Seat: "urn:vks:seat:" + uuid.NewString(),
		},
	}
}

// inventoryRequestFrame is an inventory request of a fresh vault and
// account.
func inventoryRequestFrame() pairing.BackupFrame {
	return pairing.BackupFrame{
		Class:     pairing.BackupClassInventoryRequest,
		VaultID:   ids.VaultID(uuid.New()),
		AccountID: ids.AccountID(uuid.New()),
	}
}

// Refusals of transfer frames, of round frames and of inventory requests are
// logged within budgets of their own: a flood of any one kind never silences
// the first refusals of the others on the same session.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestRestoreRoundAndInventoryRefusalsHaveBudgetsOfTheirOwn(t *testing.T) {
	kinds := map[string]func() pairing.BackupFrame{
		"restore": restoreRequestFrame, "round": roundStart, "inventory": inventoryRequestFrame,
	}

	for flood, floodFrame := range kinds {
		t.Run(flood, func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				session := newFakeBackupSession(
					func(
						_ context.Context, frame pairing.BackupFrame, _ int,
					) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
						return nil, pairing.FrameVerdict{Refused: true, Reason: string(frame.Class)}, nil
					},
				)
				_, _, stream := connectedAnnouncing(t, session, nil, restoreAnnouncement())

				for range 40 {
					stream.push(t, backupHubFrame(floodFrame()))
					session.awaitHandled(t)
				}

				for kind, other := range kinds {
					if kind == flood {
						continue
					}

					stream.push(t, backupHubFrame(other()))
					session.awaitHandled(t)

					otherClass := string(other().Class)
					requireSettled(t, func() bool {
						return strings.Contains(logs.String(), `"reason":"`+otherClass+`"`)
					}, "a flood of %s refusals silenced the first refusal of %s", flood, kind)
				}

				require.Equal(t, 8, strings.Count(logs.String(), `"reason":"`+string(floodFrame().Class)+`"`),
					"the flood was not logged within its own budget")
			})
		})
	}
}

// Until the hello announces share restore, a restore frame takes no place in
// the backup lane and never reaches the plane: the frames sent after it are
// handled as if it had never come.
func TestWithoutTheRestoreAnnouncementARestoreFrameTakesNoPlace(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		session := newFakeBackupSession(
			func(context.Context, pairing.BackupFrame, int) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
				return nil, pairing.FrameVerdict{}, nil
			})
		_, _, stream := connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupQueueCapacity = 1
		})

		for range 4 {
			stream.push(t, backupHubFrame(restoreRequestFrame()))
		}

		round := roundStart()
		stream.push(t, backupHubFrame(round))

		require.Equal(t, round.RoundID, session.awaitHandled(t).RoundID,
			"a restore frame reached the plane, or took the place the round needed")
		marker(t, stream)
		require.Equal(t, []ids.RoundID{round.RoundID}, session.rounds(), "a restore frame reached the plane")
	})
}
