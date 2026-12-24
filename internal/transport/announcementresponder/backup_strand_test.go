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
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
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

// useBackupSessions composes the supervisor anew with the backup plane
// behind it, under a hello that announces share backups. It belongs before
// start, like the seams it sits beside.
func (h *harness) useBackupSessions(t *testing.T, session *fakeBackupSession) {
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
		MPC:          h.mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Backup:       sessions,
		Config:       h.config,
		Announcement: backupAnnouncement(),
	}, nil)
}

// fakeBackupSession is the backup plane of one session as the strand sees
// it: every frame it was handed, every key pass, and what it answers.
type fakeBackupSession struct {
	mu       sync.Mutex
	handled  []pairing.BackupFrame
	handle   func(ctx context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, backup.Outcome, error)
	reached  chan pairing.BackupFrame
	passes   atomic.Int64
	attaches atomic.Int64
}

func newFakeBackupSession(
	handle func(ctx context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, backup.Outcome, error),
) *fakeBackupSession {
	return &fakeBackupSession{reached: make(chan pairing.BackupFrame, 2048), handle: handle}
}

func (f *fakeBackupSession) Handle(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, backup.Outcome, error) {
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

// awaitHandled waits for the strand to hand the plane one more frame.
func (f *fakeBackupSession) awaitHandled(t *testing.T) pairing.BackupFrame {
	t.Helper()

	select {
	case frame := <-f.reached:
		return frame
	case <-time.After(patience):
		t.Fatal("the backup strand never handed the frame on")

		return pairing.BackupFrame{}
	}
}

// awaitHandledRound repeats frame, as a hub repeats what is still due, until
// the strand hands it on: the place the last frame held is given back only
// once its handling returned, and the test cannot see that moment.
func (f *fakeBackupSession) awaitHandledRound(t *testing.T, stream *fakeStream, frame pairing.BackupFrame) {
	t.Helper()

	deadline := time.After(patience)

	for {
		stream.push(t, backupHubFrame(frame))

		select {
		case reached := <-f.reached:
			require.Equal(t, frame.RoundID, reached.RoundID)

			return
		case <-time.After(5 * tick):
		case <-deadline:
			t.Fatal("the strand never handed the repeated frame on")
		}
	}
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
	require.Eventually(t, func() bool { return countFrames(stream, pairing.SignerFrameError) > before },
		patience, tick/2, "the marker was never answered")
}

func TestAFullBackupQueueStillCompletesARound(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	session := newFakeBackupSession(
		func(_ context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, backup.Outcome, error) {
			if call == 1 {
				<-release
			}

			return copyFor(frame), backup.Outcome{}, nil
		})

	_, _, stream := connectedWithBackups(t, session, func(config *announcementresponder.Config) {
		config.BackupQueueCapacity = 1
	})

	busy, dropped := roundStart(), roundStart()

	stream.push(t, backupHubFrame(busy))
	session.awaitHandled(t)

	stream.push(t, backupHubFrame(dropped))
	marker(t, stream)

	close(release)
	session.awaitHandledRound(t, stream, dropped)

	sent := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
		return frame.Kind == pairing.SignerFrameShareBackup && bytes.Equal(frame.Artifact.Canonical, dropped.RoundID[:])
	}, "the copy of the repeated start never reached the Hub")
	require.NotNil(t, sent.Artifact)
	require.Equal(t, []ids.RoundID{busy.RoundID, dropped.RoundID}, session.rounds(),
		"the start offered while the queue was full was handled anyway, or the repeat was not")
}

func TestABackupFrameNeverEndsTheProcess(t *testing.T) {
	t.Parallel()

	session := newFakeBackupSession(
		func(_ context.Context, frame pairing.BackupFrame, call int) (*pairing.SignerFrame, backup.Outcome, error) {
			switch call {
			case 1:
				return nil, backup.Outcome{}, errors.New("the node's own failure")
			case 3:
				panic("a backup handler panicked")
			default:
				return copyFor(frame), backup.Outcome{}, nil
			}
		})

	self, dialer, stream := connectedWithBackups(t, session, nil)

	stream.push(t, backupHubFrame(roundStart()))
	session.awaitHandled(t)

	carried := roundStart()
	stream.push(t, backupHubFrame(carried))
	session.awaitHandled(t)

	awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
		return frame.Kind == pairing.SignerFrameShareBackup && bytes.Equal(frame.Artifact.Canonical, carried.RoundID[:])
	}, "the session did not go on after a handler failed")
	require.Equal(t, 1, dialer.callCount(), "a handler failure ended the session")

	stream.push(t, backupHubFrame(roundStart()))
	session.awaitHandled(t)

	next := dialer.stream(t, 1)
	requireStillRunning(t, self)

	self.handshake(t, next)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	after := roundStart()
	next.push(t, backupHubFrame(after))
	require.Equal(t, after.RoundID, session.awaitHandled(t).RoundID)

	awaitFrame(t, next, func(frame pairing.SignerFrame) bool {
		return frame.Kind == pairing.SignerFrameShareBackup && bytes.Equal(frame.Artifact.Canonical, after.RoundID[:])
	}, "the next session did not handle backup frames")
	requireStillRunning(t, self)
	require.NoError(t, self.stop(t))
}

//nolint:paralleltest // swaps the global zerolog writer.
func TestBackupRefusalsAreLoggedWithinABudget(t *testing.T) {
	logs := captureLogs(t)

	session := newFakeBackupSession(
		func(context.Context, pairing.BackupFrame, int) (*pairing.SignerFrame, backup.Outcome, error) {
			return nil, backup.Outcome{Refused: true, Reason: backup.RefusalNoStart}, nil
		})

	_, _, stream := connectedWithBackups(t, session, nil)

	sent := make([]pairing.BackupFrame, 0, 1024)

	send := func(count int) {
		for range count {
			frame := roundStart()
			frame.Class = pairing.BackupClassShareBackups
			frame.Backups = []pairing.SignedArtifact{
				{Canonical: []byte(hostileBytes), IdentitySignature: bytes.Repeat([]byte{0x03}, 64)},
			}
			sent = append(sent, frame)

			stream.push(t, backupHubFrame(frame))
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

	send(100)
	require.Equal(t, 8, lines("refusing a backup frame"), "the first refusals were not logged within the budget")
	require.Zero(t, lines("keeps sending backup frames"))

	send(1024 - 100)
	require.Equal(t, 8, lines("refusing a backup frame"))
	require.Equal(t, 1, lines("keeps sending backup frames"), "the 1024th refusal was not reported")

	for line := range strings.SplitSeq(logs.String(), "\n") {
		require.NotContains(t, line, hostileBytes, "a log line echoes the bytes the hub sent")
		require.NotContains(t, line, sent[0].VaultHash, "a log line echoes the vault hash the hub sent")

		for _, frame := range sent[:8] {
			require.NotContains(t, line, frame.AccountID.String(), "a log line echoes the account the hub named")
		}
	}

	require.Contains(t, logs.String(), sent[0].RoundID.String(), "a refusal line does not name its round")
	require.Contains(t, logs.String(), string(backup.RefusalNoStart), "a refusal line does not name its reason")
}

func TestTheKeyPassRunsAtAttachAndAtItsInterval(t *testing.T) {
	t.Parallel()

	t.Run("at attach", func(t *testing.T) {
		t.Parallel()

		session := newFakeBackupSession(nil)
		connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupKeyPassInterval = time.Hour
		})

		require.Eventually(t, func() bool { return session.passes.Load() == 1 }, patience, tick/2,
			"no key pass ran when the session attached")
		require.Never(t, func() bool { return session.passes.Load() > 1 }, 10*tick, tick,
			"a key pass ran before its interval")
		require.Equal(t, int64(1), session.attaches.Load())
	})

	t.Run("at its interval", func(t *testing.T) {
		t.Parallel()

		session := newFakeBackupSession(nil)
		connectedWithBackups(t, session, func(config *announcementresponder.Config) {
			config.BackupKeyPassInterval = tick
		})

		require.Eventually(t, func() bool { return session.passes.Load() >= 4 }, patience, tick/2,
			"the key pass did not run again at its interval")
	})
}
