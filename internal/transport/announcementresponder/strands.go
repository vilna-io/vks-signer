package announcementresponder

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/report"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Session business work runs on fixed control and MPC strands, not one
// goroutine per frame. Lane capacity bounds queued work independently.

// controlStrand drains the keyed control lane.
//
// A failing reaction ends neither the strand nor the session: the control is
// derived from committed Hub state and stays due there, so the Hub's next
// reconciliation pass is the retry. Ending the
// session on it would turn one bad announcement into a reconnect loop.
//
// A PANICKING reaction is the other thing entirely, and it is why this strand
// returns what announce hands back: a panic is a defect in this process, the
// session classification already ends the process on one (endsProcess), and
// the difference a contained panic makes is WHERE the process dies. Uncaught,
// the runtime kills it where it stands — no shutdown, so whatever share was
// mid-ceremony stays PENDING and whatever attempt was live stays RUNNING for
// the next process to puzzle over. Contained, it travels as an error the
// supervisor ends the process on through its own sequence, which quarantines
// the material and ends the attempts first. The Hub reaches this strand with
// unauthenticated frames, so the distinction is not hypothetical.
func (s *session) controlStrand(ctx context.Context) error {
	for {
		control, ok := s.control.take(ctx)
		if !ok {
			return nil
		}

		err := s.announce(ctx, control)
		if err != nil {
			return err
		}
	}
}

// announce releases its control key even if the reaction panics.
//
// Native work runs under the process-owned runner, while this session strand
// stops waiting on disconnect. The attempt may complete across a reconnect.
// Relay.Open keeps its registration through outcome handling and rereads the
// persisted attempt before admitting a run. Together these prevent duplicate
// native execution both during commit and after a stale announcement read.
// Shutdown cancels remaining native work and waits within the drain bound.
func (s *session) announce(ctx context.Context, control pairing.Control) error {
	defer s.control.done(control.Key())

	if remembered, ok := s.refusals.remembered(control); ok {
		// Same key AND same bytes, by construction of the memory key: the
		// identity digest is part of it, so a redelivered attempt id with
		// different bytes cannot reach this replay -- it runs the reaction,
		// where the contradiction is detected and recorded. Re-answering
		// from memory bounds a hostile Hub's redelivery to one execution
		// per distinct announced bytes.
		caught := panics.CatchError(func() error {
			s.answer(ctx, s.stamped(remembered))

			return nil
		})
		if caught != nil {
			return werr.Wrapf(caught, "reacting to a control announcement")
		}

		return nil
	}

	// The accessor, not a copy: an extension that arrives while this
	// reaction is running updates what the lane holds, and the reaction
	// reads it there. It answers for ANY attempt the lane holds a control
	// for, because the reaction asks about the sibling it may have to
	// expire as well as about its own.
	outcome := s.runner.submit(func(runCtx context.Context) (*pairing.SignerFrame, error) {
		return s.controlReactions.Announce(runCtx, control, s.control.deadlineOf)
	})

	select {
	case result := <-outcome:
		return s.settleAnnounce(ctx, control, result)
	case <-ctx.Done():
		return nil
	}
}

// leavesDue reports the outcomes that are ordinary states of this process and
// leave the control due without anything having failed: the attempt is already
// running or settled, the process is shutting down, or no Hub session can
// resolve the participants right now.
func leavesDue(err error) bool {
	return errors.Is(err, workersannouncementresponder.ErrJobBusy) ||
		errors.Is(err, workersannouncementresponder.ErrAttemptRowSettled) ||
		errors.Is(err, workersannouncementresponder.ErrRelayStopped) ||
		errors.Is(err, workersannouncementresponder.ErrNoHubSession) ||
		errors.Is(err, pairing.ErrDirectoryUnreachable) ||
		errors.Is(err, errRunnerStopped)
}

// settleAnnounce is the result-arrived half of announce's select. It turns the
// runner's outcome into the session's result: a caught panic ends the session, an
// ordinary reaction failure is reported and left due, a deliberate silence
// answers nothing and a committed answer is sent. announce's select keeps the one
// decision of its own, a race between the outcome and the session ending.
func (s *session) settleAnnounce(ctx context.Context, control pairing.Control, result runnerOutcome) error {
	if result.caught != nil {
		return werr.Wrapf(result.caught, "reacting to a control announcement")
	}

	if result.err != nil {
		// The control stays due at the Hub, whose next reconciliation pass is the
		// retry, so nothing above this point will ever see the error.
		wrapped := werr.Wrapf(result.err, "reacting to control %s", control)

		if leavesDue(result.err) {
			// An expected state of this process, not a defect: say so and move on.
			log.Warn().Ctx(ctx).Err(wrapped).Msg("control reaction deferred, leaving it due")
		} else {
			// A real failure stops here, so it is reported once, with the control it was for.
			report.Error(ctx, wrapped, "control reaction failed, leaving it due")
		}

		// Deliberate: a reaction failure is logged or reported and left due for the
		// Hub's own reconciliation to retry (controlStrand's own doc), never a refused announcement.
		return nil
	}

	if result.frame == nil {
		return nil
	}

	// The follower is split off before either frame is sent: the encoder
	// refuses a frame that still carries one. Only the first frame enters
	// the refusal memory, so a remembered answer never stands for a pair.
	first := *result.frame
	follow := first.Follow
	first.Follow = nil

	if isRememberedRefusal(first) {
		s.refusals.remember(control, first)
	}

	// A follower is sent only behind its first frame: one the session could
	// not take is not sent alone.
	sent := s.answer(ctx, s.stamped(first))
	if follow == nil || !sent {
		return nil
	}

	second := *follow
	if second.Follow != nil {
		report.Error(ctx, werr.Wrapf(errNestedFollow, "answering control %s", control),
			"a control reaction answered with a nested follower, sending the first two frames only")

		second.Follow = nil
	}

	s.answer(ctx, s.stamped(second))

	return nil
}

// errNestedFollow is the node's defect of a follower that carries a follower
// of its own: a frame has at most one follower.
var errNestedFollow = errors.New("a following frame carries a follower of its own")

// stamped puts this session's own identity on a worker-produced protocol
// error.
//
// The signer identity and the session generation are facts about the
// connection, not about the announcement, and the worker has no transport to
// learn them from. Stamping them here is what lets a refusal carry the full
// correlation the relay contract asks for while the worker still names only what
// it knows. A committed response carries neither and is passed through
// untouched.
func (s *session) stamped(frame pairing.SignerFrame) pairing.SignerFrame {
	if frame.Kind != pairing.SignerFrameError || frame.Error == nil {
		return frame
	}

	// A copy, so a worker that reused its own frame value cannot see this
	// session's identity appear in it.
	stamped := *frame.Error
	stamped.SignerID = s.signerID
	stamped.SessionGeneration = s.generation
	frame.Error = &stamped

	return frame
}

// vaultStrand publishes this session to the vault plane for exactly as long as
// the session runs, and does nothing else.
//
// The link has two paths. Send never waits: the plane's workers call it, and
// a Hub that stopped reading must not stall them, so a frame the outbound lane
// cannot take at once is refused rather than queued (offerAtOnce). Await is
// the attach pass's: it parks until the writer takes the frame, through a
// hand-over of its own (offerPaced) rather than the outbound lane, so a long
// pass shares the writer with the workers' frames instead of filling their
// lane.
//
// Contained for the reason the other strands are, in two places: Attach runs
// under this strand's own containment, and the attach pass, which runs on a
// goroutine of the plane's, contains its own panic and hands it to Failed.
// The strand returns that error as it would its own, so the session ends
// through the supervisor's orderly path; the deferred Withdraw still returns,
// because the pass has already ended.
func (s *session) vaultStrand(ctx context.Context) error {
	var attachment workersannouncementresponder.VaultAttachment

	caught := panics.CatchError(func() error {
		attachment = s.vaultSessions.Attach(ctx, workersannouncementresponder.Link{
			Send: func(frame pairing.SignerFrame) bool { return s.offerAtOnce(ctx, frame) },
			Await: func(waitCtx context.Context, frame pairing.SignerFrame) bool {
				return s.offerPaced(ctx, waitCtx, frame)
			},
			Directory: s.stream,
		})

		return nil
	})
	if caught != nil {
		return werr.Wrapf(caught, "publishing the session to the vault plane")
	}

	defer attachment.Withdraw()

	select {
	case <-ctx.Done():
		return nil
	case failure := <-attachment.Failed():
		return werr.Wrapf(failure, "running the vault attach pass")
	}
}

// offerAtOnce hands one frame to the writer if the outbound lane has room
// now, and reports whether it did. A session that has ended or stopped
// admitting work takes nothing.
func (s *session) offerAtOnce(ctx context.Context, frame pairing.SignerFrame) bool {
	if ctx.Err() != nil || !s.admits() {
		return false
	}

	select {
	case s.outbound <- outbound{frame: s.stamped(frame), admission: s.admission.Load()}:
		return true
	default:
		return false
	}
}

// offerPaced hands one frame to the writer through the paced hand-over,
// waiting until the writer takes it, the session ends or waitCtx ends.
func (s *session) offerPaced(ctx, waitCtx context.Context, frame pairing.SignerFrame) bool {
	if ctx.Err() != nil || waitCtx.Err() != nil || !s.admits() {
		return false
	}

	select {
	case s.paced <- outbound{frame: s.stamped(frame), admission: s.admission.Load()}:
		return true
	case <-ctx.Done():
		return false
	case <-waitCtx.Done():
		return false
	}
}

// errBackupStrandPanicked ends a session whose backup strand panicked. It
// carries the panic's description, not the panic: everything that reaches
// the backup strand is a hub's frame or the node's own key pass, and a
// defect there must cost the session, never the process and the ceremonies
// running in it.
var errBackupStrandPanicked = errors.New("the backup strand panicked")

// backupStrand is the session's one backup strand. It attaches the session
// to the backup plane, runs a recovery key pass at once and then every
// BackupKeyPassInterval, and between passes hands the backup frames of the
// lane to the plane one at a time: the next frame is taken only once the
// last one is handled, and its place in the lane is given back then.
//
// Nothing a frame does ends the session but a panic: a refusal is a verdict
// on that frame and a failure is the node's own, and both are logged within
// the session's budget while the strand goes on. A panic, in a frame's
// handling or in a key pass, is contained and ends the session alone; the
// supervisor connects again.
func (s *session) backupStrand(ctx context.Context) error {
	caught := panics.CatchError(func() error {
		s.runBackups(ctx)

		return nil
	})
	if caught == nil {
		return nil
	}

	failure, ok := panics.As(caught)
	if !ok {
		return werr.Wrapf(caught, "running the backup strand")
	}

	described := panics.Describe(failure)
	log.Error().Err(described).Msg("the backup strand panicked, ending the session")

	return werr.Wrapf(errBackupStrandPanicked, "%s", described.Error())
}

// runBackups is the strand's loop, until the session ends.
func (s *session) runBackups(ctx context.Context) {
	backups := s.backupSessions.Attach(workersannouncementresponder.Link{
		Send: func(frame pairing.SignerFrame) bool { return s.offerAtOnce(ctx, frame) },
		Await: func(waitCtx context.Context, frame pairing.SignerFrame) bool {
			return s.offerPaced(ctx, waitCtx, frame)
		},
		Directory: s.stream,
	})

	s.keyPass(ctx, backups)

	passes := time.NewTicker(s.config.BackupKeyPassInterval)
	defer passes.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-passes.C:
			s.keyPass(ctx, backups)
		case <-s.backup.ready:
			frame, ok := s.backup.pop()
			if ok {
				s.handleBackup(ctx, backups, frame)
			}
		}
	}
}

// keyPass runs one recovery key pass. Its failure is the node's own and
// names no byte a hub sent; the next pass tries again.
func (*session) keyPass(ctx context.Context, backups workersannouncementresponder.BackupSession) {
	err := backups.KeyPass(ctx)
	if err != nil && ctx.Err() == nil {
		log.Warn().Ctx(ctx).Err(err).Msg("a recovery key pass failed, trying again at the next one")
	}
}

// handleBackup hands one frame to the plane and sends its answer, if any,
// through the paced hand-over: every answer the plane gives is sent, a
// refused frame's error frame and an answer beside the node's own failure
// included, and a refusal or a failure is logged within the budget. The
// frame's place in the lane is given back when it returns, panic or not,
// and nothing of the frame is kept.
func (s *session) handleBackup(
	ctx context.Context, backups workersannouncementresponder.BackupSession, frame pairing.BackupFrame,
) {
	defer s.backup.done(frame.Key())

	answer, verdict, err := backups.Handle(ctx, frame)

	if err != nil && ctx.Err() == nil {
		s.logBackupFailure(frame, err)
	}

	if verdict.Refused {
		s.logBackupRefusal(frame, verdict.Reason)
	}

	if answer != nil {
		s.offerPaced(ctx, ctx, *answer)
	}
}

// logBackupRefusal and logBackupFailure log a backup frame that came to
// nothing at its stage, apart from the lane's drops, within the stage's own
// budget: backupRefusals for a round frame, inventoryRefusals for an
// inventory request, restoreRefusals for a try abort and a restore frame
// (refusalCounter). They name the class, the round of a round frame and the
// refusal's reason -- the node's own closed set of words for a round's or a
// transfer's refusal, or for an inventory left unlisted -- or the class of
// the node's own failure, and no byte the hub sent. A try abort, a restore
// frame and an inventory request name no round. Nothing is owed for a try
// abort: no hub repeats it, and the try still ends when it is replaced or
// its window ends.
func (s *session) logBackupRefusal(frame pairing.BackupFrame, reason string) {
	s.budgeted(s.refusalCounter(frame.Class), func() {
		if frame.Class.Group() != pairing.BackupGroupRound {
			log.Warn().Str("class", frame.Class.String()).Str("reason", reason).
				Msg("refusing a backup frame")

			return
		}

		log.Warn().Str("class", frame.Class.String()).Str("round_id", frame.RoundID.String()).
			Str("reason", reason).Msg("refusing a backup frame")
	})
}

// refusalCounter is the budget the refusals and failures of class are
// logged within, by the class's group. A class this build does not declare
// has no group and is counted with the restore frames.
func (s *session) refusalCounter(class pairing.BackupClass) *atomic.Int64 {
	switch class.Group() {
	case pairing.BackupGroupRound:
		return &s.backupRefusals
	case pairing.BackupGroupInventory:
		return &s.inventoryRefusals
	case pairing.BackupGroupRestore, pairing.BackupGroupTryAbort:
		return &s.restoreRefusals
	}

	return &s.restoreRefusals
}

func (s *session) logBackupFailure(frame pairing.BackupFrame, err error) {
	failure := "backend.failure"
	if resolved := errorz.Resolve(err); resolved != nil {
		failure = resolved.Code
	}

	s.budgeted(s.refusalCounter(frame.Class), func() {
		//nolint:exhaustive // a restore frame and a class this build does not declare share the default.
		switch frame.Class.Group() {
		case pairing.BackupGroupTryAbort:
			log.Warn().Str("class", frame.Class.String()).Str("failure", failure).
				Msg("handling a try abort failed, the try ends when it is replaced or its window ends")
		case pairing.BackupGroupInventory:
			log.Warn().Str("class", frame.Class.String()).Str("failure", failure).
				Msg("listing the copies of an account failed, the request is handled again when the hub sends it again")
		case pairing.BackupGroupRound:
			log.Warn().Str("class", frame.Class.String()).Str("round_id", frame.RoundID.String()).
				Str("failure", failure).Msg("handling a backup frame failed, the frame stays due")
		default:
			log.Warn().Str("class", frame.Class.String()).Str("failure", failure).
				Msg("handling a restore frame failed, it is handled again when the hub sends it again")
		}
	})
}
