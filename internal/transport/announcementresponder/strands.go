package announcementresponder

import (
	"context"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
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

// settleAnnounce is the result-arrived half of announce's select, pulled out
// on its own so the select stays the one thing that reads as the fix: a race
// between the runner's outcome and this session ending, decided once.
//
// Its four branches are exactly what the pre-fix, synchronous version of
// announce answered for a caught panic, an ordinary reaction failure, a
// deliberate silence and a committed answer — unpacking runnerOutcome instead
// of the two return values ControlReactions.Announce used to hand back
// directly is the only thing that changed.
func (s *session) settleAnnounce(ctx context.Context, control pairing.Control, result runnerOutcome) error {
	if result.caught != nil {
		return werr.Wrapf(result.caught, "reacting to a control announcement")
	}

	if result.err != nil {
		log.Error().Err(result.err).Str("control", control.String()).
			Msg("control reaction failed, leaving it due")

		//nolint:nilerr // deliberate: an ordinary reaction failure is logged and left due for the
		// Hub's own reconciliation to retry (controlStrand's own doc), never a refused announcement.
		// This is the pre-fix behaviour unchanged, just reading result.err instead of a bare err --
		// which is exactly what trips the heuristic a bare local variable in the same shape did not.
		return nil
	}

	if result.frame == nil {
		return nil
	}

	if isRememberedRefusal(*result.frame) {
		s.refusals.remember(control, *result.frame)
	}

	s.answer(ctx, s.stamped(*result.frame))

	return nil
}

// stamped puts this session's own identity on a worker-produced protocol
// error.
//
// The signer identity and the session generation are facts about the
// connection, not about the announcement, and the worker has no transport to
// learn them from. Stamping them here is what lets a refusal carry the full
// correlation the V1 contract asks for while the worker still names only what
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
