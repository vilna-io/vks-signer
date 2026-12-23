package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The relay plane's runtime half: one strand, one unit at a time, and the
// answer the worker layer produced put on the wire.
//
// What is NOT here is any decision about an envelope. Validation, admission,
// deduplication and ordering all belong to the live attempt in the worker
// layer, because all four are questions about a running computation this
// package deliberately knows nothing about. The runtime routes and answers.

// mpcStrand drains the ordered relay lane, one unit at a time.
//
// Envelopes and stored receipts share the strand so a receipt cannot overtake
// the envelope it acknowledges: the plane's ordering is the whole reason it
// has one strand.
//
// The session is published to the relay plane for exactly as long as this
// strand runs, and it is published FROM here rather than from serve because
// attaching resends whatever the Hub has not confirmed holding — a wait that
// must not happen before the writer this session's frames go to exists.
func (s *session) mpcStrand(ctx context.Context) error {
	attachment := s.mpcReactions.Attach(workersannouncementresponder.Link{
		Send:      func(frame pairing.SignerFrame) bool { return s.offerRetained(ctx, frame) },
		Await:     nil,
		Directory: s.stream,
	})
	defer attachment.Withdraw()

	// The retry strand drives the later passes through the same attachment. The
	// buffer holds that one hand-over, so this never waits for the retry strand.
	select {
	case s.attached <- attachment:
	default:
	}

	for {
		item, ok := s.mpc.take(ctx)
		if !ok {
			return nil
		}

		// Contained for the reason the control strand's is: a panic here is a
		// defect this process must die of, and dying through the supervisor's
		// own sequence quarantines the pending share and ends the live
		// attempts, where the runtime's own crash does neither.
		err := panics.CatchError(func() error {
			s.deliver(ctx, item)

			return nil
		})
		if err != nil {
			return werr.Wrapf(err, "delivering a relay unit")
		}
	}
}

// Only the worker's retained envelopes can safely miss an outbound slot:
// their original bytes remain due until RelayStored. Unretained answers keep
// the existing wait-until-written-or-canceled semantics.
func (s *session) offerRetained(ctx context.Context, frame pairing.SignerFrame) bool {
	if frame.Kind != pairing.SignerFrameEnvelope {
		return s.answer(ctx, s.stamped(frame))
	}
	if ctx.Err() != nil || !s.admits() {
		return false
	}
	item := outbound{frame: s.stamped(frame), admission: s.admission.Load()}
	select {
	case s.outbound <- item:
		return true
	case <-ctx.Done():
		return false
	default:
		return false
	}
}

// deliver dispatches one relay-plane input and sends its response.
// A nil response or error does not acknowledge delivery: saturation, shutdown,
// or an attempt closing during delivery leaves the peer free to redeliver
// within the attempt deadline.
func (s *session) deliver(ctx context.Context, item mpcItem) {
	switch {
	case item.envelope != nil:
		s.deliverEnvelope(ctx, *item.envelope)
	case item.terminal != nil:
		s.deliverTerminal(ctx, *item.terminal)
	case item.extend != nil:
		s.deliverExtend(ctx, *item.extend)
	case item.abort != nil:
		s.deliverAbort(ctx, *item.abort)
	case item.receipt != nil:
		s.deliverStored(ctx, *item.receipt)
	default:
		// A shutdown-raced or otherwise empty unit: nothing to answer.
	}
}

// failureLevel is the level of the log line for a relay unit whose handling failed. A unit
// whose context ended because the session did -- the Hub closed the stream, or
// the process is stopping -- was interrupted, not broken: whatever the handler
// was reading failed with the cancellation, and the unit stays due on the Hub,
// which redelivers it after the reconnect. That is the ordinary end of a
// session, logged at debug like the session's own end; any other failure,
// storage included, is still an error.
func failureLevel(ctx context.Context, err error) zerolog.Level {
	ended := ctx.Err()
	if ended != nil && errors.Is(err, ended) {
		return zerolog.DebugLevel
	}

	return zerolog.ErrorLevel
}

func (s *session) deliverEnvelope(ctx context.Context, envelope pairing.Envelope) {
	answer, err := s.mpcReactions.Deliver(ctx, envelope)
	if err != nil {
		log.WithLevel(failureLevel(ctx, err)).Err(err).Str("envelope", envelope.String()).
			Msg("relay delivery failed, leaving it unacknowledged")

		return
	}

	if answer == nil {
		return
	}

	s.answer(ctx, s.stamped(*answer))
}

func (s *session) deliverTerminal(ctx context.Context, terminal pairing.ProtocolError) {
	err := s.mpcReactions.Terminate(ctx, terminal)
	if err != nil {
		log.WithLevel(failureLevel(ctx, err)).Err(err).Str("attempt_id", terminal.AttemptID.String()).
			Str("code", terminal.Code.String()).
			Msg("could not end the attempt the Hub reported")
	}
}

func (s *session) deliverExtend(ctx context.Context, extend leaseExtension) {
	err := s.mpcReactions.ExtendLease(ctx, extend.attemptID, extend.announcedUnixMs)
	if err != nil {
		log.WithLevel(failureLevel(ctx, err)).Err(err).Str("attempt_id", extend.attemptID.String()).
			Msg("extending a live attempt's lease failed, leaving it at its current term")
	}
}

// deliverAbort applies the Hub's own statement that one ceremony attempt is
// over. There is no frame to send either way: the reaction earns only a log
// line on failure, never an answer, because the Hub's statement is not a
// question this signer replies to.
func (s *session) deliverAbort(ctx context.Context, abort pairing.CeremonyAbort) {
	err := s.mpcReactions.Abort(ctx, abort)
	if err != nil {
		log.WithLevel(failureLevel(ctx, err)).Err(err).Str("attempt_id", abort.AttemptID.String()).
			Msg("ending the attempt the Hub aborted failed")
	}
}

func (s *session) deliverStored(ctx context.Context, receipt pairing.RelayReceipt) {
	err := s.mpcReactions.Stored(ctx, receipt)
	if err != nil {
		log.WithLevel(failureLevel(ctx, err)).Err(err).Str("message_id", receipt.MessageID.String()).
			Msg("handling a Hub stored receipt failed")
	}
}
