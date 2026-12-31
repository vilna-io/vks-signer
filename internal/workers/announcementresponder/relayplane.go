package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The relay plane as the runtime reaches it. The registry is the Worker's
// (relay.go), and so is every attempt row, so the two halves of an
// attempt-terminal condition — stop computing, record why — are joined here
// rather than in the transport, which owns neither.

// Deliver admits one inbound envelope and answers what the outcome earns.
//
// An answer of the live path may end the attempt it is about, and says so
// itself (liveEnd): an authenticated envelope that contradicts its attempt
// ends it native_state_lost and is answered with its own stream error; an
// envelope that finds the attempt's own deadline passed by this node's clock
// ends it deadline_passed and is answered with the verdict the row then earns.
// Nothing else ends an attempt here, whatever it names.
func (w *Worker) Deliver(ctx context.Context, value pairing.Envelope) (*pairing.SignerFrame, error) {
	answered, err := w.relay.deliver(ctx, value)
	if err != nil {
		return nil, err
	}

	// The path is checked before anything is returned, on EVERY branch -- a
	// silence and an acknowledgement come back from the same plane as a
	// refusal does. An answer nobody built through one of the plane's
	// constructors says nothing about how it was reached, and acting on it
	// could end a live attempt over bytes that were never authenticated.
	// Refusing it is the only safe reading, and the Hub redelivers whatever it
	// hears nothing about.
	switch answered.Path {
	case relayShape, relayRow, relayLive:
		// The three the plane produces; which of them this is decides what
		// happens to the frame below.

	case relayPathUnset:
		fallthrough
	default:
		return nil, werr.Wrapf(
			errorz.BackendFailure,
			"the relay plane produced an answer with path %d, which names no half of it",
			answered.Path,
		)
	}

	if answered.Path != relayLive || answered.End == nil {
		// Only the live path may end an attempt: a ROW answer is the verdict
		// of an attempt already over, and a SHAPE answer names no attempt.
		return answered.Frame, nil
	}

	end := answered.End

	log.Warn().Str("attempt_id", end.attemptID.String()).Str("failure", end.outcome.failure.String()).
		Msg("a relay envelope ends a live attempt of this signer's")

	err = w.endAttempt(ctx, end.attemptID, end.outcome)
	if err != nil {
		// No frame at all. The envelope stays unacknowledged, which the hub
		// already knows how to retry, and the row is not left claiming a run
		// this node has stopped trusting.
		return nil, werr.Wrapf(err, "recording the attempt a relay envelope ended")
	}

	if end.fromRow == nil {
		return answered.Frame, nil
	}

	return w.endedRowAnswer(ctx, end.attemptID, *end.fromRow)
}

// endedRowAnswer is the verdict the row of an attempt just ended earns, about
// the session the registry entry's binding named. A row that is not terminal
// -- its write was lost to a racing path that left it live -- earns no answer.
func (w *Worker) endedRowAnswer(
	ctx context.Context, attemptID ids.AttemptID, subject pairing.AnswerSubject,
) (*pairing.SignerFrame, error) {
	row, present, err := w.relay.adopted.Attempt(ctx, attemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the attempt a relay envelope ended")
	}

	if !present {
		return nil, nil //nolint:nilnil // nothing ended to answer about.
	}

	if row.State == account.AttemptStateSucceeded || !row.State.Terminal() {
		return nil, nil //nolint:nilnil // nothing ended to answer about.
	}

	return answerFrame(subject, attemptVerdict(row, frameEnvelope)), nil
}

// Stored releases the retained copy of an envelope the Hub confirms it holds.
func (w *Worker) Stored(ctx context.Context, receipt pairing.RelayReceipt) error {
	err := w.relay.Stored(ctx, receipt)
	if err != nil {
		return werr.Wrapf(err, "releasing a stored relay envelope")
	}

	return nil
}

// Attach publishes one session to the relay plane and returns the attachment
// the retry strand drives and the session's withdrawal.
func (w *Worker) Attach(link Link) Attachment { return w.relay.Attach(link) }

// Abort applies the Hub's own statement that one ceremony attempt is over,
// recording this signer's own terminal reason for it rather than the Hub's.
//
// The frame carries no reason at all: the Hub states the fact that the
// attempt is over, and what this signer writes to the local audit record is
// its own decision, not an invitation to read a field an untrusted peer
// chose. The failure replaced permits a replacement attempt.
//
// The Hub is untrusted, so the frame is checked against the binding THIS
// process holds for the named attempt before anything ends. A mismatch on
// either axis leaves the run alive and the row untouched, and is recorded as
// a security event -- the same move adoptionRefusal makes for a Hub that
// reuses an identifier for different work. The hash recorded is this
// process's OWN (binding.AccountManifestHash), never the frame's: the frame
// came from the party being audited and must not control whether audit validation
// accepts the record. Record a mismatch at most once per attempt so replayed
// aborts cannot cause unbounded database work on the MPC strand.
//
// An attempt this process holds no live binding for -- unknown to it,
// already ended, or a repeat of an abort already applied -- answers with
// silence. The frame is idempotent and re-announced from committed state for
// as long as the closed attempt's own deadline has not passed (the Hub's own
// design), so a repeat or a late arrival earns nothing more, and the row's
// own monotonic-terminal guard (endAttempt, failNative) is what keeps a late
// one from overwriting a reason already recorded.
func (w *Worker) Abort(ctx context.Context, abort pairing.CeremonyAbort) error {
	live, ok := w.relay.attemptFor(abort.AttemptID)
	if !ok {
		return nil
	}

	binding := live.binding
	if binding.AccountID != abort.AccountID || binding.AccountManifestHash != abort.AccountManifestHash {
		// Claim before writing: a failed write loses this record, rather than
		// allowing an untrusted peer to trigger unlimited failing transactions.
		// The recorded subject and hash come from the local binding.
		if !live.recordMismatchOnce() {
			return nil
		}

		err := w.evidence.Record(ctx, audit.AccountSubject(binding.AccountID),
			audit.EventTypeMismatchDetected, binding.AccountManifestHash, w.now())
		if err != nil {
			return werr.Wrapf(err, "recording a ceremony abort that named another account")
		}

		return nil
	}

	err := w.endAttempt(ctx, abort.AttemptID, failed(account.AttemptFailureReplaced))
	if err != nil {
		return werr.Wrapf(err, "ending the attempt the Hub aborted")
	}

	return nil
}
