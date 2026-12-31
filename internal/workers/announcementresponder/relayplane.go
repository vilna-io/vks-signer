package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/envelope"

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
// A stream error about an AUTHENTICATED envelope of a live attempt also ends
// that attempt here: a participant signed bytes that contradict the attempt
// they belong to, and no redelivery repairs that. Without this second half
// this node would go on computing an attempt whose rounds it can no longer
// trust. The envelope's error goes out either way: it is about the envelope,
// and the attempt's end is answered from its row on the next delivery.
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

	answer := answered.Frame
	if answered.Path != relayLive || answer == nil || answer.Kind != pairing.SignerFrameError {
		// Not a stream error this node produced about its own live work, so
		// the rule above does not govern it: a ROW answer is the verdict of an
		// attempt already over, and a SHAPE answer names no attempt at all.
		return answer, nil
	}

	err = w.endLocally(ctx, value, answer.Error)
	if err != nil {
		// No frame at all. The envelope stays unacknowledged, which the hub
		// already knows how to retry, and the row is not left claiming a run
		// this node has stopped trusting.
		return nil, werr.Wrapf(err, "recording the attempt this signer refused an envelope for")
	}

	return answer, nil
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

// endLocally ends the live attempt an authenticated envelope's stream error
// names.
//
// It ends only work the SENDER named. The routing projections beside an
// envelope are labels the sender never signed, so the header is decoded again
// here, and an error that does not name the attempt the signed header names
// ends nothing. The run's live state is destroyed with it, which is what the
// row records: native_state_lost, one of the failures a replacement attempt
// may follow.
func (w *Worker) endLocally(ctx context.Context, value pairing.Envelope, refusal *pairing.ProtocolError) error {
	if refusal == nil || refusal.AttemptID.IsZero() {
		return nil
	}

	signed, err := envelope.DecodeHeader(value.HeaderCanonical)
	if err != nil || ids.AttemptID(signed.AttemptID) != refusal.AttemptID {
		return nil //nolint:nilerr // an unsigned label names nothing this signer may end.
	}

	log.Warn().Str("attempt_id", refusal.AttemptID.String()).Str("refused", refusal.Code.String()).
		Msg("a refused relay envelope ends a live attempt of this signer's")

	return w.endAttempt(ctx, refusal.AttemptID, nativeStateLost())
}
