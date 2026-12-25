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
// A refusal about a LIVE attempt is attempt-terminal on BOTH sides: the frame
// tells the Hub to close it, and the same condition closes it here. Without
// that second half this signer would go on computing an attempt it had just
// told the Hub to abandon — and would answer the next announcement of it as if
// it were still running.
func (w *Worker) Deliver(ctx context.Context, value pairing.Envelope) (*pairing.SignerFrame, error) {
	answered, err := w.relay.deliver(ctx, value)
	if err != nil {
		return nil, err
	}

	// The path is checked before anything is returned, on EVERY branch — a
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
	if answer == nil || answer.Kind != pairing.SignerFrameError {
		return answer, nil
	}

	if answered.Path != relayLive {
		// Not a refusal this signer produced about its own live work, so the
		// rule below does not govern it:
		//
		//   - a ROW answer is a report about an attempt already over, and it
		//     is the whole reason the Hub stops redelivering;
		//   - a SHAPE answer names no attempt at all, so there is nothing for
		//     it to end.
		return answer, nil
	}

	end, err := w.endLocally(ctx, value, answer.Error)
	if err != nil {
		// No frame at all. A terminal code the Hub acts on, over a row this
		// signer left RUNNING, is the one contradiction that outlives the
		// failure: the Hub closes the attempt while the next announcement
		// finds work still due here. Saying nothing leaves the envelope
		// unacknowledged, which the Hub already knows how to retry.
		return nil, werr.Wrapf(err, "recording the attempt this signer refused an envelope for")
	}

	return answerFor(answer, end), nil
}

// answerFor decides what one refused envelope earns on the wire, and the rule
// is ONE sentence: a refusal ABOUT A LIVE ATTEMPT is answered only by the call
// that recorded that attempt's terminal transition.
//
// Three outcomes, and the middle one is the one this exists for:
//
//   - Not a refusal this signer may end an attempt over: a live-path answer
//     whose code is none of the three locallyTerminalFor names. Its code is
//     the answer and it stands. (The row and shape paths never reach here at
//     all — Worker.Deliver returns them before the rule applies.)
//   - About a live attempt, but this call did not record the transition —
//     either something else recorded it first, or the attempt was already gone
//     from the registry by the time the abort ran, because a native failure
//     won the race between Relay.Deliver and endAttempt. The path that DID
//     record it has answered, or is about to, with the reason the row holds; a
//     second attempt-terminal frame would tell the Hub two stories about one
//     attempt and the Hub would act on whichever arrived last. Nothing is
//     said, and the Hub's own redelivery is then answered from the row.
//   - Recorded here: the frame goes out carrying the reason the row records.
func answerFor(answer *pairing.SignerFrame, end localEnd) *pairing.SignerFrame {
	if !end.terminal {
		return answer
	}

	if !end.recorded {
		log.Warn().Str("attempt_id", answer.Error.AttemptID.String()).
			Str("code", answer.Error.Code.String()).Bool("ended_here", end.ended).
			Msg("another path owns this attempt's terminal answer; saying nothing about it")

		return nil
	}

	return restated(answer, end.code)
}

// localEnd is what a locally detected refusal did to the attempt it named.
type localEnd struct {
	// terminal reports that the refusal is one this signer produces ABOUT A
	// LIVE ATTEMPT — the shapes locallyTerminalFor names. It is the axis the
	// answer turns on, and it is not the same as ended: a refusal can be about
	// a live attempt and still find the registry empty, because the native
	// failure it caused got there first.
	terminal bool
	// ended reports that this signer aborted a live attempt of its own over
	// the refusal.
	ended bool
	// recorded reports that THIS call committed the terminal transition.
	recorded bool
	// code is the reason the row now records, which is what the Hub is told.
	code pairing.ErrorCode
}

// restated rebuilds a refusal so the Hub is told the reason the ROW records.
//
// The two can differ for exactly one condition. Everything that reaches here
// has been authenticated — the sender's signature verified and its ciphertext
// opened — so INVALID_ENVELOPE means a participant signed bytes that
// contradict the attempt they belong to. That is a true statement about the
// BYTES; the true statement about the ATTEMPT, once this refusal has ended it,
// is that its native state is gone, which is what the row records and what the
// Hub's own table lets it mint a replacement from. Telling the Hub the
// envelope was invalid would leave it holding a reason it may not remint
// under, and the epoch's key generation would have to wait out the window it
// could have replaced.
//
// The bytes are not forgotten: the refusal that produced this is logged with
// its own code where it was detected.
func restated(answer *pairing.SignerFrame, code pairing.ErrorCode) *pairing.SignerFrame {
	if answer.Error.Code == code {
		return answer
	}

	restated := *answer.Error
	restated.Code = code
	restated.Message = "this attempt's native state is gone and no process can resume it"

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameError, Error: &restated}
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

// Terminate applies an attempt-terminal condition the HUB reported.
//
// A frame that names no attempt is informational and nothing more: the Hub
// answers a resource-level refusal — a manifest acceptance it will not take, a
// certificate acceptance, a transaction approval — with an attempt-terminal
// code and no attempt id at all, and closing "the attempt it
// named" would mean closing whichever one this signer guessed.
func (w *Worker) Terminate(ctx context.Context, reported pairing.ProtocolError) error {
	if reported.AttemptID.IsZero() {
		log.Warn().Str("code", reported.Code.String()).Str("account_id", reported.AccountID.String()).
			Msg("the Hub reported a condition that names no attempt of this signer's")

		return nil
	}

	outcome, terminal := terminalFor(reported.Code)
	if !terminal {
		return nil
	}

	// Nothing is emitted either way: the Hub is the one that spoke, and this
	// half is the row catching up with what it said.
	_, err := w.endAttempt(ctx, reported.AttemptID, outcome)
	if err != nil {
		return werr.Wrapf(err, "ending the attempt the Hub reported")
	}

	return nil
}

// Abort applies the Hub's own statement that one ceremony attempt is over,
// recording this signer's own terminal reason for it rather than the Hub's.
//
// The frame carries no reason at all: the Hub states the fact that the
// attempt is over, and what this signer writes to the local audit record is
// its own decision, not an invitation to read a field an untrusted peer
// chose. ReasonHubAborted permits a replacement attempt.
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
// A mismatch about the self-test of a transfer try leaves the run alive too,
// and records nothing.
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
		if binding.OfTry {
			// A self-test of a transfer try records no evidence: the new
			// holder of a seat holds no account row to file it under, and
			// an abort of a try records none either.
			return nil
		}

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

	//nolint:exhaustruct_v5 // CeremonyAbort earns no answer frame, so no wire code is ever read from this outcome.
	_, err := w.endAttempt(ctx, abort.AttemptID, terminalOutcome{
		state: account.AttemptStateFailed, reason: account.ReasonHubAborted,
	})
	if err != nil {
		return werr.Wrapf(err, "ending the attempt the Hub aborted")
	}

	return nil
}

// endLocally applies an attempt-terminal condition this signer detected itself.
//
// It ends only work the SENDER named. The routing projections beside an
// envelope are labels the sender never signed — put on a refusal so the Hub
// can find the frame it relayed — and an envelope whose header did not decode
// is correlated from exactly those. Acting on them would let anything able to
// write an attempt id end whichever live attempt it named, without holding a
// key: hence the header is decoded again here, and a refusal that does not
// come from a signed header ends nothing.
func (w *Worker) endLocally(
	ctx context.Context, value pairing.Envelope, refusal *pairing.ProtocolError,
) (localEnd, error) {
	var none localEnd

	if refusal == nil || refusal.AttemptID.IsZero() {
		return none, nil
	}

	signed, err := envelope.DecodeHeader(value.HeaderCanonical)
	if err != nil || ids.AttemptID(signed.AttemptID) != refusal.AttemptID {
		return none, nil //nolint:nilerr // an unsigned label names nothing this signer may end.
	}

	outcome, terminal := locallyTerminalFor(refusal.Code)
	if !terminal {
		return none, nil
	}

	end, err := w.endAttempt(ctx, refusal.AttemptID, outcome)
	if err != nil {
		return none, err
	}

	// The refusal came from the LIVE path — Worker.Deliver checked that before
	// calling here — so it is one of this signer's own about work it was
	// running, whatever the registry held by the time the abort ran. That is
	// what decides who may answer for the attempt.
	end.terminal = true

	if end.ended && refusal.Code != outcome.code {
		// The one place the bytes and the attempt earn different words. The
		// Hub is told about the ATTEMPT (restated above); the operator needs
		// what was actually wrong with the frame, and this is where it stays.
		log.Warn().Str("attempt_id", refusal.AttemptID.String()).
			Str("refused", refusal.Code.String()).Str("reported", outcome.code.String()).
			Msg("a refused relay envelope ended a live attempt of this signer's")
	}

	return end, nil
}

// locallyTerminalFor maps the three refusals this signer produces ABOUT A LIVE
// attempt onto the row each one leaves behind. The other two codes the relay
// plane can answer with — STALE_ATTEMPT and NATIVE_STATE_LOST — are what it
// says about an attempt it is NOT running, so there is nothing of its own to
// end.
//
// STALE_ATTEMPT is terminal only on the authenticated live path. Shape refusals
// carry no attempt ID and cannot terminate local execution.
//
// INVALID_ENVELOPE is the one that does not keep its own spelling. Every check
// that produces it runs on an envelope this signer has already authenticated,
// so the code describes bytes a participant signed and then contradicted; what
// this table answers for is the ATTEMPT, and once the abort below has
// destroyed its volatile state the true thing to say about it is
// NATIVE_STATE_LOST — one of the two reasons a replacement may be minted under,
// on the signer's side AND on the Hub's.
//
// Keeping INVALID_ENVELOPE in that answer would cost the epoch its
// replacement: the Hub may not mint under it, so the account would wait out the
// manifest window over one contradictory frame from a participant that may
// simply have restarted.
//
// The other two need no substitution — a replay is two messages the SENDER
// signed under one id, and an expiry is this attempt's own clock — so both
// keep the terminal reason their code names, on the row and on the wire alike.
func locallyTerminalFor(code pairing.ErrorCode) (terminalOutcome, bool) {
	//nolint:exhaustive // the default arm is the answer for every other code.
	switch code {
	case pairing.ErrorInvalidEnvelope:
		return terminalFor(pairing.ErrorNativeStateLost)
	case pairing.ErrorAttemptExpired, pairing.ErrorEnvelopeReplay, pairing.ErrorIntentInvalid:
		return terminalFor(code)
	default:
		//nolint:exhaustruct_v5 // not a refusal about a live attempt: the caller does nothing.
		return terminalOutcome{}, false
	}
}
