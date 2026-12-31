package announcementresponder

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// transactionDecision reacts to the Hub's announcement that a transaction is
// awaiting this signer's decision.
//
// Like the account manifest announcement it never decides: every transaction
// decision in this delivery is an explicit manager action through the API.
// It persists the intent the first time it sees it
// and resends the manager's stored approval or rejection whenever one exists.
func (w *Worker) transactionDecision(
	ctx context.Context,
	frame announcement,
) (*pairing.SignerFrame, error) {
	intent, err := decodeIntent(frame.Canonical)
	if err != nil {
		return w.refuseDecodeGate(err, frame, frame.forIntent), nil
	}

	// A decision request carries nothing outside its intent: the answer names
	// the intent and the account it is for.
	control := frame.forIntent(intent)

	candidate, refusal, err := w.receivedIntent(ctx, intent, control.Canonical, control)
	if err != nil {
		return w.refuseIntentCause(
			ctx,
			control,
			audit.AccountSubject(ids.AccountID(intent.AccountID)),
			intent.Hash(),
			err,
		)
	}
	if refusal != nil {
		return refusal, err
	}

	value, err := w.transactions.Announce(ctx, candidate)
	if err != nil {
		return w.refuseIntentCause(ctx, control, audit.AccountSubject(candidate.AccountID), candidate.IntentHash, err)
	}

	if value == nil || value.Decision == nil {
		return nil, nil //nolint:nilnil // no decision to send yet; the control stays due on the Hub.
	}

	return answer(pairing.ResponseTransactionApproval, value.Decision.ArtifactBytes)
}

// signingAttempt reacts to the Hub's announcement of a signing attempt for one
// minimal quorum.
//
// The intent is the same artifact the decision request carried, and it is
// compared against the stored one byte for byte: an identifier reused with
// different bytes is a protocol/security failure rather than a second request.
// What this method owns is the adoption of the
// Hub-minted attempt id and the persistence of the immutable result; the
// signature itself is behind the attempt-execution port.
func (w *Worker) signingAttempt(
	ctx context.Context,
	frame announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	intent, err := decodeIntent(frame.Canonical)
	if err != nil {
		return w.refuseDecodeGate(err, frame, func(intent *artifacts.TransactionIntent) announcement {
			return frame.forAttempt(intent.AccountID)
		}), nil
	}

	// The frame names the attempt; the intent names the account it is for.
	control := frame.forAttempt(intent.AccountID)

	// The quorum's order is the hub's word, and its first member is the
	// result party: a list in any order but strictly ascending is refused,
	// never sorted here.
	if !ids.StrictlyAscending(control.QuorumSignerIDs) {
		return refuseIntent(intentQuorumOrder, "this attempt's signing quorum is not strictly ascending", control), nil
	}

	value, answered, err := w.signable(ctx, intent, control)
	if err != nil || answered != nil {
		return answered, err
	}

	if !w.now().Before(value.ExpiresAt) {
		// The parent window closed. No signature is produced under an intent
		// whose own window has passed, whatever deadline the Hub announces.
		return refuseIntent(intentSignerExpired, "the transaction this attempt signs has expired", control), nil
	}

	attempt, err := w.transactions.AdoptSigning(ctx, SigningAdoption{
		IntentID:     value.IntentID,
		AttemptID:    control.AttemptID,
		RequestBytes: value.IntentBytes,
		RequestHash:  value.IntentHash,
		ExpiresAt:    deadlineOf(control, value.ExpiresAt),
		LiveDeadline: live,
	})
	if err != nil {
		return w.refuseSigning(ctx, control, audit.AccountSubject(value.AccountID), value.IntentHash, err)
	}

	return w.runSigning(ctx, value, attempt, intent, control, live)
}

// signable reads the transaction a signing attempt signs, and answers the
// attempt when it is not one to run: the transaction this signer stored
// answers it first (settleStored), then the state it holds of the account
// (heldForSigning). An intent this signer holds no transaction of, at a
// state it holds, is one it was never asked to decide on: its managers
// approved nothing.
func (w *Worker) signable(
	ctx context.Context, intent *artifacts.TransactionIntent, control announcement,
) (*transactiondomain.Transaction, *pairing.SignerFrame, error) {
	value, present, err := w.transactions.Get(ctx, ids.IntentID(intent.IntentID))
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the transaction this attempt signs")
	}

	if present {
		settled, settleErr := w.settleStored(ctx, value, intent, control)
		if settleErr != nil || settled != nil {
			return nil, settled, settleErr
		}
	}

	refusal, err := w.heldForSigning(ctx, intent, control)
	if err != nil || refusal != nil {
		return nil, refusal, err
	}

	if !present {
		return nil, refuseIntent(intentNotApproved, "this signer holds no decision on the intent this attempt signs",
			control), nil
	}

	return value, nil, nil
}

// settleStored answers a signing attempt from the transaction this signer
// stored for its intent: a refusal when the intent is not the stored one, the
// stored result once there is one, and nothing otherwise.
func (w *Worker) settleStored(
	ctx context.Context,
	value *transactiondomain.Transaction,
	intent *artifacts.TransactionIntent,
	control announcement,
) (*pairing.SignerFrame, error) {
	refusal, err := w.settleIntent(ctx, value, intent, control.Canonical, control)
	if err != nil || refusal != nil {
		return refusal, err
	}

	if value.Result != nil {
		// The immutable stored payload, byte for byte. It is not a signed
		// decision artifact and is never rebuilt.
		return payload(pairing.ResponseTransactionResult, value.Result.PayloadBytes), nil
	}

	return nil, nil //nolint:nilnil // nothing stored answers the attempt yet.
}

// heldForSigning refuses a signing attempt the state this node holds of the
// account does not take: an account it never admitted, or holds at another
// key epoch than the intent's, or does not hold active yet, or holds under
// another manifest. The key epoch decides between a state the node does not
// hold yet and the share of an earlier state, which it does not hold.
func (w *Worker) heldForSigning(
	ctx context.Context, intent *artifacts.TransactionIntent, control announcement,
) (*pairing.SignerFrame, error) {
	existing, admitted, err := w.accounts.Account(ctx, ids.AccountID(intent.AccountID))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account this attempt signs for")
	}

	switch {
	case !admitted:
		return lacking(heldNoSeat, "this signer never admitted the account this attempt signs for", control), nil
	case existing.Terminated():
		return lacking(heldNoShare, "this signer holds the account this attempt signs for as failed", control), nil
	case intent.KeyEpoch > uint64(existing.KeyEpoch):
		return lacking(heldStateBehind, "this attempt signs at a key epoch above this signer's", control), nil
	case intent.KeyEpoch < uint64(existing.KeyEpoch):
		return lacking(heldNoShare, "this attempt signs at a key epoch below this signer's", control), nil
	case !existing.State.Active():
		return lacking(heldStateBehind, "this signer does not hold the account active yet", control), nil
	case intent.AccountManifestHash != account.PrefixedHash(existing.AccountManifestHash):
		return refuseIntent(intentInvalid, "this attempt names a manifest this signer did not activate", control), nil
	default:
		return nil, nil //nolint:nilnil // the node holds the state the attempt signs under.
	}
}

// settleIntent refuses a signing attempt whose intent is not the one this
// signer holds, or whose axes are not the pair it committed.
func (w *Worker) settleIntent(
	ctx context.Context,
	value *transactiondomain.Transaction,
	intent *artifacts.TransactionIntent,
	canonicalBytes []byte,
	control announcement,
) (*pairing.SignerFrame, error) {
	if value.IntentHash != intent.Hash() || !bytes.Equal(value.IntentBytes, canonicalBytes) {
		err := w.evidence.Record(
			ctx, audit.AccountSubject(value.AccountID), audit.EventTypeMismatchDetected, value.IntentHash, w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the intent conflict")
		}

		return refuseIntent(intentConflicting,
			"this intent identifier was already received with different bytes", control), nil
	}

	if value.AccountID != ids.AccountID(intent.AccountID) || uint64(value.KeyEpoch) != intent.KeyEpoch {
		return refuseIntent(intentConflicting,
			"this attempt names an account or epoch other than the stored intent's", control), nil
	}

	//nolint:nilnil // nothing to refuse; the caller goes on.
	return nil, nil
}

// runSigning runs one adopted signing attempt and commits what it produced.
//
// Only the designated result party answers: a participant that took part
// without assembling the result returns nothing at all, because the immutable
// raw transaction result payload is that one party's to produce
// and an empty one would be a claim this signer cannot support.
func (w *Worker) runSigning(
	ctx context.Context,
	value *transactiondomain.Transaction,
	attempt *account.Attempt,
	intent *artifacts.TransactionIntent,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	settled, run, err := w.settleLiveSigning(ctx, attempt, value, control, live)
	if err != nil || !run {
		return settled, err
	}

	err = w.transactions.BeginSigning(ctx, attempt.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "starting the signing attempt")
	}

	result, release, err := w.execution.RunSigning(ctx, SigningRequest{
		Attempt: attempt, Intent: intent, Quorum: control.QuorumSignerIDs,
	})

	// Release after outcome handling, including failure and panic paths.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, attempt, control, err)
	}

	// Keep the registration through result persistence and use an independent
	// bounded context so session cancellation cannot discard completed work.
	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	if !result.Completed {
		return w.completeParticipation(writeCtx, value.IntentID, attempt.AttemptID)
	}

	err = w.transactions.CompleteSigning(writeCtx, SigningCompletion{
		IntentID:        value.IntentID,
		AttemptID:       attempt.AttemptID,
		Result:          result.Result,
		RawTransaction:  result.RawTransaction,
		TransactionHash: result.TransactionHash,
		Form:            result.Form,
	})

	if errors.Is(err, transactiondomain.ErrResultSuperseded) {
		// This attempt finished after something else closed it -- the Hub's
		// own expiry and the replacement this signer then adopted. Nothing was
		// stored, so there is nothing to say: answering with these bytes would
		// put a payload on the wire that no row holds, and the Hub is already
		// running the replacement.
		return nil, nil //nolint:nilnil // understood, nothing committed to say.
	}

	if err != nil {
		return nil, werr.Wrapf(err, "recording the transaction result")
	}

	return payload(pairing.ResponseTransactionResult, result.Result), nil
}

// completeParticipation records local completion without a response. A stale
// attempt is silent, just like a superseded result-party completion.
func (w *Worker) completeParticipation(
	ctx context.Context,
	intentID ids.IntentID,
	attemptID ids.AttemptID,
) (*pairing.SignerFrame, error) {
	err := w.transactions.CompleteParticipation(ctx, intentID, attemptID)
	if errors.Is(err, transactiondomain.ErrResultSuperseded) {
		//nolint:nilnil // the remint or terminal outcome already closed this work.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(err, "recording this signer's part in the signature")
	}

	//nolint:nilnil // took part, produced no result: nothing to say.
	return nil, nil
}

// settleLiveSigning answers for a signing attempt that is already over, and
// expires one whose window has closed.
//
// A SUCCEEDED attempt is answered from the TRANSACTION's stored payload rather
// than from the attempt's own response bytes, because the two are the same
// bytes and the transaction is where the manager reads them. Everything else
// is the shared terminal vocabulary.
func (w *Worker) settleLiveSigning(
	ctx context.Context,
	attempt *account.Attempt,
	value *transactiondomain.Transaction,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, bool, error) {
	if value.Result != nil && attempt.State.Succeeded() {
		return payload(pairing.ResponseTransactionResult, value.Result.PayloadBytes), false, nil
	}

	settled, run, err := settle(attempt, pairing.ResponseTransactionResult, control)
	if err != nil || !run {
		return settled, false, err
	}

	if _, registered := w.relay.attemptFor(attempt.AttemptID); registered {
		// The relay registry is authoritative for live work: ExtendLease does not
		// update this row. Using the stale stored deadline could admit a replacement
		// while the original native job still holds the same share.
		return nil, true, nil
	}

	over, err := expired(attempt, announcedDeadline(control, live), value.ExpiresAt, w.now())
	if err != nil {
		return nil, false, err
	}

	if !over {
		return nil, true, nil
	}

	recorded, err := w.transactions.FailSigning(
		ctx, attempt.AttemptID, account.AttemptStateExpired, account.AttemptFailureDeadlinePassed)
	if err != nil {
		return nil, false, werr.Wrapf(err, "expiring the signing attempt whose deadline passed")
	}

	if !recorded {
		// As on the ceremony side: something else recorded this attempt's end
		// and answered for it, so there is nothing left to say.
		return nil, false, nil
	}

	return refuse(pairing.RefusalReasonAttemptFailed, "this attempt's deadline has passed", control), false, nil
}

// refuseIntentCause maps permanent ingress failures to their answer
// (intentVerdicts).
//
// Identifier reuse with different bytes is audited as a security conflict.
// Every other failure remains retryable rather than being blamed on the
// intent.
func (w *Worker) refuseIntentCause(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	intentHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	switch {
	case errors.Is(cause, errorz.TransactionImmutableMismatch):
		err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, intentHash, w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the transaction conflict")
		}

		return refuseIntent(intentConflicting,
			"this intent identifier was already received with different bytes", control), nil
	case transactiondomain.InvalidIntent(cause):
		return refuseIntent(intentInvalid, "this intent is invalid for the account it names", control), nil
	case errors.Is(cause, errorz.TransactionIntentRefused):
		return refuseIntent(intentInvalid, "this intent cannot be viewed for the account it names", control), nil
	case errors.Is(cause, errorz.TransactionChainGIDUnsupported):
		return refuseIntent(intentInvalid,
			"this intent names a chain no family this build declares, or one outside the account's own networks",
			control), nil
	case errors.Is(cause, errorz.CeremonyExpired):
		// The intent's own window is past the wall clock: structurally valid
		// bytes no decision and no signature may ever be built under. Leaving
		// it due would re-run the reaction on every reconciliation pass
		// forever and answer nothing.
		return refuseIntent(intentOutOfWindow, "the transaction this intent names has a closed window", control), nil
	default:
		return nil, werr.Wrapf(cause, "receiving the announced transaction")
	}
}

// refuseSigning maps adoption refusals without duplicating their evidence.
// Attempt-identifier reuse is audited before answering, with hashes only.
// Invalid stored approvals use the evidence recorded by AdoptSigning.
// Disallowed replacement and missing manager approval are ordinary refusals.
func (w *Worker) refuseSigning(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	intentHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	switch {
	case errors.Is(cause, account.ErrAttemptConflict):
		err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, intentHash, w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the signing attempt conflict")
		}

		return refuseIntent(intentAttemptReused,
			"this attempt identifier was already adopted for different input", control), nil
	case errors.Is(cause, account.ErrAttemptStillLive):
		// Before ErrAttemptNotRemintable, which this cause also carries: a
		// previous signing attempt that has not finished blocks the fresh
		// identifier only until it does, so the Hub is asked to retry rather
		// than told the work is over. No second native signing starts either
		// way -- the adoption is refused in both.
		return overloaded(
			"this transaction's previous signing attempt is still finishing; retry this control", control), nil
	case errors.Is(cause, account.ErrAttemptNotRemintable):
		return refuseIntent(intentAttemptReused,
			"this transaction's signing attempt cannot be replaced by a fresh identifier", control), nil
	case errors.Is(cause, transactiondomain.ErrNotApproved):
		return refuseIntent(intentNotApproved,
			"this signer's manager has approved no signature for this transaction", control), nil
	case errors.Is(cause, transactiondomain.ErrApprovalUnverified):
		return refuseIntent(intentNotApproved, "this transaction's stored approval does not verify", control), nil
	default:
		return nil, cause
	}
}

// receivedIntent maps the announced artifact onto the row this signer stores.
//
// The window is checked against the wall clock here for the same reason a
// vault's is: a transaction whose window has already closed cannot be stored
// at all, because the row would have to claim it expires before it was
// received.
func (w *Worker) receivedIntent(
	ctx context.Context,
	intent *artifacts.TransactionIntent,
	canonicalBytes []byte,
	control announcement,
) (*transactiondomain.Transaction, *pairing.SignerFrame, error) {
	now := w.now()
	expiresAt := time.UnixMilli(intent.ExpiresAtUnixMs).UTC()

	if !now.Before(expiresAt) {
		return nil, nil, werr.Wrapf(
			errorz.CeremonyExpired,
			"the announced transaction's window closed at %s",
			expiresAt,
		)
	}

	accountID := ids.AccountID(intent.AccountID)

	existing, admitted, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account this intent names")
	}

	if !admitted {
		return nil, refuseIntent(intentUnknownState,
			"this signer never admitted the account this intent names", control), nil
	}

	if !existing.State.Active() {
		// A decision binds the ACTIVE account and epoch.
		// Without this the manager could be offered, and could approve, a
		// transaction for a key no certificate has ever activated.
		return nil, refuseIntent(intentUnknownState,
			"this intent names an account this signer has not activated", control), nil
	}

	if intent.AccountManifestHash != account.PrefixedHash(existing.AccountManifestHash) ||
		intent.KeyEpoch != uint64(existing.KeyEpoch) {
		return nil, refuseIntent(intentUnknownState,
			"this intent names a manifest or key epoch this signer did not activate", control), nil
	}

	received, err := transactiondomain.NewTransaction(transactiondomain.Params{
		IntentID:    ids.IntentID(intent.IntentID),
		AccountID:   accountID,
		KeyEpoch:    existing.KeyEpoch,
		Kind:        intent.Kind,
		ChainGID:    intent.ChainGID,
		IntentBytes: canonicalBytes,
		IntentHash:  intent.Hash(),
		ExpiresAt:   expiresAt,
	}, now)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "storing the announced transaction")
	}

	return received, nil, nil
}

// intentDecodeClass names WHICH half of the decode gate failed, in a closed
// vocabulary: the InvalidIntent classes for validation refusals, one string
// for bytes that do not decode at all. It judges the sentinels the gate's two
// stages actually raise -- vks-core's validate class (artifacts.ErrIntentInvalid,
// the one class Validate wraps that survives a successful decode) through the
// domain's InvalidIntent predicate, and the parser's own classes
// (artifacts.ErrInvalid, and its ErrUnsupported for a foreign version) as the
// undecodable residual. It exists for the same reason InvalidIntentClass does
// -- a refusal is reported without reporting the failure, whose message quotes
// the Hub's own bytes.
func intentDecodeClass(err error) string {
	if transactiondomain.InvalidIntent(err) {
		return transactiondomain.InvalidIntentClass(err)
	}

	return "transaction.canonical_undecodable"
}

// intentValidationError is the decode gate's VALIDATE half: the canonical
// bytes parsed -- an intent came out of them, so its account, manifest hash,
// key epoch and transaction id are known -- and that intent failed its own
// structural rules. The parsed intent travels inside the error for exactly one
// purpose: the refusal about it can be correlated (refuseInvalidIntent), where
// a refusal about bytes that never parsed has no axes to name. errors.As on
// this type is how the gate's two halves are told apart.
type intentValidationError struct {
	intent *artifacts.TransactionIntent
	cause  error
}

func (e *intentValidationError) Error() string { return e.cause.Error() }

func (e *intentValidationError) Unwrap() error { return e.cause }

// refuseDecodeGate answers an intent the gate refused. Bytes that do not
// parse name no account and no intent, so nothing can be answered about them:
// the frame is dropped and logged within a budget, since a hub can send such
// bytes as often as it likes. A parsed but invalid intent names its subject --
// the intent for a decision request, the session for a signing attempt, as
// named calls it -- and is refused check_failed, an answer a function of the
// bytes alone.
func (w *Worker) refuseDecodeGate(
	err error, frame announcement, named func(*artifacts.TransactionIntent) announcement,
) *pairing.SignerFrame {
	invalid, ok := errors.AsType[*intentValidationError](err)

	count, speak := within(&w.selfTestDrops.intents)
	if speak {
		log.Warn().
			Str("attempt_id", frame.AttemptID.String()).
			Str("refusal", intentDecodeClass(err)).
			Int("canonical_bytes", len(frame.Canonical)).
			Bool("parsed", ok).
			Int64("seen_so_far", count).
			Msg("an announced intent does not decode or does not validate")
	}

	if !ok {
		return nil
	}

	return refuseIntent(intentMalformed, "this intent fails its own validation", named(invalid.intent))
}

// decodeIntent reads the exact intent an announcement carries and checks it
// against its own rules before a single row is written.
//
// Everything family-specific is the family's own: the announce step's view
// renders (and so refuses) the payload through the family over the account's
// format, and a signing attempt's plan is built by the family's Prepare, which
// owns input ownership. No family carries a local copy of either check here
// any more.
//
// It is an intent-level refusal, an error rather than a wire frame, so nothing
// is written. The PARSE half and the VALIDATE half are told apart by the error
// type (intentValidationError above): the caller answers the first
// uncorrelated and the second correlated (refuseDecodeGate) -- never a control
// left due.
func decodeIntent(canonicalBytes []byte) (*artifacts.TransactionIntent, error) {
	intent, err := artifacts.DecodeTransactionIntent(canonicalBytes)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the announced intent")
	}

	err = intent.Validate()
	if err != nil {
		return nil, &intentValidationError{
			intent: intent,
			cause:  werr.Wrapf(err, "validating the announced intent"),
		}
	}

	return intent, nil
}
