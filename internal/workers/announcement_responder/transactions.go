package announcement_responder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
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
		return refuseDecodeGate(err, frame), nil
	}

	// A decision request carries no correlation axis on the wire, so every
	// refusal below would name nothing without this: the intent supplies the
	// account, the manifest hash and the epoch, and the transaction it is about
	// is the local resource a control with no attempt names instead of one.
	control := frame.forAccount(intent.AccountID, intent.AccountManifestHash, intent.KeyEpoch).
		forResource(intent.IntentID)

	candidate, refusal, err := w.receivedIntent(ctx, intent, control.Canonical, control)
	if err != nil {
		return w.refuseIntent(
			ctx,
			control,
			audit.AccountSubject(ids.AccountIDFromUUID(intent.AccountID)),
			intent.Hash(),
			err,
		)
	}
	if refusal != nil {
		return refusal, err
	}

	value, err := w.transactions.Announce(ctx, candidate)
	if err != nil {
		return w.refuseIntent(ctx, control, audit.AccountSubject(candidate.AccountID), candidate.IntentHash, err)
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
		return refuseDecodeGate(err, frame), nil
	}

	// The frame names the attempt; the intent names the account, the manifest
	// hash, the epoch and the transaction the attempt is for.
	control := frame.forAccount(intent.AccountID, intent.AccountManifestHash, intent.KeyEpoch).
		forResource(intent.IntentID)

	value, err := w.transactions.Get(ctx, ids.IntentIDFromUUID(intent.IntentID))
	if err != nil {
		return nil, fmt.Errorf("reading the transaction this attempt signs: %w", err)
	}

	if value == nil {
		// The decision request is due on the Hub too and will arrive; nothing
		// local has been approved yet, so there is nothing to sign or say.
		return nil, nil //nolint:nilnil // no local intent yet; the control stays due.
	}

	refusal, err := w.settleIntent(ctx, value, intent, control.Canonical, control)
	if err != nil || refusal != nil {
		return refusal, err
	}

	if value.Result != nil {
		// The immutable stored payload, byte for byte. It is not a signed
		// decision artifact and is never rebuilt.
		return payload(pairing.ResponseTransactionResult, value.Result.PayloadBytes), nil
	}

	if !w.now().UTC().Before(value.ExpiresAt) {
		// The parent window closed. No signature is produced under an intent
		// whose own window has passed, whatever deadline the Hub announces.
		return refuse(pairing.ErrorAttemptExpired,
			"the transaction this attempt signs has expired", control), nil
	}

	attempt, err := w.transactions.AdoptSigning(ctx, transactionservice.AdoptionDTO{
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
			ctx, audit.AccountSubject(value.AccountID), audit.EventMismatchDetected, value.IntentHash, w.now().UTC())
		if err != nil {
			return nil, fmt.Errorf("recording the intent conflict: %w", err)
		}

		return refuse(pairing.ErrorStaleAttempt,
			"this intent identifier was already received with different bytes", control), nil
	}

	if value.AccountID != ids.AccountIDFromUUID(intent.AccountID) || uint64(value.KeyEpoch) != intent.KeyEpoch {
		return refuse(pairing.ErrorStaleAttempt,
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
		return nil, fmt.Errorf("starting the signing attempt: %w", err)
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

	err = w.transactions.CompleteSigning(writeCtx, transactionservice.ResultDTO{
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
		return nil, fmt.Errorf("recording the transaction result: %w", err)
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
		return nil, fmt.Errorf("recording this signer's part in the signature: %w", err)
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

	over, err := expired(attempt, announcedDeadline(control, live), value.ExpiresAt, w.now().UTC())
	if err != nil {
		return nil, false, err
	}

	if !over {
		return nil, true, nil
	}

	recorded, err := w.transactions.FailSigning(
		ctx, attempt.AttemptID, account.AttemptStateExpired, account.ReasonAttemptExpired)
	if err != nil {
		return nil, false, fmt.Errorf("expiring the signing attempt whose deadline passed: %w", err)
	}

	if !recorded {
		// As on the ceremony side: something else recorded this attempt's end
		// and answered for it, so there is nothing left to say.
		return nil, false, nil
	}

	return refuse(pairing.ErrorAttemptExpired, "this attempt's deadline has passed", control), false, nil
}

// refuseIntent maps permanent ingress failures to relay refusals.
//
// Identifier reuse with different bytes is audited as a security conflict.
// InvalidIntent maps to INTENT_INVALID and reuses the terminal refusal already
// persisted by announcement handling. Unsupported chain/address combinations
// and residual intent refusals map to STALE_ATTEMPT without another audit event.
// Other failures remain retryable rather than being blamed on the intent.
func (w *Worker) refuseIntent(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	intentHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	switch {
	case errors.Is(cause, errorz.TransactionImmutableMismatch):
		err := w.evidence.Record(ctx, subject, audit.EventMismatchDetected, intentHash, w.now().UTC())
		if err != nil {
			return nil, fmt.Errorf("recording the transaction conflict: %w", err)
		}

		// Resolve the immutable-mismatch sentinel matched by this branch. An outer
		// rollback failure must not replace its Conflict classification.
		return refuse(protocolCode(errorz.TransactionImmutableMismatch),
			"this intent identifier was already received with different bytes", control), nil
	case transactiondomain.InvalidIntent(cause):
		// The invalid-intent class is a set of sentinels rather than one, so
		// the cause the guard ran over is what the resolver is given; it
		// judges that class before any Kind in the chain.
		return refuse(protocolCode(cause),
			"this intent is invalid for the account it names", control), nil
	case errors.Is(cause, errorz.TransactionIntentRefused):
		// The intent refusal is explicitly STALE_ATTEMPT by protocol decision, not
		// inferred from its HTTP error Kind.
		return refuse(pairing.ErrorStaleAttempt,
			"this intent cannot be viewed for the account it names", control), nil
	case errors.Is(cause, errorz.TransactionChainGIDUnsupported):
		// Keep this intent refusal's explicit STALE_ATTEMPT classification.
		return refuse(pairing.ErrorStaleAttempt,
			"this intent names a chain no family this build declares, or one outside the account's own networks",
			control), nil
	case errors.Is(cause, errorz.CeremonyExpired):
		// The intent's own window is past the wall clock -- the same permanent
		// property, and the same code, the signing path's sibling check answers
		// (the "has expired" refusal above): structurally valid bytes no
		// decision and no signature may ever be built under. ATTEMPT_EXPIRED is
		// the one code whose action the V1 table fixes for a closed window;
		// leaving it due would re-run the reaction on every reconciliation pass
		// forever and answer nothing.
		return refuse(pairing.ErrorAttemptExpired,
			"the transaction this intent names has a closed window", control), nil
	default:
		return nil, fmt.Errorf("receiving the announced transaction: %w", cause)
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
		err := w.evidence.Record(ctx, subject, audit.EventMismatchDetected, intentHash, w.now().UTC())
		if err != nil {
			return nil, fmt.Errorf("recording the signing attempt conflict: %w", err)
		}

		// STALE_ATTEMPT stays explicit: the guard names a DOMAIN sentinel,
		// and whether its chain also carries an errorz classification is the
		// service's choice, not something this layer can derive a code from.
		return refuse(pairing.ErrorStaleAttempt,
			"this attempt identifier was already adopted for different input", control), nil
	case errors.Is(cause, account.ErrAttemptStillLive):
		// Before ErrAttemptNotRemintable, which this cause also carries: a
		// previous signing attempt that has not finished blocks the fresh
		// identifier only until it does, so the Hub is asked to retry rather
		// than told the work is over. No second native signing starts either
		// way -- the adoption is refused in both. CONTROL_OVERLOAD is this
		// site's own protocol decision and stays explicit.
		return refuse(pairing.ErrorControlOverload,
			"this transaction's previous signing attempt is still finishing; retry this control", control), nil
	case errors.Is(cause, account.ErrAttemptNotRemintable):
		// Explicit STALE_ATTEMPT, for the domain-sentinel reason beside the
		// ErrAttemptConflict arm above.
		return refuse(pairing.ErrorStaleAttempt,
			"this transaction's signing attempt cannot be replaced by a fresh identifier", control), nil
	case errors.Is(cause, transactiondomain.ErrNotApproved):
		return refuse(pairing.ErrorStaleAttempt,
			"this signer's manager has approved no signature for this transaction", control), nil
	case errors.Is(cause, transactiondomain.ErrApprovalUnverified):
		return refuse(pairing.ErrorStaleAttempt,
			"this transaction's stored approval does not verify", control), nil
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
	now := w.now().UTC()
	expiresAt := time.UnixMilli(intent.ExpiresAtUnixMs).UTC()

	if !now.Before(expiresAt) {
		return nil, nil, fmt.Errorf("the announced transaction's window closed at %s: %w",
			expiresAt, errorz.CeremonyExpired)
	}

	accountID := ids.AccountIDFromUUID(intent.AccountID)

	existing, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the account this intent names: %w", err)
	}

	if existing == nil {
		return nil, refuse(pairing.ErrorStaleAttempt,
			"this signer never admitted the account this intent names", control), nil
	}

	if !existing.State.Active() {
		// A decision binds the ACTIVE account and epoch.
		// Without this the manager could be offered, and could approve, a
		// transaction for a key no certificate has ever activated.
		return nil, refuse(pairing.ErrorStaleAttempt,
			"this intent names an account this signer has not activated", control), nil
	}

	if intent.AccountManifestHash != account.PrefixedHash(existing.AccountManifestHash) ||
		intent.KeyEpoch != uint64(existing.KeyEpoch) {
		return nil, refuse(pairing.ErrorStaleAttempt,
			"this intent names a manifest or key epoch this signer did not activate", control), nil
	}

	//nolint:exhaustruct_v5 // a pending transaction carries no description, decision or result yet.
	return &transactiondomain.Transaction{
		IntentID:    ids.IntentIDFromUUID(intent.IntentID),
		AccountID:   accountID,
		KeyEpoch:    existing.KeyEpoch,
		Kind:        intent.Kind,
		ChainGID:    intent.ChainGID,
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: canonicalBytes,
		IntentHash:  intent.Hash(),
		ReceivedAt:  now,
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil, nil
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

// refuseDecodeGate leaves unparsed input uncorrelated because its identifiers
// are untrusted. Parsed but invalid intents retain correlation so the peer can
// apply the refusal to the named work.
func refuseDecodeGate(err error, frame announcement) *pairing.SignerFrame {
	if invalid, ok := errors.AsType[*intentValidationError](err); ok {
		return refuseInvalidIntent(err, invalid.intent, frame)
	}

	return refuseUndecodableIntent(err, frame)
}

// refuseUndecodableIntent returns a permanent refusal for unparseable bytes.
// Repeated delivery cannot repair them. Use fixed response text and log only
// classification, identifiers and size: parser errors may quote peer input.

func refuseUndecodableIntent(err error, frame announcement) *pairing.SignerFrame {
	log.Warn().
		Str("attempt_id", frame.AttemptID.String()).
		Str("refusal", intentDecodeClass(err)).
		Int("canonical_bytes", len(frame.Canonical)).
		Msg("an announced intent does not decode")

	return refuse(protocolCode(transactiondomain.ErrIntentInvalid),
		"the announced intent does not decode", frame)
}

// refuseInvalidIntent is the VALIDATE half's answer, and it is correlated: the
// gate read an intent out of the bytes before rejecting them, so the refusal
// names the account, the manifest hash, the key epoch and the transaction the
// hub can find the bytes under -- the same shape refuseIntent's invalid-intent
// arm answers, and the same code the class resolves to. A terminal report
// without correlation is one the hub ignores (and re-announces forever); this
// one is actable on.
func refuseInvalidIntent(
	err error,
	intent *artifacts.TransactionIntent,
	frame announcement,
) *pairing.SignerFrame {
	log.Warn().
		Str("attempt_id", frame.AttemptID.String()).
		Str("refusal", intentDecodeClass(err)).
		Int("canonical_bytes", len(frame.Canonical)).
		Msg("an announced intent does not validate")

	// The invalid-intent class is what the guard (errors.As above, then the
	// cause's own validate sentinels) proved, so protocolCode may delegate on
	// it: the class is judged before any Kind in the chain.
	control := frame.forAccount(intent.AccountID, intent.AccountManifestHash, intent.KeyEpoch).
		forResource(intent.IntentID)

	return refuse(protocolCode(err), "this intent is invalid for the account it names", control)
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
		return nil, fmt.Errorf("decoding the announced intent: %w", err)
	}

	err = intent.Validate()
	if err != nil {
		return nil, &intentValidationError{
			intent: intent,
			cause:  fmt.Errorf("validating the announced intent: %w", err),
		}
	}

	return intent, nil
}
