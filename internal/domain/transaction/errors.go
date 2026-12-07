package transaction

import (
	"errors"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
)

// The transaction decision vocabulary, the exact counterpart of the
// invitation one and separate from it on purpose: the two aggregates have
// different states and a shared vocabulary would be a shared classification
// the HTTP boundary would have to undo per route.
var (
	// ErrInvalidTransaction reports input NewTransaction will not turn into a
	// row: one the transactions table's own constraints would refuse.
	ErrInvalidTransaction = errors.New("a transaction cannot be built from this input")

	// ErrUnsupportedProtocol marks a family this build does not link or a
	// CAIP-2 namespace the protocol vocabulary does not declare.
	ErrUnsupportedProtocol = errors.New("no transaction implementation is available for this family")

	// ErrIntentInvalid marks transaction bytes this signer must never show to
	// a manager or turn into signing requests. Family-specific causes remain
	// reachable through errors.Is beside this product-level classification.
	ErrIntentInvalid = errors.New("transaction intent is invalid")

	// ErrNotFound reports an intent identifier this signer never received.
	ErrNotFound = errors.New("no such transaction")

	// ErrDecisionConflict reports a transaction that already carries the
	// OTHER decision. An approval that has since moved to SIGNING or SIGNED
	// is still a decision, and reversing it is never a benign duplicate.
	ErrDecisionConflict = errors.New("this transaction already carries a different decision")

	// ErrExpired reports a transaction whose signing window has closed,
	// against the wall clock as well as the stored state.
	ErrExpired = errors.New("this transaction can no longer be decided")

	// ErrNotPending reports a state that admits no decision and carries none
	// — a transaction that failed before a manager ever saw it, for instance.
	ErrNotPending = errors.New("this transaction is not pending a decision")

	// ErrImmutableMismatch reports a locked row whose immutable axes are not
	// the ones the signature was produced over.
	ErrImmutableMismatch = errors.New("this transaction moved between signing and committing the decision")

	// ErrUnstorableKind reports an announced intent kind the transactions.kind
	// column cannot hold, whatever the hub means by it — see CheckKind, which
	// is the rule, and is the announcement door's own because the database
	// answers such a kind with an input error rather than a constraint
	// violation.
	ErrUnstorableKind = errors.New("this intent kind is not one this signer can store")
)

// ErrResultSuperseded reports a signature result handed in for an attempt this
// transaction no longer points at.
//
// A signing attempt's deadline is enforced on inbound envelopes only, so the
// local computation runs to the end even after the Hub expired the attempt and
// this signer adopted the replacement. The result that arrives then is not
// wrong -- it is simply not this transaction's any more, and storing it would
// mark the row SIGNED under an attempt the Hub closed while the replacement
// stayed RUNNING for good.
var ErrResultSuperseded = errors.New(
	"this transaction no longer points at the attempt that produced this result")

// ErrNotApproved reports a transaction the Hub asked this signer to sign
// without a stored manager approval to sign under. Every signature in this
// delivery is authorized by an explicit manager decision,
// so an approval that is absent or negative is a refusal rather
// than a state to wait in.
var ErrNotApproved = errors.New("this transaction carries no manager approval")

// ErrApprovalUnverified reports a stored approval that does not verify as this
// signer's own signed decision about this transaction: it does not decode, its
// signature is not this identity's, or it is a real approval of some OTHER
// intent, account or epoch replayed onto this row.
//
// It is a distinct sentinel from ErrNotApproved because it means something
// different and is answered differently. An absent or negative approval is an
// ordinary state a transaction can be in; an approval that does not verify is
// a row somebody wrote that no manager action produced, and it is recorded in
// the audit chain rather than merely refused.
var ErrApprovalUnverified = errors.New("this transaction's stored approval does not verify")

// InvalidIntent classifies permanent defects in intent bytes: invalid family
// payloads, unsupported kinds, foreign inputs, failed structural validation and
// the product's wrapper for those failures.
//
// Announcement persistence, relay responses and terminal-attempt recording
// share this predicate so they agree on INTENT_INVALID, including when another
// error classification wraps the underlying cause.
func InvalidIntent(err error) bool {
	return errors.Is(err, chain.ErrInputForeign) ||
		errors.Is(err, chain.ErrIntentInvalid) ||
		errors.Is(err, chain.ErrKindUnsupported) ||
		errors.Is(err, artifacts.ErrIntentInvalid) ||
		errors.Is(err, ErrIntentInvalid)
}

// InvalidIntentClass names WHICH member of the class a failure carries, in a
// closed vocabulary of five strings.
//
// It exists so that a refusal can be reported without reporting the failure
// itself. A family's error message is written to be read by a developer and
// quotes the input it refused -- chain/evm renders the recipient it rejected
// with %q, and the decimal-field refusals echo the string they were given --
// so a log line built from the cause carries payload contents, in a volume a
// hostile Hub chooses. The class is the part of that failure an operator acts
// on, and it is bounded by construction.
//
// artifacts.ErrIntentInvalid shares the product classification's string: both
// say the INTENT is what failed, and which package raised the sentinel says
// nothing an operator acts on that the class does not already say.
//
// "unclassified" is unreachable from a caller whose guard is InvalidIntent
// above; it exists because a naming function may not panic on the path that
// reports a refusal.
func InvalidIntentClass(err error) string {
	switch {
	case errors.Is(err, chain.ErrInputForeign):
		return "chain.input_foreign"
	case errors.Is(err, chain.ErrIntentInvalid):
		return "chain.intent_invalid"
	case errors.Is(err, chain.ErrKindUnsupported):
		return "chain.kind_unsupported"
	case errors.Is(err, artifacts.ErrIntentInvalid), errors.Is(err, ErrIntentInvalid):
		return "transaction.intent_invalid"
	default:
		return "unclassified"
	}
}

// WithheldCauseError keeps a cause reachable for errors.Is while refusing to
// render its text. A family's error message quotes the input it refused --
// InvalidIntentClass's own comment names the %q -- so a chain that carries
// the cause verbatim prints Hub-chosen bytes wherever it is logged.
// Error reports the class; Unwrap preserves the sentinel checks
// (InvalidIntent, protocolCode) that run over this chain today.
type WithheldCauseError struct{ Cause error }

func (e *WithheldCauseError) Error() string {
	return "cause withheld, class " + InvalidIntentClass(e.Cause)
}

func (e *WithheldCauseError) Unwrap() error { return e.Cause }
