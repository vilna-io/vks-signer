package transactionservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Decide commits a manager's approval or rejection of a signing intent.
//
// It settles against the loaded aggregate, signs outside the transaction, then
// locks and revalidates before atomically storing the decision and audit event.
// A signature for a row that changed is discarded. Success means a local commit,
// not communication with the Hub or a transaction signed by the account key.

// DecideAuthenticated revalidates the session before settlement and before the final write.
func (s *Service) DecideAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	dto DecideDTO,
) (DecideResp, error) {
	if s.authorizer == nil {
		return DecideResp{}, werr.Wrapf(errorz.BackendFailure, "authenticated decisions require configuration")
	}
	decision, err := s.domainMapper.ToDecision(dto)
	if err != nil {
		return DecideResp{}, werr.Wrapf(err, "reading the manager's verdict")
	}

	effects, err := effectsOf(decision)
	if err != nil {
		return DecideResp{}, err
	}

	intentID := ids.IntentID(dto.TransactionID)
	decidedAt := decisionInstant(s.now())

	current, settled, err := s.readAuthenticated(ctx, principal, intentID, decision, decidedAt)
	if err != nil {
		return DecideResp{}, err
	}

	if settled {
		return s.respMapper.ToOneResp(current), nil
	}

	proposed := proposedDecision(current, decision, decidedAt)

	signedBytes, err := s.sign(ctx, current, proposed, effects.verdict)
	if err != nil {
		return DecideResp{}, err
	}

	stored := storedDecision(proposed, signedBytes)

	var updated *transactiondomain.Transaction

	err = s.manager.Do(ctx, func(ctx context.Context) error {
		actor, authErr := s.authorize(ctx, principal)
		if authErr != nil {
			return authErr
		}

		var commitErr error
		updated, commitErr = s.commit(ctx, proposed, effects, stored, actor)

		return commitErr
	})
	if err != nil {
		return DecideResp{}, werr.Wrapf(err, "recording the transaction decision")
	}

	// A use case that answered neither a projection nor a refusal is a bug in
	// this process, not a client error: commit's own contract is to return a
	// transaction whenever it returns a nil error, and a transport boundary
	// trusting that without a check is exactly the nil dereference this line
	// prevents. It lives here rather than at the boundary because the
	// boundary cannot tell a bug in this package from an answer.
	if updated == nil {
		return DecideResp{}, werr.Wrapf(
			errorz.BackendFailure,
			"the transaction decision produced neither a projection nor a refusal",
		)
	}

	return s.respMapper.ToOneResp(updated), nil
}

// settle answers every situation in which no new decision is written.
//
// The stored decision is keyed off the decision column rather than the state,
// and that is what makes it right for a transaction: an approval that has
// since moved to SIGNING, SIGNED or FAILED is still the manager's decision,
// and a resend of it must return those same bytes rather than a refusal that
// the row is no longer pending.
//
// As on the invitation side, a committed decision is answered BEFORE the
// expiry check: the window closes while a signature is in flight far more
// often than not, and the artifact must stay readable.
func (s *Service) settle(
	value *transactiondomain.Transaction,
	decision transactiondomain.Decision,
	now time.Time,
) (*transactiondomain.Transaction, error) {
	switch {
	case value == nil:
		return nil, werr.Wrapf(transactiondomain.ErrNotFound, "this signer has no transaction with that identifier")

	case value.Decision != nil && value.Decision.Decision == decision:
		return value.Clone(), nil

	case value.Decision != nil:
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionDecisionConflict, transactiondomain.ErrDecisionConflict),
			"this transaction already carries a different manager decision",
		)
	}

	lapsed, err := s.windowClosed(value, now)
	if err != nil {
		return nil, err
	}

	switch {
	case value.State.Expired(), lapsed:
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionExpired, transactiondomain.ErrExpired),
			"this transaction's signing window has closed",
		)

	case !value.State.AwaitingDecision():
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionNotPending, transactiondomain.ErrNotPending),
			"this transaction is not pending a manager decision",
		)

	default:
		// (nil, nil) is this function's "there is nothing to answer, go on and
		// decide" signal, and it is the one the two callers already branch on.
		// A sentinel error instead would put an error on the happy path that
		// both of them would have to unwrap and discard.
		//nolint:nilnil // the signal above, not an invalid value.
		return nil, nil
	}
}

// windowClosed answers whether the intent's window has elapsed, and it reads
// that window from the CANONICAL intent rather than from the row's own column.
//
// The two agree by construction: the announcement gate reconciles them before
// the row is written, and neither process role holds an UPDATE privilege on
// expires_at. This is the check that does not depend on either of those facts
// holding. The signed intent is the only statement about its own window that
// anybody signed, and an approval produced past it is one the Hub refuses
// after this signer has told its manager it holds one.
//
// It runs AFTER the committed-decision branches above, deliberately: a stored
// decision must stay readable however the bytes beside it decode, which is the
// same order the window check already had.
func (s *Service) windowClosed(value *transactiondomain.Transaction, now time.Time) (bool, error) {
	intent, err := s.domainMapper.ToIntent(value.IntentBytes)
	if err != nil {
		return false, werr.Wrapf(
			errors.Join(errorz.TransactionDecisionInvalid, err),
			"decoding the intent bytes the row carries",
		)
	}

	if intent.Hash() != value.IntentHash {
		return false, werr.Wrapf(
			errors.Join(errorz.TransactionImmutableMismatch, transactiondomain.ErrImmutableMismatch),
			"the row's intent hash does not cover the intent bytes it stores",
		)
	}

	return !now.Before(time.UnixMilli(intent.ExpiresAtUnixMs).UTC()), nil
}

// commit writes the business decision inside its caller's transaction.
// Authenticated callers already hold settings, ordered users and session locks.
//
// Lock ordering: the intent's own row lock first, the audit chain's advisory
// lock second, inside Append. The pairing use case takes the pairing lock
// before the audit lock, and a decision never takes the pairing lock at all,
// so no two transactions here hold the same two locks in opposite orders.
func (s *Service) commit(
	ctx context.Context,
	proposed transactiondomain.ProposedDecision,
	effects decisionEffects,
	stored *transactiondomain.StoredDecision,
	actor audit.Actor,
) (*transactiondomain.Transaction, error) {
	locked, err := s.repo.GetLockByIntentID(ctx, proposed.IntentID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the transaction")
	}

	// The clock is read AGAIN, under the lock, and it is not the instant the
	// artifact was signed at: producing a signature takes unbounded wall time,
	// and a signing window that was open when it started can be closed by the
	// time this transaction opens. An approval committed past its own deadline
	// is one the Hub refuses after this signer has told its manager it holds.
	committedAt := decisionInstant(s.now())

	settled, err := s.settle(locked, proposed.Decision, committedAt)
	if err != nil || settled != nil {
		return settled, err
	}

	if !sameTransactionAxes(locked, proposed) {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionImmutableMismatch, transactiondomain.ErrImmutableMismatch),
			"this transaction's immutable axes are not the ones the decision was signed over",
		)
	}

	// The settle above guaranteed the row was still awaiting a decision, both
	// on the unlocked read and again here under the lock, so the command
	// cannot refuse; effectsOf validated the verdict before anything was
	// signed.
	decideErr := effects.decide(locked, stored, proposed.DecidedAt)
	if decideErr != nil {
		return nil, werr.Wrapf(decideErr, "the transaction refuses the decision")
	}

	affected, err := s.repo.UpdateDecision(ctx, locked)
	if err != nil {
		return nil, werr.Wrapf(err, "updating the transaction decision")
	}

	if affected != 1 {
		return nil, werr.Wrapf(errorz.StorageFailure, "the transaction decision updated an unexpected number of rows")
	}

	// proposed.DecidedAt, not committedAt: the chain records the decision that
	// was signed, at the instant its artifact says it was made.
	_, err = s.humanAuditor.AppendWithActor(
		ctx,
		audit.AccountSubject(locked.AccountID),
		effects.auditEvent,
		stored.ArtifactHash,
		proposed.DecidedAt,
		actor,
	)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the transaction decision audit event")
	}

	// The value assembled above, not a read-back: it must be indistinguishable
	// from what every later read decodes out of the column, and the invitation
	// service states at length which two mechanisms make it so.
	return locked.Clone(), nil
}

// sign builds the typed core artifact and has its canonical body signed.
//
// Validate runs before the signature and not after: a malformed intent hash
// would otherwise become a signed artifact the Hub refuses much later, with
// the manager's decision already committed against it.
//
// The AccountManifestHash is not a column: it lives inside the canonical
// intent bytes the row stores, so the row the decision was read from is
// decoded here and the signature stands over the manifest hash of exactly
// those bytes. The axes check under the lock then covers it transitively —
// IntentHash is taken over the full canonical intent, manifest hash included.
func (s *Service) sign(
	ctx context.Context,
	value *transactiondomain.Transaction,
	proposed transactiondomain.ProposedDecision,
	verdict artifacts.Decision,
) ([]byte, error) {
	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer identity for the transaction decision")
	}

	// The artifact counts epochs as unsigned and the column is a signed
	// BIGINT with its own non-negative CHECK. Restating it here is what keeps
	// a negative value from wrapping into an enormous epoch inside a signed
	// artifact rather than being refused.
	if proposed.KeyEpoch < 0 {
		return nil, werr.Wrapf(errorz.TransactionDecisionInvalid, "a key epoch is never negative")
	}

	intent, err := s.domainMapper.ToIntent(value.IntentBytes)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionDecisionInvalid, err),
			"decoding the intent bytes the row carries",
		)
	}

	if intent.Hash() != proposed.IntentHash {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionImmutableMismatch, transactiondomain.ErrImmutableMismatch),
			"the row's intent hash does not cover the intent bytes it stores",
		)
	}

	approval := artifacts.TransactionApproval{
		Version:             artifacts.ApprovalVersion,
		SignerID:            metadata.SignerID.UUID(),
		AccountID:           proposed.AccountID.UUID(),
		IntentID:            proposed.IntentID.UUID(),
		IntentHash:          proposed.IntentHash,
		AccountManifestHash: intent.AccountManifestHash,
		KeyEpoch:            uint64(proposed.KeyEpoch),
		Decision:            verdict,
		DecidedAtUnixMs:     proposed.DecidedAt.UnixMilli(),
		IdentitySignature:   nil,
	}

	err = approval.Validate()
	if err != nil {
		return nil, werr.Wrapf(err, "validating the transaction approval before signing it")
	}

	canonicalBytes := approval.Canonical()

	signature, err := s.identity.SignTransactionDecisionCanonical(
		ctx, domainsigner.TransactionDecisionCanonical(canonicalBytes))
	if err != nil {
		return nil, werr.Wrapf(err, "signing the transaction decision")
	}

	if len(signature) == 0 {
		return nil, werr.Wrapf(
			errorz.BackendFailure,
			"the identity custodian returned no signature for the transaction decision",
		)
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}.Encode(), nil
}

// decisionInstant is the one representation a decision time may have: UTC,
// truncated to a whole millisecond — the artifact signs milliseconds, the
// column stores microseconds and the clock reads nanoseconds, so anything
// finer is stored as one value, signed as a second and returned as a third.
// The invitation service carries the same three lines for the same reason and
// cannot share them: the architecture forbids app -> app.
func decisionInstant(now time.Time) time.Time {
	return now.UTC().Truncate(time.Millisecond)
}

func proposedDecision(
	value *transactiondomain.Transaction,
	decision transactiondomain.Decision,
	now time.Time,
) transactiondomain.ProposedDecision {
	return transactiondomain.ProposedDecision{
		IntentID:   value.IntentID,
		AccountID:  value.AccountID,
		KeyEpoch:   value.KeyEpoch,
		IntentHash: value.IntentHash,
		Decision:   decision,
		DecidedAt:  now,
	}
}

func storedDecision(
	proposed transactiondomain.ProposedDecision,
	signedBytes []byte,
) *transactiondomain.StoredDecision {
	return &transactiondomain.StoredDecision{
		Decision:      proposed.Decision,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: signedBytes,
		ArtifactHash:  artifact.Hash(signedBytes),
		DecidedAt:     proposed.DecidedAt,
	}
}

func sameTransactionAxes(
	value *transactiondomain.Transaction,
	proposed transactiondomain.ProposedDecision,
) bool {
	return value.IntentID == proposed.IntentID && value.AccountID == proposed.AccountID &&
		value.KeyEpoch == proposed.KeyEpoch && value.IntentHash == proposed.IntentHash
}

// decisionEffects is everything a verdict means: the domain command it
// commits through, the artifact verdict signed into the approval, and the
// audit event that records it.
type decisionEffects struct {
	decide     func(*transactiondomain.Transaction, *transactiondomain.StoredDecision, time.Time) error
	verdict    artifacts.Decision
	auditEvent audit.EventType
}

// effectsOf resolves state, decision and event together, rejecting unknown
// verdicts. Both approval and rejection record TRANSACTION_DECIDED; the decision
// column and referenced artifact distinguish them.
func effectsOf(decision transactiondomain.Decision) (decisionEffects, error) {
	switch decision {
	case transactiondomain.DecisionApproved:
		return decisionEffects{
			decide:     (*transactiondomain.Transaction).Approve,
			verdict:    artifacts.DecisionAccepted,
			auditEvent: audit.EventTypeTransactionDecided,
		}, nil
	case transactiondomain.DecisionRejected:
		return decisionEffects{
			decide:     (*transactiondomain.Transaction).Reject,
			verdict:    artifacts.DecisionRejected,
			auditEvent: audit.EventTypeTransactionDecided,
		}, nil
	default:
		return decisionEffects{}, werr.Wrapf(
			errorz.TransactionDecisionInvalid,
			"a transaction decision is either an approval or a rejection",
		)
	}
}

// readAuthenticated authorizes and settles under one short transaction before signing.
func (s *Service) readAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	intentID ids.IntentID,
	decision transactiondomain.Decision,
	decidedAt time.Time,
) (*transactiondomain.Transaction, bool, error) {
	var current, settled *transactiondomain.Transaction
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authErr := s.authorize(ctx, principal)
		if authErr != nil {
			return authErr
		}
		var readErr error
		current, readErr = s.repo.GetLockByIntentID(ctx, intentID)
		if readErr != nil {
			return werr.Wrapf(readErr, "reading decision under authorization")
		}
		settled, readErr = s.settle(current, decision, decidedAt)

		return readErr
	})
	if err != nil {
		return nil, false, werr.Wrapf(err, "settling authorized decision")
	}

	if settled != nil {
		return settled, true, nil
	}

	return current, false, nil
}
