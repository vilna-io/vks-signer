package transactionservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Announcements is the signer process's half of this package: what a Hub
// control announcement about a transaction commits.
//
// It owns the signing attempt as well as the transaction, and that is
// deliberate rather than a layering accident: the schema's lifecycle CHECK
// binds `signing_attempt_id` to the transaction's own state, so adopting an
// attempt and moving the transaction into SIGNING is ONE transition and has to
// be one transaction. Splitting it across two services would leave a window in
// which a SIGNING transaction names no attempt, which the database refuses
// outright.
//
// Kind: worker-facing surface.
type Announcements struct {
	manager  Manager
	repo     AnnouncementRepository
	attempts AttemptRepository
	accounts AnnouncementAccounts
	chains   chain.Set
	identity AnnouncementIdentity
	auditor  AuditAppender
	now      func() time.Time
}

// AnnouncementsParams is NewAnnouncements' argument. It is a struct because
// eight positional parameters of port types is a call nobody can read, and a
// transposed pair of them would compile.
type AnnouncementsParams struct {
	Manager  Manager
	Repo     AnnouncementRepository
	Attempts AttemptRepository
	Accounts AnnouncementAccounts
	Chains   chain.Set
	Identity AnnouncementIdentity
	Auditor  AuditAppender
	Now      func() time.Time
}

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction. It opens no transaction of its own, which is what lets an
// announcement and its evidence commit or roll back together.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// AnnouncementIdentity is the public half of this signer's identity: who it
// is, and nothing it can sign with. Verifying a stored approval reads it and
// signs nothing.
type AnnouncementIdentity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// AttemptRepository is the adopted-attempt table, as this package needs it.
type AttemptRepository interface {
	Insert(ctx context.Context, value *account.Attempt) (bool, error)
	GetByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	GetLockByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	UpdateOutcome(ctx context.Context, value *account.Attempt) (int64, error)
}

// AnnouncementRepository adds the writes an announced intent and its signing
// attempt need, on top of the reads and writes the manager's decision path
// already declares.
type AnnouncementRepository interface {
	Repository
	Insert(ctx context.Context, value *transactiondomain.Transaction) (bool, error)
	UpdateSigningAttempt(
		ctx context.Context,
		value *transactiondomain.Transaction,
		previous ids.AttemptID,
	) (int64, error)
	// UpdateParticipation changes only state/time for the current signing attempt.
	UpdateParticipation(
		ctx context.Context,
		value *transactiondomain.Transaction,
		attemptID ids.AttemptID,
	) (int64, error)
	// UpdateResult stores the result only while the row is still SIGNING and
	// still points at attempt. It reports the rows it matched, so a caller
	// whose attempt was replaced learns that from the write rather than from
	// a read it would have to race.
	UpdateResult(
		ctx context.Context,
		value *transactiondomain.Transaction,
		attempt ids.AttemptID,
	) (int64, error)
	// GetBySigningAttempt reads, without a lock, the transaction that names
	// the signing attempt; false when none does.
	GetBySigningAttempt(
		ctx context.Context,
		attemptID ids.AttemptID,
	) (*transactiondomain.Transaction, bool, error)
	// UpdateFailure writes the row's failed state and code only while it is
	// still in the expected state, and reports the rows it matched.
	UpdateFailure(
		ctx context.Context,
		value *transactiondomain.Transaction,
		expected transactiondomain.State,
	) (int64, error)
}

func NewAnnouncements(params AnnouncementsParams) *Announcements {
	return &Announcements{
		manager:  params.Manager,
		repo:     params.Repo,
		attempts: params.Attempts,
		accounts: params.Accounts,
		chains:   params.Chains,
		identity: params.Identity,
		auditor:  params.Auditor,
		now:      params.Now,
	}
}

// Announce persists an intent and its audit event in one transaction.
// Identical redelivery returns the existing row without another audit append;
// reusing an identifier with different canonical bytes is a security failure.
//
// The chain-family view is computed before storage. A valid intent is stored
// with its view; an invalid one is stored with a terminal refusal. The refusal
// is returned only after commit, so redelivery reads the stored outcome rather
// than repeatedly invoking the chain family.
func (a *Announcements) Announce(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
) (*transactiondomain.Transaction, error) {
	var value *transactiondomain.Transaction

	err := a.manager.Do(ctx, func(ctx context.Context) error {
		received, receiveErr := a.receive(ctx, candidate)
		if receiveErr != nil {
			return receiveErr
		}

		value = received

		return nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "receiving the announced transaction")
	}

	if value.RefusedAtIngress() {
		return nil, werr.Wrapf(
			transactiondomain.ErrIntentInvalid,
			"the announced intent %s is recorded refused under %s",
			value.IntentID,
			value.FailureCode.Val,
		)
	}

	return value, nil
}

// Get reads one transaction. It is the same read the manager's surface makes;
// it is restated here so the worker needs one port rather than two.
func (a *Announcements) Get(
	ctx context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	value, found, err := a.repo.GetByIntentID(ctx, intentID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "getting the announced transaction")
	}

	return value, found, nil
}

// AdoptionDTO is one Hub-minted signing attempt this signer takes as its own,
// together with the transaction it signs.
type AdoptionDTO struct {
	IntentID     ids.IntentID
	AttemptID    ids.AttemptID
	RequestBytes []byte
	RequestHash  string
	ExpiresAt    time.Time
	// LiveDeadline reports what the runtime CURRENTLY holds for an attempt's
	// control. The lazy expiry below asks it about the attempt this fresh
	// identifier would replace: one whose handler is mid-flight under a
	// deadline the Hub extended is not overdue, however stale its row looks.
	// Nil means "nothing is held".
	//
	// The window that CAPS such an extension is not passed in: it is the
	// intent's own, and this service holds the intent. A caller
	// cannot forget to supply it, because there is nothing to supply.
	LiveDeadline pairing.Deadline
}

// AdoptSigning adopts the Hub-minted attempt and moves the transaction into
// SIGNING, in ONE transaction.
//
// A transaction already SIGNING under a TERMINAL attempt is repointed at the
// fresh one rather than refused. That is the whole point of the Hub's remint
// rule: after NATIVE_STATE_LOST or ATTEMPT_EXPIRED
// the Hub may issue a replacement while the immutable parent intent is still
// valid, and a signer that treated its first adopted id as permanent would
// leave every restarted signature stuck until the parent expired.
func (a *Announcements) AdoptSigning(
	ctx context.Context,
	adoption AdoptionDTO,
) (*account.Attempt, error) {
	var adopted *account.Attempt

	err := a.manager.Do(ctx, func(ctx context.Context) error {
		var adoptErr error
		adopted, adoptErr = a.adoptSigningAttempt(ctx, adoption)

		return adoptErr
	})
	if err != nil {
		return nil, a.recordForgery(ctx, adoption.IntentID, err)
	}

	return adopted, nil
}

func signingAttemptOf(
	locked *transactiondomain.Transaction,
	adoption AdoptionDTO,
	now time.Time,
) (*account.Attempt, error) {
	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID:    adoption.AttemptID,
		AccountID:    locked.AccountID,
		KeyEpoch:     locked.KeyEpoch,
		Kind:         account.AttemptKindSigning,
		RequestBytes: adoption.RequestBytes,
		RequestHash:  adoption.RequestHash,
		ExpiresAt:    adoption.ExpiresAt,
	}, now)

	return attempt, werr.Wrapf(err, "building the signing attempt")
}

// ResultDTO is what a finished signature produced: the immutable result
// payload the Hub is told, and the raw transaction a manager can broadcast.
type ResultDTO struct {
	IntentID  ids.IntentID
	AttemptID ids.AttemptID
	// Result contains only canonical TransactionResult bytes. It is not a
	// manager-signed decision artifact and carries no identity signature.
	Result          []byte
	RawTransaction  []byte
	TransactionHash string
	// Form is what RawTransaction is, as the chain family reported it when it
	// assembled the signature (chain.Assembled.Form). It is stored with the
	// result, because "broadcast this" and "hand this to a sponsor's
	// envelope" are different instructions to the manager and nothing
	// downstream can tell them apart from the bytes.
	Form chain.Form
}

// CompleteSigning commits a finished signature: the attempt's terminal state
// and its exact response bytes, the transaction's terminal state with the raw
// transaction, its hash and the immutable result payload, and the audit event
// — in ONE transaction. A reannouncement returns
// the stored payload; nothing here is ever reconstructed.
func (a *Announcements) CompleteSigning(ctx context.Context, outcome ResultDTO) error {
	err := a.manager.Do(ctx, func(ctx context.Context) error {
		return a.storeSigningResult(ctx, outcome)
	})
	if err != nil {
		return werr.Wrapf(err, "recording the transaction result")
	}

	return nil
}

// CompleteParticipation atomically records this node's successful local work
// without claiming a stored result or a global signing outcome.
func (a *Announcements) CompleteParticipation(
	ctx context.Context,
	intentID ids.IntentID,
	attemptID ids.AttemptID,
) error {
	err := a.manager.Do(ctx, func(ctx context.Context) error {
		return a.storeParticipation(ctx, intentID, attemptID)
	})
	if err != nil {
		return werr.Wrapf(err, "completing signing participation")
	}

	return nil
}

// BeginSigning moves an adopted signing attempt from PENDING to RUNNING. A
// re-announced attempt that is already running is restamped: Run's self-edge
// is the reconciliation answering, not a second start.
func (a *Announcements) BeginSigning(ctx context.Context, attemptID ids.AttemptID) error {
	_, err := a.moveAttempt(ctx, attemptID, func(locked *account.Attempt, now time.Time) error {
		return locked.Run(now)
	})

	return err
}

// FailSigning commits a signing attempt's terminal failure, reporting whether
// THIS call is the one that recorded it. The transaction itself is left in
// SIGNING while its account still stands on its key epoch: the Hub owns the
// remint rules, and a signer that failed the parent here would make a
// replacement attempt impossible.
//
// A transaction whose account moved to another key epoch has no replacement
// to wait for: an attempt of its key epoch fails before any share is opened.
// So when the attempt ends without success, the same unit closes its
// transaction under transaction.ReasonKeyEpochChanged (closeLeftOpen). The
// switch of the account closed such rows whose attempt had already ended;
// this closes the ones whose attempt was still live when it ran.
//
// The unit takes the account row FOR SHARE, then the transaction row, then
// the attempt row. The account row first serialises it with the switch,
// which holds the row FOR NO KEY UPDATE: either the switch commits first and
// this unit reads the key epoch it wrote, or this unit ends the attempt
// first and the switch finds it ended. FOR SHARE is the weakest mode the
// switch's lock conflicts with: FOR KEY SHARE does not conflict with it, so
// a switch could commit after the read and leave the transaction signing.
// FOR SHARE does not conflict with itself, so two units that end attempts of
// one account do not wait for each other, as they would under FOR NO KEY
// UPDATE; and it leaves free the key share a transaction unit's audit event
// takes on the account row while that unit holds its transaction row, which
// only FOR UPDATE would conflict with. The transaction is found by an
// unlocked read of the attempt it names; an attempt its transaction was
// repointed from is ended alone.
//
// Each terminal state carries its own reason, and the mapping is the domain's
// own (Attempt.Terminate): Expire pins attempt_expired -- the SAME command
// the lazy expiry uses, so the two paths that record a locally overdue
// attempt cannot record it differently -- LoseNativeState pins its own, and
// anything else is a failure under the code it was given.
//
// False means the row was already terminal and its own reason stands, which is
// what keeps two racing terminal conditions from telling the Hub two different
// stories about one attempt.
func (a *Announcements) FailSigning(
	ctx context.Context,
	attemptID ids.AttemptID,
	state account.AttemptState,
	code string,
) (bool, error) {
	var moved bool

	err := a.manager.Do(ctx, func(ctx context.Context) error {
		parent, keyEpoch, lockErr := a.lockSigningParent(ctx, attemptID)
		if lockErr != nil {
			return lockErr
		}

		var applyErr error

		moved, applyErr = a.applyToAttempt(ctx, attemptID, func(locked *account.Attempt, now time.Time) error {
			return locked.Terminate(state, code, now)
		})
		if applyErr != nil {
			return applyErr
		}

		if !moved {
			return nil
		}

		return a.closeLeftOpen(ctx, parent, attemptID, keyEpoch)
	})
	if err != nil {
		return false, werr.Wrapf(err, "moving the signing attempt")
	}

	return moved, nil
}

// lockSigningParent locks, in the order FailSigning states, the account row
// and the transaction a signing attempt signs, and returns the transaction
// with the key epoch its account stands on. Nil when no transaction names
// the attempt.
func (a *Announcements) lockSigningParent(
	ctx context.Context, attemptID ids.AttemptID,
) (*transactiondomain.Transaction, int64, error) {
	named, found, err := a.repo.GetBySigningAttempt(ctx, attemptID)
	if err != nil {
		return nil, 0, werr.Wrapf(err, "reading the transaction of the signing attempt")
	}

	if !found {
		return nil, 0, nil
	}

	held, found, err := a.accounts.GetShareLock(ctx, named.AccountID)
	if err != nil {
		return nil, 0, werr.Wrapf(err, "locking the account of the signing attempt")
	}

	if !found {
		return nil, 0, werr.Wrapf(errorz.StorageFailure, "the transaction %s names no account row", named.IntentID)
	}

	parent, found, err := a.repo.GetLockByIntentID(ctx, named.IntentID)
	if err != nil {
		return nil, 0, werr.Wrapf(err, "locking the transaction")
	}

	if !found {
		return nil, 0, werr.Wrapf(errorz.StorageFailure, "the transaction %s is gone", named.IntentID)
	}

	return parent, held.KeyEpoch, nil
}

// closeLeftOpen closes a signing transaction whose attempt this unit has just
// ended without success, when the transaction is bound to a key epoch other
// than the one its account stands on. A transaction that names another
// attempt, or that is not SIGNING, is not the attempt's to close.
func (a *Announcements) closeLeftOpen(
	ctx context.Context, parent *transactiondomain.Transaction, attemptID ids.AttemptID, keyEpoch int64,
) error {
	if parent == nil || parent.State != transactiondomain.StateSigning ||
		parent.SigningAttemptID != attemptID || parent.KeyEpoch == keyEpoch {
		return nil
	}

	err := parent.CloseForKeyEpoch(a.now())
	if err != nil {
		return werr.Wrapf(err, "closing the transaction of a key epoch its account left")
	}

	affected, err := a.repo.UpdateFailure(ctx, parent, transactiondomain.StateSigning)
	if err != nil {
		return werr.Wrapf(err, "closing the transaction of a key epoch its account left")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the closure of transaction %s matched no row", parent.IntentID)
	}

	return nil
}

func (a *Announcements) storeParticipation(ctx context.Context, intentID ids.IntentID, attemptID ids.AttemptID) error {
	parent, found, err := a.repo.GetLockByIntentID(ctx, intentID)
	if err != nil {
		return werr.Wrapf(err, "locking the transaction")
	}
	if !found {
		return werr.Wrapf(transactiondomain.ErrNotFound, "this signer has no transaction with that identifier")
	}
	attempt, found, err := a.attempts.GetLockByAttemptID(ctx, attemptID)
	if err != nil {
		return werr.Wrapf(err, "locking the signing attempt")
	}
	if !found {
		return werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotFound, account.ErrAttemptNotFound),
			"this signer has no signing attempt with that identifier",
		)
	}

	return a.storeParticipationOnLockedRows(ctx, parent, attempt)
}

func (a *Announcements) storeParticipationOnLockedRows(
	ctx context.Context,
	parent *transactiondomain.Transaction,
	attempt *account.Attempt,
) error {
	if !participationBound(parent, attempt) || !participationResultless(parent, attempt) {
		return refusedSuperseded(attempt.AttemptID)
	}
	if parent.State == transactiondomain.StateParticipationCompleted && attempt.EndedAt.Valid &&
		attempt.State.Succeeded() {
		return nil
	}
	now, err := a.participationInstant(ctx, parent, attempt)
	if err != nil {
		return err
	}
	err = parent.MarkParticipationCompleted(now)
	if err != nil {
		return refusedSuperseded(attempt.AttemptID)
	}
	affected, err := a.repo.UpdateParticipation(ctx, parent, attempt.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "storing signing participation")
	}
	if affected != 1 {
		return refusedSuperseded(attempt.AttemptID)
	}

	return nil
}

// participationInstant preserves historical success or writes one new success.
func (a *Announcements) participationInstant(
	ctx context.Context,
	parent *transactiondomain.Transaction,
	attempt *account.Attempt,
) (time.Time, error) {
	if attempt.State.Succeeded() {
		if !attempt.EndedAt.Valid {
			return time.Time{}, refusedSuperseded(attempt.AttemptID)
		}
		// Historical resultless successes retain the attempt's exact timestamps.
		if attempt.EndedAt.Val.After(parent.UpdatedAt) {
			return attempt.EndedAt.Val, nil
		}

		return parent.UpdatedAt, nil
	}
	if parent.State != transactiondomain.StateSigning || attempt.State.Terminal() {
		return time.Time{}, refusedSuperseded(attempt.AttemptID)
	}
	now := a.now()
	err := attempt.Succeed(nil, "", now)
	if err != nil {
		return time.Time{}, werr.Wrapf(err, "marking the attempt succeeded")
	}
	affected, err := a.attempts.UpdateOutcome(ctx, attempt)
	if err != nil {
		return time.Time{}, werr.Wrapf(err, "updating the signing attempt")
	}
	if affected != 1 {
		return time.Time{}, werr.Wrapf(errorz.StorageFailure, "the signing attempt update matched no row")
	}

	return now, nil
}

// The intent kind is distinct from the ceremony kind: bind the complete
// attempt identity, then require both records to have a resultless shape.
func participationBound(parent *transactiondomain.Transaction, attempt *account.Attempt) bool {
	return parent.SigningAttemptID == attempt.AttemptID && parent.AccountID == attempt.AccountID &&
		parent.KeyEpoch == attempt.KeyEpoch && attempt.Kind == account.AttemptKindSigning &&
		(parent.State == transactiondomain.StateSigning || parent.State == transactiondomain.StateParticipationCompleted)
}

func participationResultless(parent *transactiondomain.Transaction, attempt *account.Attempt) bool {
	return parent.Result == nil && !parent.FailureCode.Valid && !parent.FailureDetail.Valid &&
		attempt.ResponseBytes == nil && !attempt.ResponseHash.Valid && !attempt.ErrorCode.Valid && !attempt.ErrorDetail.Valid
}

// receive is the transaction body of one announced intent: reconcile, answer
// from the record, view, insert, record, read back. It runs inside the
// caller's manager transaction, and what it answers is the row as stored.
//
// The order is what the two doors below cost. Reconcile runs on EVERY
// announcement, redelivery included, because it is the check that the row's
// own columns say what the signed bytes say and it costs no query and no
// family call. The record is read next, so neither the chain family nor the
// insert is reached for an identifier this signer has already settled.
func (a *Announcements) receive(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
) (*transactiondomain.Transaction, error) {
	intent, reconcileErr := reconcile(candidate)
	if reconcileErr != nil {
		return nil, reconcileErr
	}

	settled, isSettled, settledErr := a.settled(ctx, candidate)
	if settledErr != nil || isSettled {
		return settled, settledErr
	}

	viewErr := a.viewIntent(ctx, candidate, intent)
	if viewErr != nil {
		if !transactiondomain.InvalidIntent(viewErr) {
			return nil, viewErr
		}

		return a.recordRefusal(ctx, candidate, viewErr)
	}

	return a.store(ctx, candidate)
}

// store writes the viewed intent with its reception, and answers the row as
// stored.
//
// The insert can still report a duplicate even though the record lookup found
// none: a second announcement of one intent, committing in between. The
// reception is appended only for the row THIS call created, so the evidence
// chain grows once per intent however many announcements race for it.
func (a *Announcements) store(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
) (*transactiondomain.Transaction, error) {
	inserted, insertErr := a.repo.Insert(ctx, candidate)
	if insertErr != nil {
		return nil, werr.Wrapf(insertErr, "inserting the transaction intent")
	}

	if inserted {
		subject := audit.AccountSubject(candidate.AccountID)
		_, appendErr := a.auditor.Append(
			ctx,
			subject,
			audit.EventTypeTransactionReceived,
			candidate.IntentHash,
			a.now(),
		)
		if appendErr != nil {
			return nil, werr.Wrapf(appendErr, "recording the received transaction")
		}
	}

	persisted, found, readErr := a.repo.GetByIntentID(ctx, candidate.IntentID)
	if readErr != nil {
		return nil, werr.Wrapf(readErr, "reading back the transaction intent")
	}

	if !inserted && (!found || !persisted.SameImmutableInput(candidate)) {
		return nil, refusedLostInsert(candidate)
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the announced transaction intent stored no row")
	}

	return persisted, nil
}

// refusedLostInsert is the refusal of an announcement whose insert matched
// nothing and whose identifier holds other immutable input: the Hub reused the
// identifier for a different intent between the read that found none and the
// insert.
func refusedLostInsert(candidate *transactiondomain.Transaction) error {
	return werr.Wrapf(
		errorz.TransactionImmutableMismatch,
		"transaction intent %s conflicts with persisted input",
		candidate.IntentID,
	)
}

// settled returns the durable answer for a known intent, or false for a new ID.
// It runs before chain rendering: exact redelivery reuses the stored view or
// refusal, while changed immutable input under the same ID records a conflict.
// This ordering also catches reuse of an ID whose original intent was refused.
func (a *Announcements) settled(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
) (*transactiondomain.Transaction, bool, error) {
	stored, found, err := a.repo.GetByIntentID(ctx, candidate.IntentID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the transaction intent this announcement names")
	}

	if !found {
		return nil, false, nil
	}

	if !stored.SameImmutableInput(candidate) {
		return nil, false, werr.Wrapf(
			errorz.TransactionImmutableMismatch,
			"the announcement reuses intent identifier %s with different bytes",
			candidate.IntentID,
		)
	}

	return stored, true, nil
}

// recordRefusal writes the terminal refusal of an intent the chain family
// judged invalid, with its own audit entry, inside the announce transaction.
//
// The domain command that owns the edge runs FIRST and the row is inserted
// terminal, in one statement. The command is still what moves the candidate --
// nothing here constructs a failed row behind the transition table -- but the
// row never exists as pending_decision, and that is load-bearing rather than
// tidy: the refused kind is one no linked family builds, and
// transactions_kind_check admits it only as a terminal refusal. Inserting a
// pending row first would violate that constraint.
//
// Writing it in one statement also removes the gap the two writes had: the row
// is terminal for every reader the moment it exists, and a refusal can no
// longer land on a row this call did not create.
//
// The cause travels no further than this function, and only its CLASS is
// logged, once: the answer the caller builds comes from the ROW, so that a
// redelivery -- which never reaches this function again -- says exactly what
// the first refusal said. Logging here rather than at the answer also means a
// Hub resending a refused intent cannot drive the log, and logging the class
// rather than the failure means it cannot choose what the line contains.
//
// A refusal the caller could not record is a STORAGE failure and is answered
// as one, on every branch below, so the Hub retries the control instead of
// being told the intent is invalid by a signer that wrote nothing down.
func (a *Announcements) recordRefusal(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
	cause error,
) (*transactiondomain.Transaction, error) {
	failErr := candidate.Fail(transactiondomain.ReasonIntentInvalid, a.now())
	if failErr != nil {
		return nil, werr.Wrapf(failErr, "refusing the announced transaction intent")
	}

	inserted, insertErr := a.repo.Insert(ctx, candidate)
	if insertErr != nil {
		return nil, werr.Wrapf(insertErr, "inserting the refused transaction intent")
	}

	if !inserted {
		return nil, a.settleLostRefusal(ctx, candidate)
	}

	// The intent, its account, the chain it named and WHICH refusal it was --
	// never the failure itself. A family's message quotes the input it
	// refused, so a line built from the cause would carry payload contents,
	// in a volume a hostile Hub chooses (InvalidIntentClass says the rest).
	log.Warn().
		Str("intent_id", candidate.IntentID.String()).
		Str("account_id", candidate.AccountID.String()).
		Str("chain_gid", candidate.ChainGID).
		Str("refusal", transactiondomain.InvalidIntentClass(cause)).
		Msg("an announced transaction intent was refused and recorded terminal")

	subject := audit.AccountSubject(candidate.AccountID)

	_, appendErr := a.auditor.Append(ctx, subject, audit.EventTypeTransactionRefused, candidate.IntentHash, a.now())
	if appendErr != nil {
		return nil, werr.Wrapf(appendErr, "recording the refusal of the transaction")
	}

	persisted, found, readErr := a.repo.GetByIntentID(ctx, candidate.IntentID)
	if readErr != nil {
		return nil, werr.Wrapf(readErr, "reading back the refused transaction intent")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the refused transaction intent stored no row")
	}

	return persisted, nil
}

// settleLostRefusal answers a refusal insert that matched nothing. It always
// returns an error: there is no row of this call's to continue from.
func (a *Announcements) settleLostRefusal(ctx context.Context, candidate *transactiondomain.Transaction) error {
	// A row appeared under this identifier between the read that found
	// none and this insert -- a second writer for one intent, which only
	// a concurrent announcement of it produces. One that carries other
	// immutable input is the Hub contradicting itself, and is refused as
	// such.
	//
	// The cause is deliberately NOT wrapped: it names the intent invalid,
	// and answering that here would tell the Hub an intent is permanently
	// refused while this call recorded nothing and the row somebody else
	// wrote is live and still decidable. The storage class leaves the
	// control due instead, so the next delivery meets one row and settles
	// it.
	stored, found, readErr := a.repo.GetByIntentID(ctx, candidate.IntentID)
	if readErr != nil {
		return werr.Wrapf(readErr, "reading the intent another announcement stored")
	}

	if !found || !stored.SameImmutableInput(candidate) {
		return refusedLostInsert(candidate)
	}

	return werr.Wrapf(
		errorz.StorageFailure,
		"the announced intent %s was written by another announcement while it was being refused",
		candidate.IntentID,
	)
}

// recordForgery appends the evidence of a refused adoption whose stored
// approval did not verify, in its OWN transaction, and returns the refusal.
//
// Its own transaction because the adoption's rolls back: an approval nobody
// signed is exactly the event a chain exists to hold, and folding the append
// into the refused adoption would tie the record of it to a transaction that
// never commits. Every other refusal returns untouched -- an absent or
// negative approval is an ordinary state, not an event.
//
// The typed refusal outranks any audit fault, and both travel, so errors.Is
// still finds each.
func (a *Announcements) recordForgery(ctx context.Context, intentID ids.IntentID, cause error) error {
	if !errors.Is(cause, transactiondomain.ErrApprovalUnverified) {
		return werr.Wrapf(cause, "adopting the signing attempt")
	}

	auditErr := a.manager.Do(ctx, func(ctx context.Context) error {
		// The payload is the intent this row is about, read back outside the
		// rolled-back transaction. An empty hash is what the chain records
		// when even that read fails: the event still belongs in it, and so
		// does a subject that names no account.
		payload := ""
		var subject audit.Subject

		value, found, readErr := a.repo.GetByIntentID(ctx, intentID)
		if readErr == nil && found {
			payload = value.IntentHash
			subject = audit.AccountSubject(value.AccountID)
		}

		_, appendErr := a.auditor.Append(ctx, subject, audit.EventTypeMismatchDetected, payload, a.now())
		if appendErr != nil {
			return werr.Wrapf(appendErr, "recording the unverifiable approval")
		}

		return nil
	})
	if auditErr != nil {
		return werr.Wrapf(errors.Join(cause, auditErr), "adopting the signing attempt")
	}

	return werr.Wrapf(cause, "adopting the signing attempt")
}

func (a *Announcements) adoptSigningAttempt(
	ctx context.Context,
	adoption AdoptionDTO,
) (*account.Attempt, error) {
	locked, found, err := a.repo.GetLockByIntentID(ctx, adoption.IntentID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the transaction")
	}

	if !found {
		return nil, werr.Wrapf(transactiondomain.ErrNotFound, "this signer has no transaction with that identifier")
	}

	err = a.approved(ctx, locked)
	if err != nil {
		return nil, err
	}

	previous := locked.SigningAttemptID

	candidate, err := signingAttemptOf(locked, adoption, a.now())
	if err != nil {
		return nil, werr.Wrapf(err, "building the signing attempt")
	}

	if previous == adoption.AttemptID {
		return a.adoptAttemptRow(ctx, candidate)
	}

	// The parent window is the intent's own, read from the row this call
	// already locked: a replacement never extends the workflow window,
	// and the transaction is the workflow.
	err = a.replaceable(ctx, locked, adoption.LiveDeadline)
	if err != nil {
		return nil, err
	}

	adopted, err := a.adoptAttemptRow(ctx, candidate)
	if err != nil {
		return nil, err
	}

	err = a.repoint(ctx, locked, adoption.AttemptID, previous, candidate.CreatedAt)
	if err != nil {
		return nil, err
	}

	return adopted, nil
}

// approved is the ladder a transaction climbs before a signing attempt is
// adopted over it, and its last rung is the one the schema cannot supply.
//
// The database narrows the signer role's INSERT to the announcement's own
// columns, so the process that talks to an untrusted Hub cannot write a
// decision bundle. That closes the forgery at the door it comes through; this
// closes it at the door it is USED through. A row that says `approved` is a
// claim about a manager action, and the only thing that makes it true is the
// artifact beside it -- this signer's own signature over an approval of THIS
// intent. Verified here, the row's word is never taken for it.
//
// A refusal here is audited by AdoptSigning after the transaction it rolls
// back: an approval that does not verify is either a rewritten row or a bug in
// the decision path, and neither is something a signer may meet and leave no
// trace of.
func (a *Announcements) approved(ctx context.Context, locked *transactiondomain.Transaction) error {
	// The state first, because it is the cheapest and the most general: a
	// transaction that lapsed, was rejected or failed admits no signing
	// attempt, whatever decision it carries -- and expiry is the one this
	// closes, because an expired row still carrying its approval passes every
	// check below it.
	//
	// SIGNED is deliberately NOT refused here. It admits no fresh attempt
	// either, but replaceable answers it with a reason that names the attempt
	// whose result the row already stores, which is what an operator acts on;
	// a general state refusal in front of it would replace that with less.
	if !locked.State.Adoptable() {
		return werr.Wrapf(
			errorz.TransactionStateInvalid,
			"a transaction in %s takes no signing attempt",
			locked.State,
		)
	}

	if locked.Decision == nil || locked.Decision.Decision != transactiondomain.DecisionApproved {
		return werr.Wrapf(
			errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrNotApproved),
			"this transaction carries no manager approval to sign under",
		)
	}

	// The refusal this can produce carries ErrApprovalUnverified, which is
	// what AdoptSigning's caller-side recordForgery audits on: the append
	// cannot happen here, because this runs inside the transaction the refusal
	// rolls back.
	return a.verifyApproval(ctx, locked)
}

// verifyApproval checks the stored decision artifact against this signer's own
// identity key and against the transaction it is stored on.
//
// Every axis the approval signs is compared, not just the signature: a valid
// signature over ANOTHER intent, another account or another epoch is a real
// approval replayed onto this row, which is exactly what a rewritten
// decision_artifact_bytes column would carry.
func (a *Announcements) verifyApproval(ctx context.Context, locked *transactiondomain.Transaction) error {
	metadata, err := a.identity.Metadata(ctx)
	if err != nil {
		return werr.Wrapf(err, "reading signer identity to verify the stored approval")
	}

	signed, err := artifact.Decode(locked.Decision.ArtifactBytes)
	if err != nil {
		return werr.Wrapf(
			errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrApprovalUnverified, err),
			"the stored approval is not a signed artifact",
		)
	}

	approval, err := artifacts.DecodeTransactionApproval(signed.Canonical)
	if err != nil {
		return werr.Wrapf(
			errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrApprovalUnverified, err),
			"the stored approval does not decode as one",
		)
	}

	// The signature travelled beside the canonical bytes, which is where
	// DecodeTransactionApproval leaves it: it is not part of Canonical, so the
	// decoded value always comes back with none.
	approval.IdentitySignature = signed.IdentitySignature

	err = approval.Verify(metadata.IdentityPublicKey)
	if err != nil {
		return werr.Wrapf(
			errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrApprovalUnverified, err),
			"the stored approval does not verify under this signer's identity key",
		)
	}

	return boundTo(approval, locked, metadata.SignerID)
}

// boundTo requires the verified approval to be about THIS row.
func boundTo(
	approval *artifacts.TransactionApproval,
	locked *transactiondomain.Transaction,
	self ids.SignerID,
) error {
	intent, err := artifacts.DecodeTransactionIntent(locked.IntentBytes)
	if err != nil {
		return werr.Wrapf(
			errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrApprovalUnverified, err),
			"decoding the intent the stored approval should be about",
		)
	}

	// Named per axis so a refusal says WHICH binding failed; no identifier is
	// secret, and each is one this process computed or stored.
	mismatches := map[string]bool{
		"signer":        approval.SignerID != self.UUID(),
		"decision":      approval.Decision != artifacts.DecisionAccepted,
		"intent":        ids.IntentID(approval.IntentID) != locked.IntentID,
		"intent hash":   approval.IntentHash != locked.IntentHash,
		"account":       ids.AccountID(approval.AccountID) != locked.AccountID,
		"key epoch":     approval.KeyEpoch != uint64(locked.KeyEpoch),
		"manifest hash": approval.AccountManifestHash != intent.AccountManifestHash,
	}

	for axis, drifted := range mismatches {
		if drifted {
			return werr.Wrapf(
				errors.Join(errorz.TransactionNotApproved, transactiondomain.ErrApprovalUnverified),
				"the stored approval's %s is not this transaction's",
				axis,
			)
		}
	}

	return nil
}

// repoint moves the transaction onto its new signing attempt. The adopt path
// verified the stored approval and settled the replacement rules before this
// runs, so StartSigning cannot refuse: its shape is what those guards
// produced.
func (a *Announcements) repoint(
	ctx context.Context,
	locked *transactiondomain.Transaction,
	fresh, previous ids.AttemptID,
	now time.Time,
) error {
	signErr := locked.StartSigning(fresh, now)
	if signErr != nil {
		return werr.Wrapf(signErr, "pointing the transaction at its signing attempt")
	}

	affected, err := a.repo.UpdateSigningAttempt(ctx, locked, previous)
	if err != nil {
		return werr.Wrapf(err, "pointing the transaction at its signing attempt")
	}

	// The query matches on the attempt this call read under its lock, so no
	// row means somebody else repointed it first — a refusal, never an
	// overwrite of a pointer nobody here saw.
	if affected != 1 {
		return werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptNotRemintable),
			"this transaction was repointed at another signing attempt",
		)
	}

	_, err = a.auditor.Append(
		ctx, audit.AccountSubject(locked.AccountID), audit.EventTypeCeremonyStarted, locked.IntentHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the adopted signing attempt")
	}

	return nil
}

// replaceable refuses a fresh signing identifier while the one this
// transaction already points at may not be replaced.

// The Hub may mint a replacement after NATIVE_STATE_LOST or ATTEMPT_EXPIRED,
// and -- see Attempt.Repointable -- over a participation that produced no
// result. Accepting one over a LIVE attempt is the concrete hazard: two
// attempt identifiers are two control keys, they occupy both strands, and this
// signer would run two cb-mpc signing jobs over one share and one intent at
// the same time. Accepting one over a stored result is the other: it would
// point the row at work that could contradict bytes it already holds.
func (a *Announcements) replaceable(
	ctx context.Context, locked *transactiondomain.Transaction, live pairing.Deadline,
) error {
	previous := locked.SigningAttemptID
	if previous.IsZero() {
		return nil
	}

	// The transaction's own half of the rule, and it is decided FIRST: the
	// result is stored, so nothing may point this row at an attempt that
	// could contradict it -- whatever state the attempt it currently points
	// at happens to be in. Read after the lazy expiry below it would have
	// been skipped entirely for a non-terminal attempt past its deadline,
	// which is the one path that returns without consulting it.
	if locked.State.Signed() {
		return werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptNotRemintable),
			"this transaction already stores the result signing attempt %s produced",
			previous,
		)
	}

	current, found, err := a.attempts.GetLockByAttemptID(ctx, previous)
	if err != nil {
		return werr.Wrapf(err, "locking the signing attempt being replaced")
	}

	if !found {
		return nil
	}

	// The row catches up with the deadline it already carries.
	//
	// This signer runs no sweeper: an attempt becomes ATTEMPT_EXPIRED only
	// when a control FOR THAT SAME IDENTIFIER arrives after its deadline. The
	// Hub has one, expires an overdue attempt on its own tick and mints a
	// replacement — so a signer that missed the old identifier's last
	// announcements would refuse the replacement with a code the Hub reads as
	// "may not remint", and the transaction would be uncovered for good.
	// Expiring it here changes no fact: it IS past the deadline both sides
	// agreed on, and only the local row lagged.
	// The parent window is the intent's own, read from the row this call
	// already locked: a replacement never extends the workflow window.
	deadline, err := current.EffectiveDeadline(live.HeldFor(current.AttemptID), locked.ExpiresAt)
	if err != nil {
		// No errorz sentinel: the cause is the domain's own
		// ErrUncappedDeadline, answered through the signing refusal path's
		// default branch, which needs the sentinel's identity rather than
		// a wire code.
		return werr.Wrapf(err, "judging the signing attempt a fresh identifier would replace")
	}

	if !current.State.Terminal() && !a.now().Before(deadline) {
		// The row this holds is already locked, so the transition is written
		// through it rather than through a second SELECT ... FOR UPDATE of the
		// same id in the same transaction.
		_, err = a.writeAttempt(ctx, current, expireAttempt)
		if err != nil {
			return err
		}

		return nil
	}

	if current.Repointable() {
		return nil
	}

	return refusedReplacement(current)
}

// refusedReplacement is the two halves of one refusal, and they are apart
// because the Hub acts on them differently.
//
// A previous attempt that is still LIVE has said nothing final: it is inside
// its own window (the caller expired it otherwise), its native work may yet
// end in any way, and whichever way it ends the same fresh identifier becomes
// answerable. That half carries ErrAttemptStillLive and the worker answers it
// with the retryable code, so the Hub re-announces the replacement it minted;
// reported as permanent, it left the transaction sitting in SIGNING until its
// own window failed it. A TERMINAL attempt this signer may not repoint from
// has said something permanent, and keeps the refusal it always had.
func refusedReplacement(current *account.Attempt) error {
	previous := current.AttemptID
	if current.State.Terminal() {
		return werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptNotRemintable),
			"signing attempt %s cannot be replaced by a fresh identifier",
			previous,
		)
	}

	return werr.Wrapf(
		errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptStillLive, account.ErrAttemptNotRemintable),
		"signing attempt %s is still live for this transaction",
		previous,
	)
}

// expireAttempt adapts the domain command to writeAttempt's shape, and stays
// a named function rather than a closure at its one call site because the
// caller is at its cognitive-complexity ceiling.
//
// The announced-deadline path records the same state through
// Attempt.Terminate, which dispatches to this same Expire, so the two paths
// that record a locally overdue attempt cannot record it differently. An
// attempt that expired before it ever started has no start instant to invent,
// and the schema's lifecycle check does not ask EXPIRED for one.
func expireAttempt(locked *account.Attempt, now time.Time) error {
	err := locked.Expire(now)
	if err != nil {
		return werr.Wrapf(err, "marking the attempt expired")
	}

	return nil
}

// adoptAttemptRow persists the Hub-minted attempt id, or returns the row that
// already carries it. A row with that id and different immutable input is the
// Hub contradicting itself, never an update.
func (a *Announcements) adoptAttemptRow(
	ctx context.Context,
	candidate *account.Attempt,
) (*account.Attempt, error) {
	existing, found, err := a.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the signing attempt")
	}

	if found {
		if !existing.SameAdoption(candidate) {
			return nil, werr.Wrapf(
				errors.Join(errorz.AccountAttemptConflict, account.ErrAttemptConflict),
				"the Hub reused attempt %s for different immutable input",
				candidate.AttemptID,
			)
		}

		return existing, nil
	}

	inserted, err := a.attempts.Insert(ctx, candidate)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the signing attempt")
	}

	if !inserted {
		err = a.settleLostInsert(ctx, candidate)
		if err != nil {
			return nil, err
		}
	}

	// From the row, never from the candidate — the same rule the ceremony
	// path holds: a concurrent writer that won the insert put its own instants
	// there, and answering with an in-memory copy would report a row nobody
	// wrote.
	persisted, found, err := a.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the signing attempt")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the adopted signing attempt stored no row")
	}

	return persisted, nil
}

// settleLostInsert settles an attempt insert that matched nothing. It returns
// nil when the row under the identifier is this adoption's own: another
// announcement of it committed first, and the read-back below answers from that
// row. A row carrying other input is the Hub contradicting itself, and no row at
// all means the insert raced a writer that has not committed yet, which is the
// remint question the Hub may ask again.
func (a *Announcements) settleLostInsert(ctx context.Context, candidate *account.Attempt) error {
	existing, found, err := a.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading back the refused signing attempt")
	}

	if !found {
		return werr.Wrapf(
			errors.Join(
				errorz.AccountAttemptNotRemintable,
				account.ErrAttemptStillLive,
				account.ErrAttemptNotRemintable,
			),
			"inserting the signing attempt: another live attempt holds this account epoch",
		)
	}

	if existing.SameImmutableInput(candidate) {
		return nil
	}

	return werr.Wrapf(
		errors.Join(errorz.AccountImmutableMismatch, account.ErrAttemptConflict),
		"inserting the signing attempt: the attempt id was reused with different immutable input",
	)
}

func (a *Announcements) storeSigningResult(ctx context.Context, outcome ResultDTO) error {
	locked, found, err := a.repo.GetLockByIntentID(ctx, outcome.IntentID)
	if err != nil {
		return werr.Wrapf(err, "locking the transaction")
	}

	if !found {
		return werr.Wrapf(transactiondomain.ErrNotFound, "this signer has no transaction with that identifier")
	}

	done, err := alreadySigned(locked, outcome.AttemptID)
	if err != nil || done {
		return err
	}

	now := a.now()
	stored := outcome.Result
	hash := artifact.Hash(stored)

	// The attempt stores the response CONTAINER every kind stores, so the
	// attempt table has one shape; the transaction stores the raw canonical
	// payload, which is the exact wire bytes the manager reads and the Hub is
	// told.
	//
	// Each column's hash is over ITS OWN bytes. The attempt's hash covers the
	// container it holds, the transaction's covers the payload it holds, and
	// neither is recomputable from the other — a column whose hash was taken
	// over something else is a column nothing can check.
	//nolint:exhaustruct_v5 // a transaction result is not a signed decision artifact; it carries no signature.
	container := artifact.Response{Canonical: stored}.Encode()

	recorded, err := a.finishAttempt(ctx, outcome.AttemptID, container, artifact.Hash(container), now)
	if err != nil {
		return err
	}

	if !recorded {
		// The attempt was already terminal, so this result belongs to work
		// something else closed -- the Hub's own expiry, a shutdown, or a
		// refusal. Nothing is written; the enclosing transaction rolls back.
		return werr.Wrapf(
			errors.Join(errorz.TransactionResultSuperseded, transactiondomain.ErrResultSuperseded),
			"signing attempt %s was already terminal when its result arrived",
			outcome.AttemptID,
		)
	}

	// MarkSigned refuses a row that is not SIGNING; the row this call locked
	// said so, and the answer is the superseded vocabulary rather than the
	// domain's own -- the same refusal the store's predicate produces when a
	// concurrent writer got there first. The enclosing transaction rolls back
	// either way, and the attempt above stays as whatever closed it.
	return a.storeResultOnLockedRow(ctx, locked, outcome, stored, hash, now)
}

// storeResultOnLockedRow moves the already-locked transaction to SIGNED with
// the exact result bytes and appends the audit event. Two doors refuse a
// superseded result and both answer with the same refusal: the domain's
// signing check (the row is no longer SIGNING) and the store's predicate (the
// row no longer points at this attempt).
func (a *Announcements) storeResultOnLockedRow(
	ctx context.Context,
	locked *transactiondomain.Transaction,
	outcome ResultDTO,
	stored []byte,
	hash string,
	now time.Time,
) error {
	result := &transactiondomain.StoredResult{
		RawTransaction:  outcome.RawTransaction,
		TransactionHash: outcome.TransactionHash,
		PayloadBytes:    stored,
		PayloadHash:     hash,
		Form:            outcome.Form,
	}

	err := locked.MarkSigned(result, now)
	if err != nil {
		return refusedSuperseded(outcome.AttemptID)
	}

	affected, err := a.repo.UpdateResult(ctx, locked, outcome.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "storing the exact transaction result")
	}

	if affected != 1 {
		return refusedSuperseded(outcome.AttemptID)
	}

	_, err = a.auditor.Append(
		ctx, audit.AccountSubject(locked.AccountID), audit.EventTypeTransactionSigned, hash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the signed transaction")
	}

	return nil
}

// refusedSuperseded is the one refusal both superseded doors produce. It is a
// refusal rather than a storage fault -- the locked row said so -- and the
// enclosing transaction rolls back, leaving the attempt as whatever closed it.
func refusedSuperseded(attemptID ids.AttemptID) error {
	return werr.Wrapf(
		errors.Join(errorz.TransactionResultSuperseded, transactiondomain.ErrResultSuperseded),
		"this transaction no longer points at signing attempt %s",
		attemptID,
	)
}

// alreadySigned answers for a transaction that already carries a result.
//
// The same attempt handing in the same result again is idempotent and the
// stored bytes stand. ANOTHER attempt handing one in is refused: the row was
// signed by work this result did not produce, and overwriting it would replace
// the raw transaction the Hub and the manager already read.
func alreadySigned(locked *transactiondomain.Transaction, attemptID ids.AttemptID) (bool, error) {
	if !locked.State.Signed() {
		return false, nil
	}

	if locked.SigningAttemptID != attemptID {
		return true, werr.Wrapf(
			errors.Join(errorz.TransactionResultSuperseded, transactiondomain.ErrResultSuperseded),
			"this transaction was signed by attempt %s, not by %s",
			locked.SigningAttemptID,
			attemptID,
		)
	}

	return true, nil
}

// finishAttempt records the attempt's own success, reporting whether THIS call
// is the one that wrote it.
//
// False with a nil error means the row was already terminal -- something else
// ended it, and its own reason stands. The caller acts on that: a result whose
// attempt was closed elsewhere is not this transaction's to store. An
// identifier this signer never adopted stays an ERROR, exactly as it is for
// FailSigning: the two are different facts.
func (a *Announcements) finishAttempt(
	ctx context.Context,
	attemptID ids.AttemptID,
	stored []byte,
	hash string,
	now time.Time,
) (bool, error) {
	locked, found, err := a.attempts.GetLockByAttemptID(ctx, attemptID)
	if err != nil {
		return false, werr.Wrapf(err, "locking the signing attempt")
	}

	if !found {
		return false, werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotFound, account.ErrAttemptNotFound),
			"this signer has no signing attempt with that identifier",
		)
	}

	if locked.State.Terminal() {
		return false, nil
	}

	err = locked.Succeed(stored, hash, now)
	if err != nil {
		return false, werr.Wrapf(err, "marking the attempt succeeded")
	}

	affected, err := a.attempts.UpdateOutcome(ctx, locked)
	if err != nil {
		return false, werr.Wrapf(err, "updating the signing attempt")
	}

	if affected != 1 {
		return false, werr.Wrapf(errorz.StorageFailure, "the signing attempt update matched no row")
	}

	return true, nil
}

// moveAttempt applies one transition in its own transaction, reporting whether
// the row was still live to take it.
func (a *Announcements) moveAttempt(
	ctx context.Context,
	attemptID ids.AttemptID,
	apply func(*account.Attempt, time.Time) error,
) (bool, error) {
	var moved bool

	err := a.manager.Do(ctx, func(ctx context.Context) error {
		var applyErr error
		moved, applyErr = a.applyToAttempt(ctx, attemptID, apply)

		return applyErr
	})
	if err != nil {
		return false, werr.Wrapf(err, "moving the signing attempt")
	}

	return moved, nil
}

func (a *Announcements) applyToAttempt(
	ctx context.Context,
	attemptID ids.AttemptID,
	apply func(*account.Attempt, time.Time) error,
) (bool, error) {
	locked, found, err := a.attempts.GetLockByAttemptID(ctx, attemptID)
	if err != nil {
		return false, werr.Wrapf(err, "locking the signing attempt")
	}

	if !found {
		return false, werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotFound, account.ErrAttemptNotFound),
			"this signer has no signing attempt with that identifier",
		)
	}

	return a.writeAttempt(ctx, locked, apply)
}

// writeAttempt applies one transition to a row the caller ALREADY locked. It
// is the half a caller that read the row under its own lock needs, and it
// exists so such a caller does not take the same row lock twice in one
// transaction to say one thing.
func (a *Announcements) writeAttempt(
	ctx context.Context,
	locked *account.Attempt,
	apply func(*account.Attempt, time.Time) error,
) (bool, error) {
	// Attempts are monotonic-terminal: one that already recorded its outcome
	// is answered from what it recorded, never moved again.
	if locked.State.Terminal() {
		return false, nil
	}

	applyErr := apply(locked, a.now())
	if applyErr != nil {
		return false, applyErr
	}

	affected, err := a.attempts.UpdateOutcome(ctx, locked)
	if err != nil {
		return false, werr.Wrapf(err, "updating the signing attempt")
	}

	if affected != 1 {
		return false, werr.Wrapf(errorz.StorageFailure, "the signing attempt update matched no row")
	}

	return true, nil
}
