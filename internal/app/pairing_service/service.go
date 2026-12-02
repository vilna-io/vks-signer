package pairing_service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vilna-io/vks-core/artifacts"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

// HubPairingRepository is the singleton's storage seam. Get reports an absent
// pairing as (nil, nil) — under the local naming standard Find would mean
// absence is an error, which it is not.
type HubPairingRepository interface {
	Get(ctx context.Context) (*pairing.HubPairing, error)
	// Lock serializes the singleton for the rest of the caller's transaction.
	Lock(ctx context.Context) error
	GetLock(ctx context.Context) (*pairing.HubPairing, error)
	// Insert reports false when the singleton already exists.
	Insert(ctx context.Context, value *pairing.HubPairing) (bool, error)
}

// Manager owns the short authorization and atomic business transactions.
// No Hub call happens inside a transaction.
type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
}

// Enrollment is the narrow outbound Hub port: two short request/response
// exchanges and nothing else. It opens no long-lived connection and speaks no
// relay protocol — that is the signer process's, not this one's.
type Enrollment interface {
	Begin(ctx context.Context, endpoint, token string) (pairing.EnrollmentBegin, error)
	Complete(
		ctx context.Context,
		endpoint string,
		submission pairing.EnrollmentSubmission,
	) (pairing.EnrollmentCompletion, error)
}

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// Clock is the wall clock this service reads. Pairing is the one use case here
// whose refusals depend on real elapsed time — an attempt expires — so the
// clock is a seam rather than a call to time.Now buried in a branch no test
// can reach.
type Clock func() time.Time

// Identity is the complete identity surface manager-side pairing needs: public
// metadata and the enrollment challenge signature only.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignEnrollmentChallenge(ctx context.Context, value domainsigner.EnrollmentChallengeCanonical) ([]byte, error)
}

type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}
type HumanAuditAppender interface {
	AppendWithActor(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
		actor audit.Actor,
	) (*audit.Event, error)
}

type Service struct {
	authorizer   Authorizer
	humanAuditor HumanAuditAppender
	attempt      *Attempt
	auditor      AuditAppender
	enrollment   Enrollment
	identity     Identity
	manager      Manager
	repo         HubPairingRepository
	respMapper   RespMapper
	ttl          time.Duration
	now          Clock
}

const (
	confirmationBudget   = 5 * time.Second
	completionCallBudget = 1500 * time.Millisecond
	completionAttempts   = 3
	completionBackoff    = 100 * time.Millisecond
)

func New(authorizer Authorizer,
	attempt *Attempt,
	auditor AuditAppender,
	enrollment Enrollment,
	identity Identity,
	manager Manager,
	repo HubPairingRepository,
	respMapper RespMapper,
	ttl time.Duration,
	now Clock,
) (*Service, error) {
	if authorizer == nil || manager == nil {
		return nil, fmt.Errorf("management authorizer and manager are required: %w", errorz.BackendFailure)
	}

	human, ok := auditor.(HumanAuditAppender)
	if !ok {
		return nil, fmt.Errorf("human audit appender is required: %w", errorz.BackendFailure)
	}

	return &Service{
		attempt:    attempt,
		authorizer: authorizer, humanAuditor: human,
		auditor:    auditor,
		enrollment: enrollment,
		identity:   identity,
		manager:    manager,
		repo:       repo,
		respMapper: respMapper,
		ttl:        ttl,
		now:        now,
	}, nil
}

// verifyBegin checks what the Hub answered before a manager is ever asked to
// confirm it: the relay address must be the one the token itself names, and
// the identity and challenge must be usable at all.
func verifyBegin(begin pairing.EnrollmentBegin, token enrollmentToken, now time.Time) (string, error) {
	if !begin.IsCompleted && !begin.ExpiresAt.After(now) {
		return "", fmt.Errorf("the Hub answered with an enrollment window that has already closed: %w: %w",
			errorz.PairingExpired, pairing.ErrEnrollmentExpired)
	}

	if begin.RelayAddress != token.endpoint {
		return "", fmt.Errorf("the Hub answered with a relay address the enrollment token does not name: %w: %w",
			errorz.PairingHubRelayMismatch, pairing.ErrHubSubstitution)
	}

	err := coreidentity.PublicKey(begin.IdentityPublicKey).Valid()
	if err != nil {
		return "", fmt.Errorf("the Hub answered with an identity public key this signer cannot use: %w: %w",
			errorz.PairingHubUnavailable, pairing.ErrHubUnavailable)
	}

	if len(begin.Challenge) == 0 {
		return "", fmt.Errorf("the Hub answered with an empty enrollment challenge: %w: %w",
			errorz.PairingHubUnavailable, pairing.ErrHubUnavailable)
	}

	if begin.HubID.IsZero() {
		return "", fmt.Errorf("the Hub answered without naming itself: %w: %w",
			errorz.PairingHubUnavailable, pairing.ErrHubUnavailable)
	}

	return string(coreidentity.PublicKey(begin.IdentityPublicKey).Fingerprint()), nil
}

// verifyCompletion binds completion to the Hub ID, identity key, and relay
// address returned by begin and confirmed by the operator. Distinct error codes
// identify which binding failed.
func verifyCompletion(begin pairing.EnrollmentBegin, completion pairing.EnrollmentCompletion) error {
	if completion.HubID != begin.HubID {
		return fmt.Errorf("the Hub completed the enrollment under a different Hub identifier: %w: %w",
			errorz.PairingHubIdentityMismatch, pairing.ErrHubSubstitution)
	}

	if !bytes.Equal(completion.IdentityPublicKey, begin.IdentityPublicKey) {
		return fmt.Errorf("the Hub completed the enrollment with a different identity public key: %w: %w",
			errorz.PairingHubKeyMismatch, pairing.ErrHubSubstitution)
	}

	if completion.RelayAddress != begin.RelayAddress {
		return fmt.Errorf("the Hub completed the enrollment with a different relay address: %w: %w",
			errorz.PairingHubRelayMismatch, pairing.ErrHubSubstitution)
	}

	return nil
}

func alreadyPaired() error {
	return fmt.Errorf("this signer is already paired with a Hub: %w: %w",
		errorz.PairingAlreadyPaired, pairing.ErrAlreadyPaired)
}

func waitCompletionRetry(ctx context.Context, index int) bool {
	timer := time.NewTimer(time.Duration(index+1) * completionBackoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func retryCompletion(ctx context.Context, index int, err error) bool {
	return index < completionAttempts-1 && ctx.Err() == nil && errors.Is(err, pairing.ErrEnrollmentTransient)
}

// Get returns the committed singleton together with the state it stands for,
// or (StateUnpaired, nil, nil) when this signer has none. The state is handed
// out explicitly rather than left for the caller to read off a nil row: nil
// is what the storage seam answers, but what that absence MEANS is this
// service's word to give, not an inference every caller redoes. Absence is
// still not an error -- under the local naming standard Find would mean it
// were.
func (s *Service) Get(ctx context.Context, principal auth.Principal) (GetResp, error) {
	return s.readProjection(ctx, principal, auth.ActionManageNode)
}

// Status returns only configured pairing state and whether confirmation is pending.
func (s *Service) Status(ctx context.Context, principal auth.Principal) (StatusResp, error) {
	found, err := s.readProjection(ctx, principal, auth.ActionReadWork)
	if err != nil {
		return StatusResp{}, err
	}

	return StatusResp{State: found.State, Pending: s.attempt.pending(s.now()) != nil}, nil
}

// Pending returns the safe projection of the in-memory attempt, or a nil Item.
// Current-row authorization precedes reading the in-memory projection.
func (s *Service) Pending(ctx context.Context, principal auth.Principal) (PendingResp, error) {
	err := s.authorizeRead(ctx, principal, auth.ActionManageNode)
	if err != nil {
		return PendingResp{}, err
	}

	return s.respMapper.ToPendingResp(s.attempt.pending(s.now())), nil
}

// BeginAuthenticated authorizes before exchanging the enrollment token and
// again before publishing the pending attempt. The Hub exchange stays outside
// transactions; the token remains in memory until confirmation, cancellation
// or expiry zeroizes it.
func (s *Service) BeginAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	rawToken string,
) (BeginResp, error) {
	authorizePreflightErr := s.authorizePreflight(ctx, principal)
	if authorizePreflightErr != nil {
		return BeginResp{}, authorizePreflightErr
	}

	return s.prepareEnrollment(ctx, principal, rawToken)
}

// ConfirmAuthenticated authorizes before taking the pending attempt, then
// signs and completes enrollment outside transactions. The final Do reauthorizes
// and commits the singleton and human audit actor together. The detached token
// is zeroized on every exit, including a failed authorization commit.
func (s *Service) ConfirmAuthenticated(ctx context.Context, principal auth.Principal) (ConfirmResp, error) {
	if s.authorizer == nil {
		return ConfirmResp{}, fmt.Errorf("authenticated pairing requires configuration: %w", errorz.BackendFailure)
	}
	now := s.now()
	attempt, err := s.takeAuthenticated(ctx, principal, now)
	if err != nil {
		return ConfirmResp{}, err
	}

	defer attempt.zero()

	// The singleton is checked before anything is signed and before the Hub is
	// called. A signer that is already paired has nothing to complete, and
	// spending the identity signature and the Hub's one-time token on a
	// confirmation that cannot commit is exactly the wasted, irreversible step
	// this preflight exists to prevent.
	err = s.requireUnpaired(ctx)
	if err != nil {
		return ConfirmResp{}, fmt.Errorf("confirming authorized pairing: %w", err)
	}

	submission, err := s.sign(ctx, attempt, now)
	if err != nil {
		return ConfirmResp{}, fmt.Errorf("confirming authorized pairing: %w", err)
	}

	completion, err := s.complete(ctx, attempt, submission)
	if err != nil {
		return ConfirmResp{}, fmt.Errorf("completing Hub enrollment: %w", err)
	}

	err = verifyCompletion(attempt.begin, completion)
	if err != nil {
		return ConfirmResp{}, fmt.Errorf("confirming authorized pairing: %w", err)
	}

	committed := &pairing.HubPairing{
		HubID:               attempt.begin.HubID,
		IdentityPublicKey:   bytes.Clone(attempt.begin.IdentityPublicKey),
		IdentityFingerprint: attempt.fingerprint,
		Endpoint:            attempt.begin.RelayAddress,
		SessionGeneration:   0,
		PairedAt:            now,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	err = s.manager.Do(ctx, func(ctx context.Context) error {
		actor, authErr := s.authorize(ctx, principal)
		if authErr != nil {
			return authErr
		}

		return s.insertWithActor(ctx, committed, now, actor)
	})
	if err != nil {
		return ConfirmResp{}, fmt.Errorf("confirming authorized pairing: %w", err)
	}

	return s.respMapper.ToConfirmResp(committed), nil
}

// CancelAuthenticated authorizes before discarding and zeroizing the pending
// attempt. Canceling an absent attempt is idempotent for an authorized owner.
func (s *Service) CancelAuthenticated(ctx context.Context, principal auth.Principal) error {
	if s.authorizer == nil {
		return fmt.Errorf("authenticated pairing requires configuration: %w", errorz.BackendFailure)
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorize(ctx, principal)
		if authorizeErr != nil {
			return authorizeErr
		}
		s.attempt.cancel()

		return nil
	})
	if err != nil {
		return fmt.Errorf("authorizing pairing mutation: %w", err)
	}

	return nil
}

// sign builds and signs the enrollment challenge artifact. The custodian signs
// the canonical body only: the private identity key never leaves custody, and
// what crosses this boundary is bytes plus a signature over them.
func (s *Service) sign(
	ctx context.Context,
	attempt *pendingAttempt,
	now time.Time,
) (pairing.EnrollmentSubmission, error) {
	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return pairing.EnrollmentSubmission{}, fmt.Errorf("reading signer identity: %w", err)
	}

	challenge := artifacts.EnrollmentChallenge{
		Version:             artifacts.EnrollmentChallengeVersion,
		ProtocolVersion:     protocol.SignerProtocolV1,
		SignerID:            metadata.SignerID.UUID(),
		HubID:               attempt.begin.HubID.UUID(),
		Challenge:           attempt.begin.Challenge,
		IdentityPublicKey:   metadata.IdentityPublicKey,
		EncryptionPublicKey: metadata.EncryptionPublicKey,
		SignedAtUnixMs:      now.UnixMilli(),
		IdentitySignature:   nil,
	}

	signature, err := s.identity.SignEnrollmentChallenge(
		ctx, domainsigner.EnrollmentChallengeCanonical(challenge.Canonical()))
	if err != nil {
		return pairing.EnrollmentSubmission{}, fmt.Errorf("signing the enrollment challenge: %w", err)
	}

	return pairing.EnrollmentSubmission{
		Token:               string(attempt.Token.Bytes()),
		SignerID:            metadata.SignerID,
		IdentityPublicKey:   metadata.IdentityPublicKey,
		EncryptionPublicKey: metadata.EncryptionPublicKey,
		SignedAtUnixMs:      now.UnixMilli(),
		ChallengeSignature:  signature,
	}, nil
}

// insertWithActor runs inside the final authorized transaction. The singleton
// advisory lock precedes the row read because FOR UPDATE cannot lock an absent
// row. Pairing insertion and its human audit event commit or roll back together.
func (s *Service) insertWithActor(
	ctx context.Context,
	committed *pairing.HubPairing,
	now time.Time,
	actor audit.Actor,
) error {
	err := s.repo.Lock(ctx)
	if err != nil {
		return fmt.Errorf("serializing the Hub pairing: %w", err)
	}

	existing, err := s.repo.GetLock(ctx)
	if err != nil {
		return fmt.Errorf("locking the Hub pairing: %w", err)
	}

	if existing != nil {
		return alreadyPaired()
	}

	inserted, err := s.repo.Insert(ctx, committed)
	if err != nil {
		return fmt.Errorf("inserting the Hub pairing: %w", err)
	}

	if !inserted {
		return alreadyPaired()
	}

	// A Hub pairing is about no vault and no account — the signer itself.
	_, err = s.humanAuditor.AppendWithActor(ctx, audit.NoSubject(), audit.EventHubPaired, "", now, actor)
	if err != nil {
		return fmt.Errorf("recording the pairing audit event: %w", err)
	}

	return nil
}

// requireUnpaired refuses before the token is ever spent against a Hub. A
// signer that already has a Hub has nothing to enroll.
func (s *Service) requireUnpaired(ctx context.Context) error {
	existing, err := s.repo.Get(ctx)
	if err != nil {
		return fmt.Errorf("reading the Hub pairing: %w", err)
	}

	if existing != nil {
		return alreadyPaired()
	}

	return nil
}

// deadline is the earlier of the Hub's own token expiry and this process's
// cap. A Hub offering a week-long enrollment window does not get to keep a
// credential in this process's memory for a week.
func (s *Service) deadline(now, hubExpiry time.Time) time.Time {
	capped := now.Add(s.ttl)
	if hubExpiry.Before(capped) {
		return hubExpiry
	}

	return capped
}

// complete owns retries within this one operator confirmation. Proof, remaining
// local window and the five-second total budget remain fixed across attempts.
func (s *Service) complete(
	ctx context.Context,
	attempt *pendingAttempt,
	submission pairing.EnrollmentSubmission,
) (pairing.EnrollmentCompletion, error) {
	remaining := attempt.deadline.Sub(s.now())
	if remaining <= 0 {
		return pairing.EnrollmentCompletion{}, fmt.Errorf(
			"the local approval expired before Complete: %w: %w",
			errorz.PairingExpired,
			pairing.ErrEnrollmentExpired,
		)
	}
	budget := min(confirmationBudget, remaining)
	bounded, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var last error
	for index := range completionAttempts {
		if bounded.Err() != nil {
			return pairing.EnrollmentCompletion{}, fmt.Errorf(
				"confirmation was cancelled: %w",
				pairing.ErrHubUnavailable,
			)
		}
		call, release := context.WithTimeout(bounded, completionCallBudget)
		answer, err := s.enrollment.Complete(call, attempt.endpoint, submission)
		release()
		if err == nil {
			return answer, nil
		}
		last = err
		if !retryCompletion(bounded, index, err) {
			return pairing.EnrollmentCompletion{}, fmt.Errorf("completing enrollment: %w", err)
		}
		if !waitCompletionRetry(bounded, index) {
			return pairing.EnrollmentCompletion{}, last
		}
	}

	return pairing.EnrollmentCompletion{}, last
}

func (s *Service) authorizePreflight(ctx context.Context, principal auth.Principal) error {
	if s.authorizer == nil {
		return fmt.Errorf("authenticated pairing requires configuration: %w", errorz.BackendFailure)
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, err := s.authorize(ctx, principal)

		return err
	})
	if err != nil {
		return fmt.Errorf("authorizing pairing mutation: %w", err)
	}

	return nil
}

func (s *Service) authorize(ctx context.Context, principal auth.Principal) (audit.Actor, error) {
	actor, err := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
	if err != nil {
		return audit.Actor{}, fmt.Errorf("authorizing business mutation: %w", err)
	}

	return audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot}, nil
}

func (s *Service) storeAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	observed time.Time,
	candidate *pendingAttempt,
) (*pairing.PendingEnrollment, error) {
	var pending *pairing.PendingEnrollment
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorize(ctx, principal)
		if authorizeErr != nil {
			return authorizeErr
		}
		var storeErr error
		pending, storeErr = s.attempt.store(observed, candidate)

		return storeErr
	})
	if err != nil {
		candidate.zero()

		return nil, fmt.Errorf("publishing authorized pairing attempt: %w", err)
	}

	return pending, nil
}

func (s *Service) prepareEnrollment(
	ctx context.Context,
	principal auth.Principal,
	rawToken string,
) (BeginResp, error) {
	token, err := parseToken(rawToken)
	if err != nil {
		return BeginResp{}, err
	}

	now := s.now()

	// The singleton is checked before the retry, not after it: a pairing
	// committed while an attempt was still held makes that attempt moot, and
	// answering the retry from it would tell the manager a pairing is pending
	// confirmation when the read beside it already says PAIRED.
	err = s.requireUnpaired(ctx)
	if err != nil {
		return BeginResp{}, err
	}

	// The holder is asked BEFORE any Hub is contacted: a retry of the same
	// token is answered from the attempt this process already holds, and a
	// different token while one is live is a conflict — neither is worth an
	// outbound exchange the manager did not ask for.
	held, err := s.attempt.inspect(now, token.raw)
	if err != nil {
		return BeginResp{}, err
	}

	if held != nil {
		return s.respMapper.ToBeginResp(held), nil
	}

	begin, err := s.enrollment.Begin(ctx, token.endpoint, token.raw)
	if err != nil {
		return BeginResp{}, fmt.Errorf("beginning Hub enrollment: %w", err)
	}

	observed := s.now()
	fingerprint, err := verifyBegin(begin, token, observed)
	if err != nil {
		return BeginResp{}, err
	}

	deadline := now.Add(s.ttl)
	if !begin.IsCompleted {
		deadline = s.deadline(now, begin.ExpiresAt)
	}

	if !deadline.After(observed) {
		return BeginResp{}, fmt.Errorf(
			"the local pairing window closed during Begin: %w: %w",
			errorz.PairingExpired,
			pairing.ErrEnrollmentExpired,
		)
	}

	candidate := &pendingAttempt{
		Token:       secretbuf.Wrap([]byte(token.raw)),
		endpoint:    token.endpoint,
		begin:       begin,
		fingerprint: fingerprint,
		deadline:    deadline,
	}

	pending, err := s.storeAuthenticated(ctx, principal, observed, candidate)
	if err != nil {
		return BeginResp{}, err
	}

	return s.respMapper.ToBeginResp(pending), nil
}

func (s *Service) takeAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	now time.Time,
) (*pendingAttempt, error) {
	var attempt *pendingAttempt
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorize(ctx, principal)
		if authorizeErr != nil {
			return authorizeErr
		}
		var takeErr error
		attempt, takeErr = s.attempt.take(now)

		return takeErr
	})
	if err != nil {
		attempt.zero()

		return nil, fmt.Errorf("confirming authorized pairing: %w", err)
	}

	return attempt, nil
}

func (s *Service) readProjection(ctx context.Context, principal auth.Principal, action auth.Action) (GetResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal, action)
	if authorizationErr != nil {
		return GetResp{}, authorizationErr
	}
	value, err := s.repo.Get(ctx)
	if err != nil {
		return GetResp{}, fmt.Errorf("getting Hub pairing: %w", err)
	}

	if value == nil {
		return s.respMapper.ToGetResp(pairing.StateUnpaired, nil), nil
	}

	return s.respMapper.ToGetResp(pairing.StatePaired, value), nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal, action auth.Action) error {
	if s.authorizer == nil {
		return errorz.BackendFailure
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, action, nil)

		if authorizeErr != nil {
			return fmt.Errorf("authorizing management read: %w", authorizeErr)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("checking current management access: %w", err)
	}

	return nil
}
