package pairingservice

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Attempt holds one bounded, in-memory enrollment attempt per API process.
// Its credential is zeroized on confirmation, cancellation, expiry, and Close.
// Expiry uses a timer so an unread attempt cannot retain its credential until
// shutdown. The composition root owns the holder and closes it after HTTP drain.
type Attempt struct {
	mu      sync.Mutex
	current *pendingAttempt
	expiry  *time.Timer
	closed  bool
}

// NewAttempt returns an empty holder.
func NewAttempt() *Attempt {
	return &Attempt{mu: sync.Mutex{}, current: nil, expiry: nil, closed: false}
}

// Close zeroizes the held credential and permanently refuses new attempts.
// It is idempotent and runs after HTTP drain during shutdown.
func (a *Attempt) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.closed = true
	a.discard()

	return nil
}

// Closed reports whether Close has run. The process's shutdown path is the
// only caller of Close, so this is how a test sees that it ran.
func (a *Attempt) Closed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.closed
}

// pendingAttempt is everything one enrollment needs to be confirmed. The token
// lives in a secret.Buf so every rendering of it is a redaction and so
// zeroization is a call rather than a hope about the garbage collector.
type pendingAttempt struct {
	Token       *secret.Buf
	endpoint    string
	begin       pairing.EnrollmentBegin
	fingerprint string
	deadline    time.Time
}

// projection is the safe public half a manager compares before confirming.
func (p *pendingAttempt) projection() *pairing.PendingEnrollment {
	return (&pairing.PendingEnrollment{
		HubID:               p.begin.HubID,
		IdentityPublicKey:   p.begin.IdentityPublicKey,
		IdentityFingerprint: p.fingerprint,
		Challenge:           p.begin.Challenge,
		Endpoint:            p.begin.RelayAddress,
		ExpiresAt:           p.deadline,
	}).Clone()
}

func (p *pendingAttempt) zero() {
	if p == nil {
		return
	}

	p.Token.Zero()
}

// discard drops and zeroizes whatever is held and stops the timer that would
// have done it later. The caller must hold the lock.
func (a *Attempt) discard() {
	if a.expiry != nil {
		a.expiry.Stop()
		a.expiry = nil
	}

	a.current.zero()
	a.current = nil
}

// live returns the held attempt, dropping and zeroizing one whose window has
// passed. Every reader goes through it, so an expired attempt is never visible
// anywhere — not to the manager, not to confirm, and not to status. The timer
// makes the same thing happen without a reader; this is the belt beside it,
// for the moment between the deadline and the timer's own goroutine running.
//
// The caller must hold the lock.
func (a *Attempt) live(now time.Time) *pendingAttempt {
	if a.current == nil {
		return nil
	}

	if !now.Before(a.current.deadline) {
		a.discard()

		return nil
	}

	return a.current
}

// pending returns the safe projection of the live attempt, or nil.
func (a *Attempt) pending(now time.Time) *pairing.PendingEnrollment {
	a.mu.Lock()
	defer a.mu.Unlock()

	current := a.live(now)
	if current == nil {
		return nil
	}

	return current.projection()
}

// inspect answers what the holder already knows about token, BEFORE any Hub is
// contacted: the same token's own projection, or the conflict a different one
// is. Doing this first is what keeps a second credential from costing an
// outbound exchange the manager never asked for.
//
// The comparison is constant time. It compares a secret against a caller's
// input, and a length-then-content comparison of those two answers "how much
// of this token is right" to anyone who can time it.
func (a *Attempt) inspect(now time.Time, token string) (*pairing.PendingEnrollment, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	current := a.live(now)
	if current == nil {
		return nil, nil //nolint:nilnil // "nothing is held" is the answer, not a failure.
	}

	if subtle.ConstantTimeCompare(current.Token.Bytes(), []byte(token)) == 1 {
		return current.projection(), nil
	}

	return nil, enrollmentPending()
}

// store installs candidate as the pending attempt and arms the timer that
// zeroizes it when its window passes.
//
// A live attempt for a DIFFERENT token is refused rather than replaced: the
// manager may be mid-confirmation on it, and letting a second credential take
// that over silently is the substitution this whole exchange exists to
// prevent. The same token converges on whichever attempt won, so two
// concurrent retries do not race each other into a refusal. inspect has
// usually settled both cases already; this is the half that survives a race.
func (a *Attempt) store(now time.Time, candidate *pendingAttempt) (*pairing.PendingEnrollment, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		candidate.zero()

		return nil, werr.Wrapf(errorz.BackendFailure, "this API process is shutting down")
	}

	current := a.live(now)
	if current != nil {
		defer candidate.zero()

		if subtle.ConstantTimeCompare(current.Token.Bytes(), candidate.Token.Bytes()) == 1 {
			return current.projection(), nil
		}

		return nil, enrollmentPending()
	}

	a.current = candidate
	a.expiry = time.AfterFunc(candidate.deadline.Sub(now), func() { a.expire(candidate) })

	return candidate.projection(), nil
}

// expire is the timer's own callback. It zeroizes the attempt it was armed
// for, and only that one: a timer that outlived its attempt must not discard
// whichever attempt happens to be held when it fires.
func (a *Attempt) expire(armed *pendingAttempt) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.current != armed {
		return
	}

	a.discard()
}

// take removes the attempt and hands it to the one caller that completes it.
//
// It removes unconditionally, which is the whole point: the specification
// zeroizes on confirm, not on successful confirm, so a failed completion
// leaves no credential in this process's memory. The manager begins again with
// the same token — the Hub consumes it only on a completion that succeeds.
func (a *Attempt) take(now time.Time) (*pendingAttempt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.current == nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.PairingNotPending, pairing.ErrNoPendingEnrollment),
			"no Hub pairing is pending confirmation",
		)
	}

	current := a.live(now)
	if current == nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.PairingExpired, pairing.ErrEnrollmentExpired),
			"the pending Hub pairing expired before it was confirmed",
		)
	}

	if a.expiry != nil {
		a.expiry.Stop()
		a.expiry = nil
	}

	a.current = nil

	return current, nil
}

// cancel discards and zeroizes whatever is held. It is idempotent by
// construction: there is nothing a second call could fail to find.
func (a *Attempt) cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.discard()
}

func enrollmentPending() error {
	return werr.Wrapf(
		errors.Join(errorz.PairingAlreadyPending, pairing.ErrEnrollmentPending),
		"cancel the pending Hub pairing before beginning another",
	)
}
