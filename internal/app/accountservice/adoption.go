package accountservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// This file is one concern of the ceremony half: taking a Hub-minted attempt
// identifier as this signer's own, and refusing the ones it may not take.

// Adoption is one Hub-minted attempt this signer takes as its own.
type Adoption struct {
	AttemptID    ids.AttemptID
	AccountID    ids.AccountID
	KeyEpoch     int64
	Kind         account.AttemptKind
	RequestBytes []byte
	RequestHash  string
	ExpiresAt    time.Time
	// LiveDeadline reports what the runtime CURRENTLY holds for an attempt's
	// control, which is the only place an extension exists until the strand
	// holding it commits something. The lazy expiry below asks it about the
	// SIBLING it is about to expire: a sibling whose handler is mid-flight
	// under a deadline the Hub extended is not overdue, however stale the row
	// beside it looks. Nil means "nothing is held", which is what every
	// caller outside a live session is.
	LiveDeadline pairing.Deadline
	// ParentExpiry is the immutable window this attempt runs under — the
	// vault's or the intent's. It caps every deadline decision made about the
	// attempt and about the siblings it replaces, because a replacement never
	// extends the workflow window: a Hub that
	// announced a later deadline would otherwise keep a stuck attempt alive
	// past the very thing it belongs to. The zero time means the caller holds
	// no window.
	ParentExpiry time.Time
}

// Adopt persists the Hub-minted attempt id as this signer's own attempt row
// and returns what the row holds — the one this call inserted, or the one that
// was already there.
//
// The Hub mints every AttemptID and never reuses one, so an id already on disk
// is either this same attempt re-announced (returned as it stands, with its
// recorded outcome intact) or the Hub contradicting itself, which is a
// protocol failure rather than an update.
func (c *Ceremonies) Adopt(ctx context.Context, adoption Adoption) (*account.Attempt, error) {
	candidate, err := attemptOf(adoption, c.now())
	if err != nil {
		return nil, werr.Wrapf(err, "adopting the ceremony attempt")
	}

	var adopted *account.Attempt

	err = c.manager.Do(ctx, func(ctx context.Context) error {
		liveErr := c.accountIsLive(ctx, candidate.AccountID)
		if liveErr != nil {
			return liveErr
		}

		refusal := c.settleConflict(ctx, candidate, adoption.LiveDeadline, adoption.ParentExpiry)
		if refusal != nil {
			return refusal
		}

		var adoptErr error
		adopted, adoptErr = c.adoptAttempt(ctx, candidate)

		return adoptErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "adopting the ceremony attempt")
	}

	return adopted, nil
}

func attemptOf(adoption Adoption, now time.Time) (*account.Attempt, error) {
	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID:    adoption.AttemptID,
		AccountID:    adoption.AccountID,
		KeyEpoch:     adoption.KeyEpoch,
		Kind:         adoption.Kind,
		RequestBytes: adoption.RequestBytes,
		RequestHash:  adoption.RequestHash,
		ExpiresAt:    adoption.ExpiresAt,
	}, now)

	return attempt, werr.Wrapf(err, "building the ceremony attempt")
}

// Begin moves an adopted attempt from PENDING to RUNNING, stamping the instant
// the native work started. A RUNNING attempt is left alone: the Hub may have
// re-announced while this signer was already working it.
func (c *Ceremonies) Begin(ctx context.Context, attemptID ids.AttemptID) error {
	err := c.manager.Do(ctx, func(ctx context.Context) error {
		locked, live, lockErr := c.lockLiveAttempt(ctx, attemptID)
		if lockErr != nil || !live {
			return lockErr
		}

		if locked.State.Running() {
			return nil
		}

		runErr := locked.Run(c.now())
		if runErr != nil {
			return werr.Wrapf(runErr, "moving the attempt to running")
		}

		return c.write(ctx, locked)
	})
	if err != nil {
		return werr.Wrapf(err, "starting the ceremony attempt")
	}

	return nil
}

// settleConflict answers the two questions that must be settled BEFORE the
// account is touched: is this identifier already ours for different work, and
// may a fresh one replace what is there?
//
// It is run exactly ONCE per adoption, by whichever entry point opened the
// transaction, and the adoption below it does not repeat the sibling query.
//
// "Writes nothing" is no longer quite true, and the exception is deliberate:
// a sibling whose own deadline has passed is materialised as terminal here.
// It is a write that only makes a fact catch up with itself, and
// it happens in the caller's transaction, so a refusal still rolls it back
// with everything else.
func (c *Ceremonies) settleConflict(
	ctx context.Context, candidate *account.Attempt, live pairing.Deadline, parent time.Time,
) error {
	existing, found, err := c.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading the ceremony attempt")
	}

	if found {
		if !existing.SameAdoption(candidate) {
			return werr.Wrapf(
				errors.Join(errorz.AccountAttemptConflict, account.ErrAttemptConflict),
				"the Hub reused attempt %s for different immutable input",
				candidate.AttemptID,
			)
		}

		return nil
	}

	return c.remintable(ctx, candidate, live, parent)
}

func (c *Ceremonies) adoptAttempt(ctx context.Context, candidate *account.Attempt) (*account.Attempt, error) {
	existing, found, err := c.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the ceremony attempt")
	}

	if found {
		return c.adoptExisting(ctx, existing, candidate)
	}

	err = c.accountIsLive(ctx, candidate.AccountID)
	if err != nil {
		return nil, err
	}

	inserted, err := c.attempts.Insert(ctx, candidate)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the ceremony attempt")
	}

	if !inserted {
		err = c.settleLostInsert(ctx, candidate)
		if err != nil {
			return nil, err
		}
	}

	if inserted {
		subject := audit.AccountSubject(candidate.AccountID)
		_, err = c.auditor.Append(
			ctx,
			subject,
			audit.EventTypeCeremonyStarted,
			candidate.RequestHash,
			candidate.CreatedAt,
		)
		if err != nil {
			return nil, werr.Wrapf(err, "recording the adopted attempt")
		}
	}

	return c.readBackAttempt(ctx, candidate.AttemptID)
}

func (c *Ceremonies) adoptExisting(
	ctx context.Context, existing *account.Attempt, candidate *account.Attempt,
) (*account.Attempt, error) {
	if !existing.SameAdoption(candidate) {
		return nil, werr.Wrapf(
			errors.Join(errorz.AccountAttemptConflict, account.ErrAttemptConflict),
			"the Hub reused attempt %s for different immutable input",
			candidate.AttemptID,
		)
	}

	err := c.accountIsLive(ctx, candidate.AccountID)
	if err != nil {
		return nil, err
	}

	return existing, nil
}

// settleLostInsert settles what an insert that matched nothing may claim. It
// returns nil when the row under the identifier is this adoption's own.
//
// The check above this one reads before it writes, so two concurrent adoptions
// of one identifier can both pass it; the insert's ON CONFLICT DO NOTHING
// turns the loser into a no-op, and this reads the identifier back to say which
// no-op it was: a row under it carrying different input is identifier reuse,
// and NO row under it means the conflict was the one-live-attempt lease the
// schema holds over the account epoch -- the remint question, which a fresh
// identifier may be asked and refused under without anything being reused. The
// read is load-bearing in both directions: a conflict nobody could read must not
// travel as one, because the caller writes a security event into the audit
// chain for identifier reuse and refuses work the Hub is entitled to retry.
//
// The lease covers dkg and activation only (ceremony_attempts_one_live_per_epoch_kind
// is partial), so for kind = 'signing' what a no-op with no readable row leaves
// is a CONCURRENT insert of this same identifier whose transaction has not
// committed yet -- invisible to this read at READ COMMITTED. That one is
// answered retryably too, and correctly: if the committing writer's input
// differs, the identifier-reuse security event is not lost, only deferred to the
// Hub's retry, where the row IS readable and ErrAttemptConflict is raised with
// its evidence.
//
// Either way it is the remint question rather than identifier reuse: a fresh id
// that lost the race for one live slot is an ordinary refusal of a legal
// question, and reporting it as reuse would have the caller file a security
// event the Hub never earned. So the answer carries ErrAttemptStillLive as well,
// for the same reason the in-Go check in remintable carries it: the slot is held
// by an attempt that has not finished, so the refusal ends by itself. Reporting
// only ErrAttemptNotRemintable made the worker answer STALE_ATTEMPT, which the
// Hub reads as "this work is over" -- and the replacement it was entitled to
// mint would be closed because two fresh identifiers raced for one live slot.
func (c *Ceremonies) settleLostInsert(ctx context.Context, candidate *account.Attempt) error {
	existing, found, err := c.attempts.GetByAttemptID(ctx, candidate.AttemptID)
	if err != nil {
		// Neither answer has been established, so neither may be given.
		return werr.Wrapf(err, "reading back the refused ceremony attempt")
	}

	if !found {
		return werr.Wrapf(
			errors.Join(
				errorz.AccountAttemptNotRemintable,
				account.ErrAttemptStillLive,
				account.ErrAttemptNotRemintable,
			),
			"inserting the ceremony attempt: another live attempt holds this account epoch",
		)
	}

	if existing.SameImmutableInput(candidate) {
		return nil
	}

	return werr.Wrapf(
		errors.Join(errorz.AccountImmutableMismatch, account.ErrAttemptConflict),
		"inserting the ceremony attempt: the ceremony attempt id was reused with different immutable input",
	)
}

// remintable refuses a fresh AttemptID that would run beside, or replace,
// work this signer is not allowed to redo.
// Both refusals carry account.ErrAttemptNotRemintable; the live one
// also carries account.ErrAttemptStillLive, because a blockage that ends by
// itself is retryable and a forbidden remint is not.
//
// Two rules, and they differ per kind for a reason the schema does not state.
// A LIVE sibling of the same kind blocks any new identifier whatever the kind
// is: two identifiers are two control keys, they can occupy both strands, and
// a second native run against one share is the hazard the Hub's own
// singleton-lease rule exists to prevent. A TERMINAL sibling blocks only a
// DKG — there is exactly one distributed key generation per epoch, so a second
// identifier under a finished one is the Hub asking for work that is already
// done — while an epoch legitimately runs one activation self-test per minimal
// quorum, so a finished activation must not block the next quorum's.
func (c *Ceremonies) remintable(
	ctx context.Context, candidate *account.Attempt, live pairing.Deadline, parent time.Time,
) error {
	siblings, err := c.attempts.SelectOthersForKind(
		ctx, candidate.AccountID, candidate.KeyEpoch, candidate.Kind, candidate.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading the sibling attempts of a fresh identifier")
	}

	for _, sibling := range siblings {
		blocking, overdueErr := c.overdue(ctx, sibling, live, parent)
		if overdueErr != nil {
			return overdueErr
		}

		if !blocking.State.Terminal() {
			// Both sentinels: the refusal is the same one every caller reads,
			// and ErrAttemptStillLive is what lets the worker answer this
			// TEMPORARY blockage with a retryable code instead of ending a
			// replacement the Hub may legitimately re-announce once the
			// sibling ends.
			return werr.Wrapf(
				errors.Join(
					errorz.AccountAttemptNotRemintable,
					account.ErrAttemptStillLive,
					account.ErrAttemptNotRemintable,
				),
				"attempt %s is still live for this account epoch",
				blocking.AttemptID,
			)
		}

		if candidate.Kind == account.AttemptKindDKG && !blocking.Remintable() {
			return werr.Wrapf(
				errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptNotRemintable),
				"attempt %s ended in a state this account epoch cannot replace",
				blocking.AttemptID,
			)
		}
	}

	return nil
}

// overdue makes a sibling's row catch up with the deadline it already carries,
// and returns the attempt as it now stands.
//
// The signer runs no sweeper: a local attempt becomes ATTEMPT_EXPIRED only
// when a control FOR THAT SAME IDENTIFIER arrives after its deadline. The Hub
// has a sweeper, expires an overdue attempt on its own tick and mints a
// replacement — so a signer that missed the old identifier's last
// announcements (a brief disconnect is enough) would refuse the replacement
// with STALE_ATTEMPT, which the Hub reads as a reason it may not remint from.
// The quorum would be uncovered for good.
//
// Expiring it here changes no fact: the attempt IS past the deadline both
// sides agreed on, and only this signer's row lagged. A sibling still inside
// its window is left exactly as it is and keeps refusing.
func (c *Ceremonies) overdue(
	ctx context.Context, sibling *account.Attempt, live pairing.Deadline, parent time.Time,
) (*account.Attempt, error) {
	deadline, err := sibling.EffectiveDeadline(live.HeldFor(sibling.AttemptID), parent)
	if err != nil {
		// No errorz sentinel: the cause is the domain's own
		// ErrUncappedDeadline, and the announce path answers it through
		// adoptionRefusal's default branch, which needs the sentinel's
		// identity rather than a wire code.
		return nil, werr.Wrapf(err, "judging the sibling attempt of a fresh identifier")
	}

	if sibling.State.Terminal() || c.now().Before(deadline) {
		return sibling, nil
	}

	_, err = c.recordFailure(ctx, sibling.AttemptID, account.AttemptStateExpired, account.ReasonAttemptExpired)
	if err != nil {
		return nil, err
	}

	expired, found, err := c.attempts.GetByAttemptID(ctx, sibling.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the expired sibling attempt")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the expired sibling attempt vanished")
	}

	return expired, nil
}
