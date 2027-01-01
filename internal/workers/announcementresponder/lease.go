package announcementresponder

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ExtendLease renews a live attempt within its parent's EffectiveDeadline.
// Fresh admissions after reconnect and coalesced controls both use this path,
// keeping deadline capping identical. Coalesced calls run on the relay strand
// so their database work cannot block the session reader.
//
// It is a no-op, not an error, for an attempt this process holds no row for,
// or is not currently running: Relay.Extend answers the second case on its
// own, and the first means there is nothing yet to extend. announcedUnixMs
// itself is not validated beyond being positive: whatever it clamps down to
// is EffectiveDeadline's decision, not this function's.
//
// The liveness check is repeated here, cheaply, before the row is ever read:
// Announce calls this for every control that names an attempt, which is
// ordinary DKG, activation and signing traffic, not just the reconnect gap
// this path exists for -- and for all of that ordinary traffic there is no
// live attempt yet (the row itself is often still being created by the very
// reaction this call precedes). Checking the in-memory registry first, the
// same one Relay.Extend would answer from anyway, is what keeps a fresh
// admission from paying for a database read it can never use.
func (w *Worker) ExtendLease(ctx context.Context, attemptID ids.AttemptID, announcedUnixMs int64) error {
	if announcedUnixMs <= 0 {
		return nil
	}

	live, running := w.relay.attemptFor(attemptID)
	if !running {
		return nil
	}

	// A change run keeps the deadline of the frame that admitted it, and so
	// does a self-test of a change: the manifest that caps a lease of a key
	// generation is the account row's, and a holder that stays holds the
	// row of its base, not of the run.
	if live.binding.Kind == account.AttemptKindChange ||
		(live.binding.Kind == account.AttemptKindActivation && live.binding.KeyEpoch > 0) {
		return nil
	}

	attempt, parent, held, err := w.leaseTerms(ctx, live.binding)
	if err != nil || !held {
		return err
	}

	deadline, err := attempt.EffectiveDeadline(announcedUnixMs, parent)
	if err != nil {
		return werr.Wrapf(err, "judging the effective deadline of a lease extension")
	}

	w.relay.Extend(attemptID, deadline.UnixMilli())

	return nil
}

// leaseTerms reads the row of the live attempt of binding and the parent
// window its lease is capped by; false when this process holds no row for
// it, read from the ceremony attempts with its parentWindow.
//
//nolint:revive // the attempt, its cap, whether it is stored, and the failure.
func (w *Worker) leaseTerms(
	ctx context.Context, binding mpc.AttemptBinding,
) (*account.Attempt, time.Time, bool, error) {
	attempt, held, err := w.ceremonies.Attempt(ctx, binding.AttemptID)
	if err != nil {
		return nil, time.Time{}, false, werr.Wrapf(err, "reading the attempt a lease extension names")
	}

	if !held {
		return nil, time.Time{}, false, nil
	}

	parent, err := w.parentWindow(ctx, attempt)
	if err != nil {
		return nil, time.Time{}, false, werr.Wrapf(err, "resolving the parent window a lease extension is capped by")
	}

	return attempt, parent, true, nil
}

// parentWindow resolves the immutable window one attempt runs under: the
// account manifest's own expiry for a DKG or an activation, and the intent's
// own for a signing.
//
// The two are read from what this signer already committed, never from the
// wire: the account manifest through the same Accounts port every other
// reader of it uses (ceremonies.go's activationRequest reads it the same
// way), and the intent by decoding the signing attempt's own stored
// RequestBytes -- which IS the intent's canonical bytes, byte for byte,
// because that is what AdoptSigning was given to store (transactions.go).
// Neither is re-announced or rebuilt; this is the one place both are read for
// a purpose other than the announcement that first produced them, so the
// decode is bare rather than run through the validating decodeIntent: a
// stored, already-adopted intent does not need re-validating to read one
// field back out of it.
func (w *Worker) parentWindow(ctx context.Context, attempt *account.Attempt) (time.Time, error) {
	if attempt.Kind == account.AttemptKindSigning {
		intent, err := artifacts.DecodeTransactionIntent(attempt.RequestBytes)
		if err != nil {
			return time.Time{}, werr.Wrapf(err, "decoding the signing attempt's own stored intent")
		}

		return time.UnixMilli(intent.ExpiresAtUnixMs).UTC(), nil
	}

	existing, admitted, err := w.accounts.Account(ctx, attempt.AccountID)
	if err != nil {
		return time.Time{}, werr.Wrapf(err, "reading the account a lease extension is capped by")
	}

	if !admitted {
		return time.Time{}, werr.Wrapf(
			errorz.BackendFailure,
			"this signer holds no account for a lease extension to be capped by",
		)
	}

	return time.UnixMilli(existing.Manifest.ExpiresAtUnixMs).UTC(), nil
}
