package accountservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Restart reconciliation records lost native attempts and quarantines pending
// shares before readiness. Native MPC state cannot survive a process restart;
// redelivery must return persisted terminal state rather than resume it.

// ReconcileNativeState marks every locally non-terminal attempt lost and
// quarantines any pending material, in ONE transaction.
//
// One transaction is the requirement rather than a convenience: a repair that
// committed the attempts and then failed on the material would leave a
// database claiming the ceremony is over while its share is still PENDING —
// which is exactly the "uncertain material was activated" outcome the
// quarantine exists to prevent.
//
// Before the attempts are marked, the same unit closes the signing
// transactions of a key epoch their account left whose attempt is still
// live: the mark ends those attempts without success, and nothing else can
// sign such a transaction. The order is load-bearing: the closure finds the
// transactions through their live attempts, and after the mark there is
// none. A transaction whose attempt ended before the restart was closed by
// the switch of its account or by the unit that ended the attempt.
//
// The self-tests of transfer tries are native attempts too, and are marked
// lost in the same unit, after the ceremony attempts; what the tries hold is
// left as it is.
func (c *Ceremonies) ReconcileNativeState(ctx context.Context) error {
	if c.selfTests == nil || c.leftBehind == nil {
		return werr.Wrapf(errorz.BackendFailure,
			"reconciling native attempt state needs the transfer self-tests and the signing transactions")
	}

	now := c.now()

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		found, endErr := c.endLiveAttempts(ctx, now)
		if endErr != nil {
			return endErr
		}

		found.material, endErr = c.quarantine(ctx, now)
		if endErr != nil {
			return endErr
		}

		logLost(found)

		return nil
	})
	if err != nil {
		return werr.Wrapf(err, "reconciling native attempt state")
	}

	return nil
}

// endLiveAttempts closes the signing transactions left behind by a key
// epoch change and then marks every live ceremony attempt and transfer
// self-test lost, in the caller's unit, in ReconcileNativeState's order.
func (c *Ceremonies) endLiveAttempts(ctx context.Context, now time.Time) (lost, error) {
	closed, err := c.leftBehind.FailSigningLeftBehind(ctx, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return lost{}, werr.Wrapf(err, "closing signing transactions of a key epoch their account left")
	}

	attempts, err := c.attempts.MarkNonTerminalNativeStateLost(ctx, now)
	if err != nil {
		return lost{}, werr.Wrapf(err, "marking live attempts lost")
	}

	selfTests, err := c.selfTests.MarkNonTerminalNativeStateLost(ctx, now)
	if err != nil {
		return lost{}, werr.Wrapf(err, "marking live transfer self-tests lost")
	}

	// The material is quarantined after these, by the caller.
	return lost{attempts: attempts, selfTests: selfTests, material: 0, closed: closed}, nil
}

// lost is what a restart found of native state that did not survive it.
type lost struct {
	attempts, selfTests, material, closed int64
}

// logLost logs what a restart found of native state that did not survive it,
// when it found any.
func logLost(found lost) {
	if found.attempts > 0 || found.selfTests > 0 || found.material > 0 || found.closed > 0 {
		log.Warn().Int64("attempts_lost", found.attempts).Int64("self_tests_lost", found.selfTests).
			Int64("material_quarantined", found.material).Int64("transactions_closed", found.closed).
			Msg("native MPC state did not survive the process restart")
	}
}

// QuarantinePendingMaterial quarantines shares still uncommitted at shutdown.
// The preceding shutdown step aborts native computations and terminates their
// attempts; restart reconciliation repairs anything that step could not reach.
func (c *Ceremonies) QuarantinePendingMaterial(ctx context.Context) error {
	now := c.now()

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		_, quarantineErr := c.quarantine(ctx, now)

		return quarantineErr
	})
	if err != nil {
		return werr.Wrapf(err, "quarantining pending key material")
	}

	return nil
}

// quarantine moves PENDING shares to QUARANTINED and takes their epochs with
// them, reporting how many shares moved.
//
// The order is load-bearing: the epoch follows the material, so the epoch
// statement reads the state the material statement has just written. Running
// them the other way round would quarantine epochs whose share is still sound.
func (c *Ceremonies) quarantine(ctx context.Context, now time.Time) (int64, error) {
	material, err := c.materials.QuarantinePending(ctx, now)
	if err != nil {
		return 0, werr.Wrapf(err, "quarantining pending key material")
	}

	_, err = c.epochs.QuarantineWithQuarantinedMaterial(ctx, now)
	if err != nil {
		return 0, werr.Wrapf(err, "quarantining the epochs of quarantined material")
	}

	return material, nil
}
