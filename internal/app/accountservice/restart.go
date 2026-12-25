package accountservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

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
// The self-tests of transfer tries are native attempts too, and are marked
// lost in the same unit, after the ceremony attempts; what the tries hold is
// left as it is.
func (c *Ceremonies) ReconcileNativeState(ctx context.Context) error {
	if c.selfTests == nil {
		return werr.Wrapf(errorz.BackendFailure, "reconciling native attempt state needs the transfer self-tests")
	}

	now := c.now()

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		attempts, attemptErr := c.attempts.MarkNonTerminalNativeStateLost(ctx, now)
		if attemptErr != nil {
			return werr.Wrapf(attemptErr, "marking live attempts lost")
		}

		selfTests, selfTestErr := c.selfTests.MarkNonTerminalNativeStateLost(ctx, now)
		if selfTestErr != nil {
			return werr.Wrapf(selfTestErr, "marking live transfer self-tests lost")
		}

		material, quarantineErr := c.quarantine(ctx, now)
		if quarantineErr != nil {
			return quarantineErr
		}

		logLost(attempts, selfTests, material)

		return nil
	})
	if err != nil {
		return werr.Wrapf(err, "reconciling native attempt state")
	}

	return nil
}

// logLost logs what a restart found of native state that did not survive it,
// when it found any.
func logLost(attempts, selfTests, material int64) {
	if attempts > 0 || selfTests > 0 || material > 0 {
		log.Warn().Int64("attempts_lost", attempts).Int64("self_tests_lost", selfTests).
			Int64("material_quarantined", material).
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
