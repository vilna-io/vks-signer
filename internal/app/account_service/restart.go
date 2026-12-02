package account_service

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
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
func (c *Ceremonies) ReconcileNativeState(ctx context.Context) error {
	now := c.now().UTC()

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		attempts, attemptErr := c.attempts.MarkNonTerminalNativeStateLost(ctx, now)
		if attemptErr != nil {
			return fmt.Errorf("marking live attempts lost: %w", attemptErr)
		}

		material, quarantineErr := c.quarantine(ctx, now)
		if quarantineErr != nil {
			return quarantineErr
		}

		if attempts > 0 || material > 0 {
			log.Warn().Int64("attempts_lost", attempts).Int64("material_quarantined", material).
				Msg("native MPC state did not survive the process restart")
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("reconciling native attempt state: %w", err)
	}

	return nil
}

// QuarantinePendingMaterial quarantines shares still uncommitted at shutdown.
// The preceding shutdown step aborts native computations and terminates their
// attempts; restart reconciliation repairs anything that step could not reach.
func (c *Ceremonies) QuarantinePendingMaterial(ctx context.Context) error {
	now := c.now().UTC()

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		_, quarantineErr := c.quarantine(ctx, now)

		return quarantineErr
	})
	if err != nil {
		return fmt.Errorf("quarantining pending key material: %w", err)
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
		return 0, fmt.Errorf("quarantining pending key material: %w", err)
	}

	_, err = c.epochs.QuarantineWithQuarantinedMaterial(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("quarantining the epochs of quarantined material: %w", err)
	}

	return material, nil
}
