package account_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// This file is one concern of the ceremony half: moving an account epoch
// through the walk its own domain owns.

func (c *Ceremonies) moveEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
	state account.EpochState,
	now time.Time,
) error {
	if state == "" {
		return nil
	}

	locked, err := c.epochs.GetLockByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return fmt.Errorf("locking the account epoch: %w", err)
	}

	if locked == nil {
		return fmt.Errorf("the account epoch this attempt names does not exist: %w", errorz.StorageFailure)
	}

	// Advance owns the walk and its refusals; the AccountStateInvalid wrap is
	// what the worker's classification reads, so it stays on this side of the
	// layer boundary. A move the epoch already satisfies writes nothing: the
	// Hub re-announces the same outcome on every reconciliation pass, and
	// rewriting the locked row's unchanged values under them is work the
	// first write already did.
	moved, err := locked.Advance(state, now)
	if err != nil {
		return fmt.Errorf("the account epoch refuses the move: %w: %w", errorz.AccountStateInvalid, err)
	}
	if !moved {
		return nil
	}

	affected, err := c.epochs.UpdateState(ctx, locked)
	if err != nil {
		return fmt.Errorf("updating the account epoch: %w", err)
	}

	if affected != 1 {
		return fmt.Errorf("the account epoch update matched no row: %w", errorz.StorageFailure)
	}

	return nil
}
