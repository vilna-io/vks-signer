package accountservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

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

	locked, found, err := c.epochs.GetLockByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return werr.Wrapf(err, "locking the account epoch")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the account epoch this attempt names does not exist")
	}

	// Advance owns the walk and its refusals; the AccountStateInvalid wrap is
	// what the worker's classification reads, so it stays on this side of the
	// layer boundary. A move the epoch already satisfies writes nothing: the
	// Hub re-announces the same outcome on every reconciliation pass, and
	// rewriting the locked row's unchanged values under them is work the
	// first write already did.
	moved, err := locked.Advance(state, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.AccountStateInvalid, err), "the account epoch refuses the move")
	}
	if !moved {
		return nil
	}

	affected, err := c.epochs.UpdateState(ctx, locked)
	if err != nil {
		return werr.Wrapf(err, "updating the account epoch")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account epoch update matched no row")
	}

	return nil
}
