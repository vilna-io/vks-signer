package backupservice

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// errDiscard ends a unit whose work found, under the vault lock, that what it
// came to store is no longer to be stored. The unit rolls back and answers no
// error: the caller discards what it made for it.
var errDiscard = errors.New("the unit keeps nothing it came to store")

// inVaultUnit runs fn as one unit of backup work on a vault: it opens a unit
// of its own (refused inside an open one, before anything runs), takes the
// vault's row lock first, reads the node's memory of the vault under the lock
// and hands it to fn -- a memory with no row when the node holds none. An
// error from fn rolls the unit back; errDiscard does the same and is answered
// as nil.
func inVaultUnit(
	ctx context.Context,
	manager Manager,
	vaults VaultLocker,
	versions Versions,
	vaultID ids.VaultID,
	fn func(ctx context.Context, memory vault.Memory) error,
) error {
	err := manager.DoOutermost(ctx, func(ctx context.Context) error {
		_, _, err := vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "locking the vault")
		}

		memory, err := versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault under its lock")
		}

		return fn(ctx, memory)
	})
	if errors.Is(err, errDiscard) {
		return nil
	}

	if err != nil {
		return werr.Wrap(err)
	}

	return nil
}
