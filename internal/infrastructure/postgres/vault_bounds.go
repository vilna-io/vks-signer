package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// The keys of the transaction locks that order the writers of each node-wide
// bound: the undecided joining vaults, the node's own rejections in joining
// vaults and the held lineages. These bounds count rows across vaults, so no
// vault lock orders two writers of one of them, and without a lock each
// writer could count the other's insert as not yet there and both insert.
//
// One key per bound rather than one for all three: they count different
// rows, so a writer of one bound never has to wait for a writer of another.
//
// The rule every caller keeps, which is what keeps these locks from waiting
// on each other in a cycle:
//
//   - at most one vault row lock first (VaultRepo.GetLockByVaultID), before
//     any bound lock. It serialises the units of one vault and holds back a
//     delete of the vault row, but not an insert of a row that references
//     the vault, which takes only the key share lock;
//   - then the bound locks in one fixed order: joining vaults, newcomer
//     rejections, held lineages; no path in this package takes two of them;
//   - the audit-chain lock (AuditEventRepo.LockChain) after them;
//   - once a bound lock is taken, no wait on a vault row lock or on another
//     vault's rows: victims and every row of theirs a bound-locked statement
//     deletes are locked with SKIP LOCKED, and a row another unit holds is
//     passed over.
//
// A unit that holds a row another unit's bound-locked statement wants is
// therefore never waited for, and it may itself wait for the bound lock.
//
// A backup unit (recovery keys, rounds, copies, pins) takes the vault row
// lock, then writes the backup rows of that vault, then the audit-chain
// lock, and takes no bound lock and no account row lock, so it adds no edge
// to this order. An audit event it files under an account, such as a
// confirmed round's, takes only the key share lock of the account row,
// which the account row lock (FOR NO KEY UPDATE) leaves free, so it does
// not wait for a unit that holds the account row and waits for the audit
// chain.
//
// The authorization locks of an API request (its session and user rows)
// come before the vault row lock on every API path, and the signer process
// never takes them, so they add no cycle to this order.
const (
	joiningBoundLockKey           int64 = 0x5653_474e_4a4e_0001
	newcomerRejectionBoundLockKey int64 = 0x5653_474e_4e52_0001
	heldLineageBoundLockKey       int64 = 0x5653_474e_484c_0001
)

// lockBound takes the transaction lock of one node-wide bound. It runs on the
// open unit's client: outside a unit the lock would be released at once.
func lockBound(ctx context.Context, queries *sqlc.Queries, client sqlc.DBTX, key int64) error {
	err := queries.VaultBoundLock(ctx, client, key)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "ordering the writers of a vault bound")
	}

	return nil
}
