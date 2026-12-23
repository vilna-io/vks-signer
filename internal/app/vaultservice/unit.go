package vaultservice

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// vaultUnit is the handle of one unit of work on a vault: the intake of a
// hub's frames and the chain changes are reached only through it, and inUnit
// alone makes one, inside the transaction it opened after locking the vault.
type vaultUnit struct {
	*Versions
}

// afterCommit is what a unit hands to the hub once its transaction
// committed: the conflicts it recorded, and whether the vault's lineage is to
// be asked for. Neither may reach the hub before the rows it rests on are
// committed, and neither is sent when the unit rolls back.
type afterCommit struct {
	reports        []vault.Conflict
	requestLineage bool
}

// errDiscard ends a unit's work when what it found leaves nothing it wrote
// worth keeping -- no room for the version, a lineage entry stored otherwise,
// a held lineage another unit is changing. The unit rolls back, sends nothing
// and answers no error: the work's own outcome says what happened.
var errDiscard = errors.New("the unit keeps nothing it wrote")

// inUnit runs fn as one unit of work on the vault, the only way anything in
// Versions writes. In order it opens a transaction, takes the vault's row
// lock, hands the locked row to fn -- nil when the vault has no row, which
// locks nothing until fn inserts one -- commits, and only after the commit
// reports the conflicts fn recorded and asks for the vault's lineage when fn
// says so (a report or a request no session took is not an error). fn reads
// the node's memory of the vault itself, after the lock, so no memory it acts
// on is older than the lock. An error from fn -- ErrChainRefused included,
// which changes nothing -- rolls the unit back and sends nothing; errDiscard
// does the same and answers no error.
//
// It runs only as a unit of its own: called with a context that carries an
// open unit it is refused (the manager's ErrNotOutermost) before any lock or
// read, so nothing is written and nothing is sent. A caller with rows of its
// own to write in the same transaction writes them inside fn, on the context
// fn is given.
func (s *Versions) inUnit(
	ctx context.Context,
	vaultID ids.VaultID,
	fn func(ctx context.Context, unit vaultUnit, row *vault.Vault) (afterCommit, error),
) error {
	var effects afterCommit

	err := lockedUnit(ctx, s.manager, s.vaults, vaultID, func(ctx context.Context, row *vault.Vault) error {
		var err error

		effects, err = fn(ctx, vaultUnit{Versions: s}, row)

		return err
	})
	if errors.Is(err, errDiscard) {
		return nil
	}

	if err != nil {
		return werr.Wrap(err)
	}

	for _, conflict := range effects.reports {
		s.reporter.ReportConflict(vaultID, conflict)
	}

	if effects.requestLineage {
		s.requester.RequestLineage(vaultID)
	}

	return nil
}

// runChain runs fn as one unit of the vault's chain changes and is the only
// way to reach them: inUnit, with the node's memory of the vault read under
// the lock and handed to fn with the unit's handle, and the conflicts fn's
// outcome recorded reported after the commit.
func (s *Versions) runChain(
	ctx context.Context,
	vaultID ids.VaultID,
	fn func(ctx context.Context, unit vaultUnit, memory vault.Memory) (ChainOutcome, error),
) (ChainOutcome, error) {
	var outcome ChainOutcome

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit vaultUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		outcome, err = fn(ctx, unit, memory)
		if err != nil {
			return afterCommit{}, err
		}

		return afterCommit{reports: outcome.Reports, requestLineage: false}, nil
	})
	if err != nil {
		return ChainOutcome{}, werr.Wrapf(err, "changing the vault chain")
	}

	return outcome, nil
}

// VaultLocker takes a vault's row lock inside the open unit.
type VaultLocker interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
}

// lockedUnit is the transaction every unit of work on a vault runs in: it is
// refused inside an open unit (DoOutermost) before anything runs, takes the
// vault's row lock first and hands the locked row to fn -- nil when the vault
// has no row. An error from fn rolls the unit back. What a unit hands to the
// hub, it hands after this returns.
func lockedUnit(
	ctx context.Context,
	manager ChainManager,
	vaults VaultLocker,
	vaultID ids.VaultID,
	fn func(ctx context.Context, row *vault.Vault) error,
) error {
	err := manager.DoOutermost(ctx, func(ctx context.Context) error {
		row, _, err := vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "locking the vault")
		}

		return fn(ctx, row)
	})
	if err != nil {
		return werr.Wrap(err)
	}

	return nil
}
