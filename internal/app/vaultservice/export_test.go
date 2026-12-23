package vaultservice

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The chain changes are reached only through their unit inside this
// package's callers in the signer process; the tests reach both through
// these.

// ChainUnit is the handle a unit of chain changes hands its function.
type ChainUnit = chainUnit

func RunChain(
	ctx context.Context,
	s *Versions,
	vaultID ids.VaultID,
	fn func(ctx context.Context, unit ChainUnit, m vault.Memory) (ChainOutcome, error),
) (ChainOutcome, error) {
	return s.runChain(ctx, vaultID, fn)
}

func MakeFinal(ctx context.Context, u ChainUnit, m vault.Memory, entry artifacts.LineageEntry) (ChainOutcome, error) {
	return u.makeFinal(ctx, m, entry)
}

func Withdraw(
	ctx context.Context, u ChainUnit, m vault.Memory, vaultHash string, cause vault.WithdrawalCause,
) (ChainOutcome, error) {
	return u.withdraw(ctx, m, vaultHash, cause)
}

func RecordConflict(
	ctx context.Context, u ChainUnit, m vault.Memory, conflicting artifacts.LineageEntry,
) (ChainOutcome, error) {
	return u.recordConflict(ctx, m, conflicting)
}

func ApplyMemberLineage(
	ctx context.Context, u ChainUnit, m vault.Memory, entries []artifacts.LineageEntry,
) (ChainOutcome, error) {
	return u.applyMemberLineage(ctx, m, entries)
}
