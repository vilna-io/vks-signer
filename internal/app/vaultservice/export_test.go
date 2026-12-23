package vaultservice

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The chain changes are called only from inside this package's callers in
// the signer process; the tests reach them through these.

func MakeFinal(ctx context.Context, s *Versions, m vault.Memory, entry artifacts.LineageEntry) error {
	return s.makeFinal(ctx, m, entry)
}

func Withdraw(ctx context.Context, s *Versions, m vault.Memory, vaultHash string, cause vault.WithdrawalCause) error {
	return s.withdraw(ctx, m, vaultHash, cause)
}

func RecordConflict(ctx context.Context, s *Versions, m vault.Memory, conflicting artifacts.LineageEntry) error {
	return s.recordConflict(ctx, m, conflicting)
}

func ApplyMemberLineage(ctx context.Context, s *Versions, m vault.Memory, entries []artifacts.LineageEntry) error {
	return s.applyMemberLineage(ctx, m, entries)
}
