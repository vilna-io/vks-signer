package backuptest

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// Facts reads a vault's restorability facts from the backup and recovery key
// tables, under whatever role its handle connects as, the way the API
// process reads them for an invitation: the confirmed rounds and the
// recovery key issues each holder still holds.
type Facts struct {
	rounds *postgres.BackupRepo
	keys   *postgres.RecoveryKeyRepo
}

// StoredFacts is Facts over handle.
func StoredFacts(handle postgres.Handle) Facts {
	return Facts{rounds: postgres.NewBackupRepo(handle), keys: postgres.NewRecoveryKeyRepo(handle)}
}

func (f Facts) ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error) {
	return f.rounds.ConfirmedRounds(ctx, vaultID) //nolint:wrapcheck // the repository names its own failure.
}

func (f Facts) HeldIssues(ctx context.Context, vaultID ids.VaultID, self ids.SignerID) (backup.HeldIssues, error) {
	return f.keys.HeldIssues(ctx, vaultID, self) //nolint:wrapcheck // the repository names its own failure.
}
