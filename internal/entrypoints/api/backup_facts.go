package api

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// backupFactReads answers the invitation reads' restorability facts from the
// two repositories that hold their halves: the confirmed rounds from the
// backup tables, the held recovery key issues from the recovery key tables.
// Both read only the columns the API role is granted.
type backupFactReads struct {
	rounds interface {
		ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error)
	}
	keys interface {
		HeldIssues(ctx context.Context, vaultID ids.VaultID, self ids.SignerID) (backup.HeldIssues, error)
	}
}

func (r backupFactReads) ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error) {
	return r.rounds.ConfirmedRounds(ctx, vaultID) //nolint:wrapcheck // the repository names its own failure.
}

func (r backupFactReads) HeldIssues(
	ctx context.Context, vaultID ids.VaultID, self ids.SignerID,
) (backup.HeldIssues, error) {
	return r.keys.HeldIssues(ctx, vaultID, self) //nolint:wrapcheck // the repository names its own failure.
}
