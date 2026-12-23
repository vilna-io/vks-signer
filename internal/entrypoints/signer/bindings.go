package signer

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// attemptBindings is the adapter behind ProvideAttemptBindings: it hands the
// native executor the three reads an adopted attempt runs under, as this
// signer committed them — the account it belongs to, the vault version that
// authorised that account, and the sealed share of its epoch.
//
// It is an adapter of its own rather than a service method because no
// application service owns all three rows under these exact shapes: the
// account and the material are the ceremony service's tables, the vault is
// the vault service's, and what the executor needs is the reads themselves,
// not the transactions they came from.
type attemptBindings struct {
	accounts  *postgres.AccountRepo
	versions  *postgres.VaultVersionRepo
	materials *postgres.MaterialRepo
}

func (b attemptBindings) Account(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	stored, found, err := b.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account an attempt is bound to")
	}

	return stored, found, nil
}

func (b attemptBindings) VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error) {
	version, found, err := b.versions.VersionByHash(ctx, vaultHash)
	if err != nil {
		return version, false, werr.Wrapf(err, "reading the vault version that authorised an attempt's account")
	}

	return version, found, nil
}

func (b attemptBindings) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	stored, found, err := b.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the sealed share an attempt reuses")
	}

	return stored, found, nil
}
