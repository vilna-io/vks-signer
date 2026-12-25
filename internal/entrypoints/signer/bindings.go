package signer

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// attemptBindings is the adapter behind ProvideAttemptBindings: it hands the
// native executor the reads an adopted attempt runs under, as this signer
// committed them — the account it belongs to, the vault version that
// authorised that account and the sealed share of its epoch — and what
// decides whether it may take part in a session of the vault at all: its own
// seat, the participants removed from the vault and the vault's current
// final version.
//
// It is an adapter of its own rather than a service method because no
// application service owns these rows under these exact shapes: the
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

func (b attemptBindings) Membership(
	ctx context.Context, vaultID ids.VaultID,
) (vault.Membership, bool, error) {
	membership, found, err := b.versions.Membership(ctx, vaultID)
	if err != nil {
		return "", false, werr.Wrapf(err, "reading this signer's seat in the vault an attempt runs in")
	}

	return membership, found, nil
}

func (b attemptBindings) RemovedParticipants(
	ctx context.Context, vaultID ids.VaultID,
) ([]vault.RemovedParticipant, error) {
	removed, err := b.versions.RemovedParticipants(ctx, vaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the participants removed from the vault an attempt runs in")
	}

	return removed, nil
}

func (b attemptBindings) CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error) {
	current, found, err := b.versions.CurrentFinal(ctx, vaultID)
	if err != nil {
		return current, false, werr.Wrapf(err, "reading the current version of the vault an attempt runs in")
	}

	return current, found, nil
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

// tryBindings is the adapter behind ProvideTryBindings: it hands the native
// executor the reads the self-test of a transfer try runs under, the try a
// self-test belongs to and the share the node restored as a seat's new
// holder. The two are rows of two repositories, joined here because no
// application service owns them under these shapes.
type tryBindings struct {
	selfTests *postgres.SelfTestRepo
	tries     *postgres.TransferRepo
}

func (b tryBindings) TryOf(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error) {
	try, found, err := b.selfTests.TryOf(ctx, attemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the transfer try a self-test belongs to")
	}

	return try, found, nil
}

func (b tryBindings) Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error) {
	share, found, err := b.tries.Restored(ctx, accountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the share a transfer try restored")
	}

	return share, found, nil
}
