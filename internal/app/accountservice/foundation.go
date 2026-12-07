package accountservice

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// This file is one concern of the ceremony half: the immutable account
// identity a ceremony runs under, and the check that what the Hub announced is
// what this signer already admitted.

// Foundation is the immutable account identity a ceremony runs under: the
// manifest this signer already admitted, which names the account, the vault it
// lives in, the protocol its key speaks and the key epoch itself.
type Foundation struct {
	AccountID ids.AccountID
	Manifest  artifacts.AccountManifest
}

// verifyFoundation settles the immutable identity a ceremony runs under
// against what this signer already holds.
//
// The account and its first epoch were written together by the admission, in
// one transaction — so an account whose epoch is missing is storage drift
// rather than a state to repair here, and it is answered as one.
func (c *Ceremonies) verifyFoundation(ctx context.Context, foundation Foundation) error {
	existing, err := c.accounts.GetByAccountID(ctx, foundation.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account projection")
	}

	if existing == nil {
		return werr.Wrapf(errorz.AccountNotFound, "this signer never admitted account %s", foundation.AccountID)
	}

	if existing.Terminated() {
		return werr.Wrapf(
			errorz.AccountStateInvalid,
			"account %s is terminal and founds no ceremony",
			foundation.AccountID,
		)
	}

	// Built from the stored row's own vault and instants: SameImmutableInput
	// reads the account id, the manifest hash and the manifest bytes, so the
	// candidate is a comparison vehicle, not a second opinion about the row.
	candidate, err := account.NewAccount(existing.VaultID, foundation.Manifest, existing.CreatedAt)
	if err != nil {
		return werr.Wrapf(err, "deriving the announced account's chain family")
	}

	if !existing.SameImmutableInput(candidate) {
		return werr.Wrapf(
			errorz.AccountImmutableMismatch,
			"the stored account %s disagrees with the manifest announcing it",
			foundation.AccountID,
		)
	}

	epoch, err := c.epochs.GetByAccountIDAndKeyEpoch(ctx, foundation.AccountID, int64(foundation.Manifest.KeyEpoch))
	if err != nil {
		return werr.Wrapf(err, "reading the account epoch")
	}

	if epoch == nil {
		return werr.Wrapf(
			errorz.StorageFailure,
			"account %s has no epoch %d: admission writes them together",
			foundation.AccountID,
			foundation.Manifest.KeyEpoch,
		)
	}

	return nil
}
