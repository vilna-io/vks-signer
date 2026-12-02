package account_service

import (
	"context"
	"fmt"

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
		return fmt.Errorf("reading the account projection: %w", err)
	}

	if existing == nil {
		return fmt.Errorf("this signer never admitted account %s: %w",
			foundation.AccountID, errorz.AccountNotFound)
	}

	if existing.Terminated() {
		return fmt.Errorf("account %s is terminal and founds no ceremony: %w",
			foundation.AccountID, errorz.AccountStateInvalid)
	}

	// Built from the stored row's own vault and instants: SameImmutableInput
	// reads the account id, the manifest hash and the manifest bytes, so the
	// candidate is a comparison vehicle, not a second opinion about the row.
	candidate, err := account.New(existing.VaultID, foundation.Manifest, existing.CreatedAt)
	if err != nil {
		return fmt.Errorf("deriving the announced account's chain family: %w", err)
	}

	if !existing.SameImmutableInput(candidate) {
		return fmt.Errorf("the stored account %s disagrees with the manifest announcing it: %w",
			foundation.AccountID, errorz.AccountImmutableMismatch)
	}

	epoch, err := c.epochs.GetByAccountIDAndKeyEpoch(ctx, foundation.AccountID, int64(foundation.Manifest.KeyEpoch))
	if err != nil {
		return fmt.Errorf("reading the account epoch: %w", err)
	}

	if epoch == nil {
		return fmt.Errorf(
			"account %s has no epoch %d: admission writes them together: %w",
			foundation.AccountID, foundation.Manifest.KeyEpoch, errorz.StorageFailure)
	}

	return nil
}
