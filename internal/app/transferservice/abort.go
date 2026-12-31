package transferservice

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Abort drops the try the hub's abort names, with its key attestation and
// self-tests: only the try stored under the abort's attempt whose account and
// manifest hash are the abort's too. Any other abort -- of an attempt the node holds no try of, or
// one that names the try's attempt with another account or manifest -- is
// silence: it changes nothing, records nothing and opens no unit.
//
// No rule of the node waits for an abort: a try also ends when the next try
// of its account replaces it, whatever its key epoch, and at the end of its
// manifest's window, where the expiry sweep drops it. The unit locks the
// try's vault row first, as every unit that writes a try does, and deletes
// the try only if it still is the one the abort names, so a try that
// replaced it meanwhile stays. Nothing is appended to the audit chain.
func (t *Transfers) Abort(ctx context.Context, abort pairing.CeremonyAbort) error {
	stored, found, err := t.tries.TryByAttempt(ctx, abort.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading the aborted transfer try")
	}

	if !found || stored.AccountID != abort.AccountID || stored.ManifestHash != abort.AccountManifestHash {
		return nil
	}

	err = inVaultUnit(ctx, t.manager, t.vaults, t.versions, stored.VaultID,
		func(ctx context.Context, _ vault.Memory) error {
			_, deleteErr := t.tries.DeleteAborted(ctx, abort.AttemptID, abort.AccountID, abort.AccountManifestHash)
			if deleteErr != nil {
				return werr.Wrapf(deleteErr, "deleting the try")
			}

			return nil
		})
	if err != nil {
		return werr.Wrapf(err, "dropping the aborted transfer try")
	}

	return nil
}
