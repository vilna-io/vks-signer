package artifact

import (
	"errors"
	"math"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
)

// CheckAccountManifest requires the signer's previously accepted vault and an
// open account window. Vault acceptance authorizes account admission; there is
// no second manager decision or acceptance artifact for the account.
//
// Compare against the stored vault, not a manifest supplied with the announcement.
// Core validates window structure; the caller supplies wall-clock time for expiry.
func CheckAccountManifest(
	manifest artifacts.AccountManifest, accepted artifacts.VaultManifest, now time.Time,
) error {
	err := manifest.Validate()
	if err != nil {
		return werr.Wrap(errors.Join(ErrManifestMismatch, err))
	}

	// The accepted manifest is re-hashed rather than compared against a stored
	// hash string: this function is given the manifest, so the hash it derives
	// is a function of the bytes in hand and cannot be a column that drifted
	// away from them.
	vaultHash := accepted.Hash()
	if manifest.VaultHash != vaultHash {
		// Neither hash is printed. Both are public, but an error message is a
		// channel out of this process and the account id is what an operator
		// acts on; the hashes are in the artifacts themselves.
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s names a vault this signer has not accepted",
			manifest.AccountID,
		)
	}

	// A key epoch above zero names a later key of an existing account, which
	// this signer never generates, for an account it holds and for one it
	// does not alike. It is refused here, before admission reads or writes
	// anything, and the admission transaction refuses it again for every
	// other door.
	if manifest.KeyEpoch > 0 {
		return werr.Wrapf(
			errors.Join(ErrManifestMismatch, ErrKeyEpochUnsupported),
			"account %s names key epoch %d; this signer generates keys only at epoch zero",
			manifest.AccountID,
			manifest.KeyEpoch,
		)
	}

	// The key epoch is an untrusted uint64 on the wire and a signed int64 in
	// every column that stores it, and AccountManifest.Validate bounds neither
	// (it checks the version, the id, the vault hash, the format/suite pair,
	// the protocol block and the window). Without this the cast further down
	// would wrap a hostile epoch into a negative one, and the refusal would
	// arrive as a CHECK constraint the Hub redelivers forever instead of the
	// terminal answer a permanent input defect earns. The refusal above
	// covers every epoch this bound does; the bound stays so that no epoch
	// this function admits can wrap, whatever epochs are admitted.
	if manifest.KeyEpoch > math.MaxInt64 {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s names a key epoch this signer cannot store",
			manifest.AccountID,
		)
	}

	// Strictly after, matching vks-core's own structural rule: a manifest whose
	// window ends at this instant has no time left in it.
	if now.UnixMilli() >= manifest.ExpiresAtUnixMs {
		return werr.Wrapf(
			ErrManifestExpired,
			"account %s expired at %d and it is now %d",
			manifest.AccountID,
			manifest.ExpiresAtUnixMs,
			now.UnixMilli(),
		)
	}

	return nil
}
