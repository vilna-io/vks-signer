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

// CheckTransferManifest admits the account manifest of a transfer: a later
// key epoch of an existing account under the node's target version. It is
// CheckAccountManifest's rule turned around on the epoch: epoch zero is a key
// generation, which never comes through this door, and an epoch above zero is
// what a transfer names. The target is the version the node itself stores
// under the manifest's hash, re-hashed here for the reason CheckAccountManifest
// re-hashes the accepted one.
func CheckTransferManifest(
	manifest artifacts.AccountManifest, target artifacts.VaultManifest, now time.Time,
) error {
	err := manifest.Validate()
	if err != nil {
		return werr.Wrap(errors.Join(ErrManifestMismatch, err))
	}

	if manifest.VaultHash != target.Hash() {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s names another vault version than the transfer's target",
			manifest.AccountID,
		)
	}

	return checkTransferEpochAndWindow(manifest, now)
}

// CheckTransferManifestShape makes every check of CheckTransferManifest but
// the comparison with the target, for a manifest whose version the node does
// not store yet: what it can judge without the target is judged now, and the
// comparison runs once the version is found.
func CheckTransferManifestShape(manifest artifacts.AccountManifest, now time.Time) error {
	err := manifest.Validate()
	if err != nil {
		return werr.Wrap(errors.Join(ErrManifestMismatch, err))
	}

	return checkTransferEpochAndWindow(manifest, now)
}

// The bounds of a transfer manifest's window. A try, the answers it gave,
// a share it restored and the account's place under the account limit all
// live until the manifest's deadline, which the hub chooses, so the node
// bounds how far ahead the hub can place it. They are the bounds the node
// holds a later vault version to (artifacts.RevisionMaxWindowMs and
// artifacts.RevisionMaxFutureSkewMs), applied to a different artifact.
const (
	// TransferMaxWindowMs is the longest window a transfer manifest may
	// declare, ExpiresAtUnixMs - CreatedAtUnixMs: 30 days.
	TransferMaxWindowMs int64 = 30 * 24 * 60 * 60 * 1000
	// TransferMaxFutureSkewMs is how far ahead of the node's clock a
	// transfer manifest's CreatedAtUnixMs may lie: 5 minutes.
	TransferMaxFutureSkewMs int64 = 5 * 60 * 1000
)

// checkTransferEpochAndWindow refuses a transfer manifest at key epoch zero
// or above MaxInt64, the bound every column that stores a key epoch holds
// and Validate does not; one whose window is longer than
// TransferMaxWindowMs or that was created more than TransferMaxFutureSkewMs
// ahead of now, which also keeps every deadline it admits within what a
// stored timestamp holds; and one whose window has elapsed at now.
func checkTransferEpochAndWindow(manifest artifacts.AccountManifest, now time.Time) error {
	if manifest.KeyEpoch == 0 {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s names key epoch zero, which is a key generation and not a transfer",
			manifest.AccountID,
		)
	}

	if manifest.KeyEpoch > math.MaxInt64 {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s names a key epoch this signer cannot store",
			manifest.AccountID,
		)
	}

	// Validate guarantees ExpiresAtUnixMs > CreatedAtUnixMs; a difference
	// too large for an int64 wraps to a negative one and is refused like any
	// other window longer than the bound.
	window := manifest.ExpiresAtUnixMs - manifest.CreatedAtUnixMs
	if window <= 0 || window > TransferMaxWindowMs {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s declares a window longer than %d ms",
			manifest.AccountID,
			TransferMaxWindowMs,
		)
	}

	if manifest.CreatedAtUnixMs > now.UnixMilli()+TransferMaxFutureSkewMs {
		return werr.Wrapf(
			ErrManifestMismatch,
			"account %s was created more than %d ms ahead of this signer's clock",
			manifest.AccountID,
			TransferMaxFutureSkewMs,
		)
	}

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
