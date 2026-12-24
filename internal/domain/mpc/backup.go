package mpc

import (
	"errors"

	"github.com/vilna-io/vks-core/artifacts"
)

// BackupLeaves are the leaves of a share backup: the seats of Version, each
// encrypted to the recovery key the set names for it. The seat rule comes from
// Version.
//
// Both values are the caller's own: Version is its current accepted version of
// the vault and KeySet is the set it built itself with artifacts.NewRecoveryKeySet
// from announcements it verified. A backend checks that the set covers exactly
// the version's seats; it cannot tell where either came from.
type BackupLeaves struct {
	Version artifacts.VaultManifest
	KeySet  artifacts.RecoveryKeySet
}

// EncryptShareRequest asks a backend to encrypt this signer's own share to
// the recovery keys of Leaves, bound to Label (artifacts.BackupLabel).
type EncryptShareRequest struct {
	Leaves BackupLeaves
	Label  string
}

// EncryptedShare is one encrypted copy of a share, as a share backup carries
// it. None of it is secret.
type EncryptedShare struct {
	// OwnPublicShare is the public part of the encrypted share: a 33-byte
	// SEC1 compressed secp256k1 point.
	OwnPublicShare []byte
	// PublicShare is the backend's opaque public key blob of the share,
	// with the private scalar detached.
	PublicShare []byte
	// Ciphertext is the backend's opaque publicly verifiable encryption of
	// the private scalar to the leaves.
	Ciphertext []byte
}

// VerifyShareRequest asks a backend to check another holder's encrypted copy:
// that PublicShare carries OwnPublicShare and belongs to the account whose
// key is AccountPublicKey, and that Ciphertext encrypts the scalar behind
// OwnPublicShare to Leaves under Label.
type VerifyShareRequest struct {
	Leaves         BackupLeaves
	Label          string
	OwnPublicShare []byte
	PublicShare    []byte
	// AccountPublicKey is the account's key as an uncompressed SEC1 point,
	// the encoding account certificates carry.
	AccountPublicKey []byte
	Ciphertext       []byte
}

// ErrShareRefused marks a share backup whose values the library refused: a
// ciphertext, public blob or recovery key it could not use, or a copy whose
// parts do not belong together. It is a verdict about the values a call was
// given. A cancelled context, the wait for the library and every failure of
// this signer's own storage or custody are not.
var ErrShareRefused = errors.New("mpc: the library refused a share backup's values")
