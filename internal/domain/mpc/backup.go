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

// DecryptPartRequest asks a backend to decrypt one issuer's part of a share
// backup: the leaf of Leaf in the first row of Ciphertext, with the issuer's
// own recovery key.
//
// Every value is the issuer's own: Version is the version the stored copy
// names, whose seats make the copy's access tree; Leaf is the issuer's own
// seat in it; Ciphertext is the copy's ciphertext, which the issuer verified
// before it stored the copy; Label is the backup label the issuer derived
// itself (artifacts.BackupLabel).
type DecryptPartRequest struct {
	Version    artifacts.VaultManifest
	Leaf       string
	Ciphertext []byte
	Label      string
}

// RestoreShareRequest asks a backend to rebuild a lost share from the
// issuers' decryption parts of one share backup and to frame it for
// TargetVersion.
//
// The caller must have verified the copy (VerifyShareRequest) with the same
// Ciphertext, Label and OwnPublicShare first: the aggregation does not check
// the ciphertext.
type RestoreShareRequest struct {
	// CopyVersion is the version the copy was encrypted under: its seats make
	// the copy's access tree.
	CopyVersion artifacts.VaultManifest
	// TargetVersion is the version the restored material is framed for. Its
	// seat rule must be CopyVersion's.
	TargetVersion artifacts.VaultManifest
	// Leaves are the issuers' seats, one per part and in the order of the
	// parts.
	Leaves     []string
	Ciphertext []byte
	Label      string
	// PublicShare is the copy's opaque public key blob.
	PublicShare []byte
	// OwnPublicShare is the public share the restored share must have: the
	// account certificate's record for the seat, or the copy's own where the
	// certificate records none.
	OwnPublicShare []byte
	// AccountPublicKey is the account's key as an uncompressed SEC1 point,
	// from the account certificate the restore starts from.
	AccountPublicKey []byte
}

var (
	// ErrPartsRefused marks decryption parts that do not restore the share:
	// a set of issuers the copy's access tree does not accept, a part that is
	// not the decryption of its leaf, or a restored scalar that does not
	// belong to the expected public share. It is a verdict about the parts
	// and the copy a call was given.
	ErrPartsRefused = errors.New("mpc: the restore parts do not restore the share")

	// ErrRestoredShareMismatch marks a restored share that is not the
	// account's: its account key or its public share differs from the one
	// the caller expects.
	ErrRestoredShareMismatch = errors.New("mpc: the restored share is not the account's")
)
