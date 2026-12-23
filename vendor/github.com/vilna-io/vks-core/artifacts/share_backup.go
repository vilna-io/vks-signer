package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/secp256k1"
)

// ShareBackupVersion is the only ShareBackup.Version this package produces
// and accepts.
const ShareBackupVersion uint64 = 1

// Bounds of the opaque parts of a ShareBackup.
const (
	// MaxBackupCiphertextBytes is the longest ciphertext a ShareBackup may
	// carry. A backup of a vault with five seats measures under 90,000
	// bytes, so the bound leaves about three times that.
	MaxBackupCiphertextBytes = 262144
	// MaxBackupPublicShareBytes is the longest share public part a
	// ShareBackup may carry; measured parts are 271 to 532 bytes.
	MaxBackupPublicShareBytes = 4096
)

// ownPublicShareBytes is the length of a SEC1 compressed secp256k1 point.
const ownPublicShareBytes = 33

// BackupLabel is the label a share backup's ciphertext is bound to: the
// vault, the account, the seat whose share is backed up, the vault version
// and the recovery key set the ciphertext is encrypted to. It is
// domain-separated SHA-256 under canonical.DomainShareBackupLabel over the
// canonical encoding of, in this order, Bytes vaultID, Bytes accountID,
// String seat, String vaultHash and String keySetHash, formatted as
// sha256:<lowercase hex>. Anyone holding the same five values computes the
// same label byte for byte, and a ciphertext made under one label does not
// open under another.
//
// It refuses, with ErrInvalid, a nil vault or account id, a seat that is
// not a valid seat name and a vault or key set hash that is not a
// well-formed hash.
//
// It works on whatever vault hash and key set hash it is given. A holder
// encrypts its share only under the label of its own current accepted
// version of the vault and only to a key set it built itself with
// NewRecoveryKeySet from announcements it verified, never a version or key
// set received with the request: otherwise whoever sends the request
// chooses who can decrypt the backup.
func BackupLabel(vaultID, accountID uuid.UUID, seat, vaultHash, keySetHash string) (string, error) {
	err := validateBackupContext(vaultID, accountID, seat, vaultHash, keySetHash)
	if err != nil {
		return "", err
	}

	return canonical.HashString(canonical.DomainShareBackupLabel, canonical.New().
		Bytes(vaultID[:]).
		Bytes(accountID[:]).
		String(seat).
		String(vaultHash).
		String(keySetHash).
		Finish()), nil
}

// validateBackupContext checks the five values a backup label covers.
func validateBackupContext(vaultID, accountID uuid.UUID, seat, vaultHash, keySetHash string) error {
	if vaultID == uuid.Nil {
		return fmt.Errorf("%w: share backup vault_id is required", ErrInvalid)
	}

	if accountID == uuid.Nil {
		return fmt.Errorf("%w: share backup account_id is required", ErrInvalid)
	}

	err := ValidateSeat(seat)
	if err != nil {
		return err
	}

	if !validCanonicalHash(vaultHash) {
		return fmt.Errorf("%w: share backup vault_hash is not a well-formed hash", ErrInvalid)
	}

	if !validCanonicalHash(keySetHash) {
		return fmt.Errorf("%w: share backup key_set_hash is not a well-formed hash", ErrInvalid)
	}

	return nil
}

// ShareBackup is a seat holder's signed, encrypted copy of its share of one
// account's key, made in one backup round. The ciphertext is encrypted to
// the recovery key set KeySetHash names, under the label BackupLabel derives
// from the backup's vault, account, seat, vault version and key set, so that
// only an authorized set of that version's holders can open it, and only
// for this context.
//
// PublicShare and Ciphertext are opaque to this package: they are not
// parsed, only bounded in length. That PublicShare carries the holder's own
// public share and that the ciphertext is well formed for the key set and
// the label are checked by whoever verifies or decrypts the backup with the
// encryption scheme.
type ShareBackup struct {
	Version   uint64
	VaultID   uuid.UUID
	AccountID uuid.UUID
	// Seat is the seat whose share is backed up, the one SignerID holds.
	Seat     string
	SignerID uuid.UUID
	// VaultHash is the hash of the vault version the backup was made for.
	VaultHash string
	// KeySetHash is the hash of the recovery key set the ciphertext is
	// encrypted to.
	KeySetHash string
	// RoundID names the backup round the copy belongs to.
	RoundID uuid.UUID
	// OwnPublicShare is the public part of the backed-up share: a 33-byte
	// SEC1 compressed secp256k1 point.
	OwnPublicShare []byte
	// PublicShare is the opaque public part of the encrypted share, 1 to
	// MaxBackupPublicShareBytes bytes.
	PublicShare []byte
	// Ciphertext is the opaque encrypted share, 1 to
	// MaxBackupCiphertextBytes bytes.
	Ciphertext        []byte
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewShareBackup builds and signs a ShareBackup from the values b carries.
// Version and IdentitySignature are always the constructor's own. It
// refuses with ErrInvalid, before signing, every value Verify refuses.
//
// It signs whatever vault hash and key set hash b names. The caller names
// only its own current accepted version of the vault and a key set it built
// itself with NewRecoveryKeySet from announcements it verified, never a
// version or key set received with the request, and made the ciphertext to
// that set under BackupLabel of those values: otherwise whoever sends the
// request chooses who can decrypt the backup.
func NewShareBackup(priv identity.PrivateKey, b ShareBackup) (*ShareBackup, error) {
	err := b.validateFields()
	if err != nil {
		return nil, err
	}

	b.Version = ShareBackupVersion
	b.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainShareBackup, b.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing share backup: %w", ErrInvalid, err)
	}

	b.IdentitySignature = sig

	return &b, nil
}

// Canonical returns b's canonical encoding without IdentitySignature, which
// stands over these bytes. The fields are encoded in declaration order. It
// must not be called on a nil b.
func (b *ShareBackup) Canonical() []byte {
	return canonical.New().
		Uint64(b.Version).
		Bytes(b.VaultID[:]).
		Bytes(b.AccountID[:]).
		String(b.Seat).
		Bytes(b.SignerID[:]).
		String(b.VaultHash).
		String(b.KeySetHash).
		Bytes(b.RoundID[:]).
		Bytes(b.OwnPublicShare).
		Bytes(b.PublicShare).
		Bytes(b.Ciphertext).
		Int64(b.CreatedAtUnixMs).
		Finish()
}

// Hash names the backup: domain-separated SHA-256 over Canonical under
// canonical.DomainShareBackupHash, formatted as sha256:<lowercase hex>. The
// domain is not the signing domain, so the hash is never the digest the
// signature stands over. The signature is not covered. It must not be
// called on a nil b.
func (b *ShareBackup) Hash() string {
	return canonical.HashString(canonical.DomainShareBackupHash, b.Canonical())
}

// Label returns BackupLabel of b's vault, account, seat, vault hash and key
// set hash: the label b's ciphertext must have been made under.
func (b *ShareBackup) Label() (string, error) {
	if b == nil {
		return "", fmt.Errorf("%w: no share backup", ErrInvalid)
	}

	return BackupLabel(b.VaultID, b.AccountID, b.Seat, b.VaultHash, b.KeySetHash)
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// signer id and round id; a non-nil vault id and account id, a valid seat
// name and well-formed vault and key set hashes, in that order (the values
// BackupLabel takes); that the own public share is a compressed point on secp256k1; the
// lengths of the public share and the ciphertext; and that
// b.IdentitySignature stands over b.Canonical() under pub
// (ErrSignatureInvalid). Shape and content failures, and a nil b, wrap
// ErrInvalid.
//
// Verify does not establish that pub belongs to the signer, nor that the
// signer holds the seat: CheckBackupForRound does both against a vault
// version.
func (b *ShareBackup) Verify(pub identity.PublicKey) error {
	if b == nil {
		return fmt.Errorf("%w: no share backup", ErrInvalid)
	}

	if b.Version != ShareBackupVersion {
		return fmt.Errorf("%w: share backup version %d, want %d", ErrUnsupported, b.Version, ShareBackupVersion)
	}

	err := b.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainShareBackup, b.Canonical(), b.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying share backup: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields applies every rule of Verify except the layout and the
// signature.
func (b *ShareBackup) validateFields() error {
	if b.SignerID == uuid.Nil {
		return fmt.Errorf("%w: share backup signer_id is required", ErrInvalid)
	}

	if b.RoundID == uuid.Nil {
		return fmt.Errorf("%w: share backup round_id is required", ErrInvalid)
	}

	err := validateBackupContext(b.VaultID, b.AccountID, b.Seat, b.VaultHash, b.KeySetHash)
	if err != nil {
		return err
	}

	err = secp256k1.ValidateCompressedPoint(b.OwnPublicShare)
	if err != nil {
		return fmt.Errorf("%w: share backup own public share: %w", ErrInvalid, err)
	}

	if len(b.PublicShare) == 0 || len(b.PublicShare) > MaxBackupPublicShareBytes {
		return fmt.Errorf("%w: share backup public share has %d bytes, want 1 to %d",
			ErrInvalid, len(b.PublicShare), MaxBackupPublicShareBytes)
	}

	if len(b.Ciphertext) == 0 || len(b.Ciphertext) > MaxBackupCiphertextBytes {
		return fmt.Errorf("%w: share backup ciphertext has %d bytes, want 1 to %d",
			ErrInvalid, len(b.Ciphertext), MaxBackupCiphertextBytes)
	}

	return nil
}
