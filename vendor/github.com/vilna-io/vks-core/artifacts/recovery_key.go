package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// RecoveryKeyVersion is the only RecoveryKey.Version this package produces
// and accepts.
const RecoveryKeyVersion uint64 = 1

// Bounds of a RecoveryKey.
const (
	// MaxRecoveryPublicKeyBytes is the longest recovery public key a
	// RecoveryKey may carry. The key is opaque here: only its length is
	// checked.
	MaxRecoveryPublicKeyBytes = 1024
	// MaxHeldRecoveryIssues is the most recovery keys one signer may hold
	// at once in one vault.
	MaxHeldRecoveryIssues = 64
)

// RecoveryKey is a seat holder's signed publication of the public key under
// which encrypted backups of its shares are made for it in one vault.
//
// A signer numbers its recovery keys in the vault: Issue is the number of
// the key announced, starting at 1, and HeldIssues lists every issue whose
// private key the signer still holds, so backups made to an older key stay
// decryptable while it is held. The announcement is always of the newest
// key: Issue is the largest held issue.
//
// The public key is opaque to this package. It is not parsed, only bounded
// in length; whoever encrypts to it checks its form.
type RecoveryKey struct {
	Version  uint64
	VaultID  uuid.UUID
	SignerID uuid.UUID
	// Issue is the number of the announced key, at least 1.
	Issue uint64
	// PublicKey is the opaque recovery public key, 1 to
	// MaxRecoveryPublicKeyBytes bytes.
	PublicKey []byte
	// HeldIssues lists the issues the signer still holds, strictly
	// ascending, 1 to MaxHeldRecoveryIssues entries, the last equal to
	// Issue.
	HeldIssues        []uint64
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewRecoveryKey builds and signs a RecoveryKey from the values key carries.
// Version and IdentitySignature are always the constructor's own. It refuses
// with ErrInvalid, before signing, every value Verify refuses.
func NewRecoveryKey(priv identity.PrivateKey, key RecoveryKey) (*RecoveryKey, error) {
	err := key.validateFields()
	if err != nil {
		return nil, err
	}

	key.Version = RecoveryKeyVersion
	key.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainRecoveryKey, key.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing recovery key: %w", ErrInvalid, err)
	}

	key.IdentitySignature = sig

	return &key, nil
}

// Canonical returns k's canonical encoding without IdentitySignature, which
// stands over these bytes: Version, VaultID, SignerID, Issue, PublicKey,
// HeldIssues in their order, CreatedAtUnixMs.
func (k *RecoveryKey) Canonical() []byte {
	return canonical.New().
		Uint64(k.Version).
		Bytes(k.VaultID[:]).
		Bytes(k.SignerID[:]).
		Uint64(k.Issue).
		Bytes(k.PublicKey).
		Repeated(len(k.HeldIssues), func(i int, sub *canonical.Encoder) { sub.Uint64(k.HeldIssues[i]) }).
		Int64(k.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// vault id and signer id; the issue and the held issues as RecoveryKey
// describes them; the length of the public key; and that k.IdentitySignature
// stands over k.Canonical() under pub (ErrSignatureInvalid). Shape and
// content failures, and a nil k, wrap ErrInvalid.
//
// Verify does not establish that pub belongs to the signer: a caller
// compares it with the fingerprint the vault version records for SignerID
// first, as NewRecoveryKeySet does.
func (k *RecoveryKey) Verify(pub identity.PublicKey) error {
	if k == nil {
		return fmt.Errorf("%w: no recovery key", ErrInvalid)
	}

	if k.Version != RecoveryKeyVersion {
		return fmt.Errorf("%w: recovery key version %d, want %d", ErrUnsupported, k.Version, RecoveryKeyVersion)
	}

	err := k.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainRecoveryKey, k.Canonical(), k.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying recovery key: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields applies every rule of Verify except the layout and the
// signature.
func (k *RecoveryKey) validateFields() error {
	if k.VaultID == uuid.Nil {
		return fmt.Errorf("%w: recovery key vault_id is required", ErrInvalid)
	}

	if k.SignerID == uuid.Nil {
		return fmt.Errorf("%w: recovery key signer_id is required", ErrInvalid)
	}

	if len(k.PublicKey) == 0 || len(k.PublicKey) > MaxRecoveryPublicKeyBytes {
		return fmt.Errorf("%w: recovery public key has %d bytes, want 1 to %d",
			ErrInvalid, len(k.PublicKey), MaxRecoveryPublicKeyBytes)
	}

	return validateHeldIssues(k.Issue, k.HeldIssues)
}

// validateHeldIssues checks that held has 1 to MaxHeldRecoveryIssues
// entries, starts at 1 or later, is strictly ascending and ends in issue.
// Together these make issue at least 1 and the newest held key.
func validateHeldIssues(issue uint64, held []uint64) error {
	if len(held) == 0 || len(held) > MaxHeldRecoveryIssues {
		return fmt.Errorf("%w: a recovery key lists %d held issues, want 1 to %d",
			ErrInvalid, len(held), MaxHeldRecoveryIssues)
	}

	if held[0] == 0 {
		return fmt.Errorf("%w: recovery key issues start at 1", ErrInvalid)
	}

	for i := 1; i < len(held); i++ {
		if held[i] <= held[i-1] {
			return fmt.Errorf("%w: held issues are not strictly ascending at %d", ErrInvalid, i)
		}
	}

	if held[len(held)-1] != issue {
		return fmt.Errorf("%w: recovery key issue %d is not the newest held issue %d",
			ErrInvalid, issue, held[len(held)-1])
	}

	return nil
}
