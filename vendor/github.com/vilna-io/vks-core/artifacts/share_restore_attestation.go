package artifacts

import (
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/secp256k1"
)

// RestoreAttestationRefusal is why a new seat holder could not restore its
// share.
type RestoreAttestationRefusal string

const (
	// RestoreAttestationPartsInconsistent: the parts received do not pass
	// RestoreContext.CheckParts, or do not decrypt the backup.
	RestoreAttestationPartsInconsistent RestoreAttestationRefusal = "parts_inconsistent"
	// RestoreAttestationBackupInvalid: the backup being restored does not
	// verify, or is not the one the restore names.
	RestoreAttestationBackupInvalid RestoreAttestationRefusal = "backup_invalid"
	// RestoreAttestationCertificateInvalid: the account certificate the
	// restore starts from does not verify, or the restored share is not the
	// one it records for the seat.
	RestoreAttestationCertificateInvalid RestoreAttestationRefusal = "certificate_invalid"
)

// restoreAttestationRefusals lists every RestoreAttestationRefusal.
func restoreAttestationRefusals() []RestoreAttestationRefusal {
	return []RestoreAttestationRefusal{
		RestoreAttestationPartsInconsistent,
		RestoreAttestationBackupInvalid,
		RestoreAttestationCertificateInvalid,
	}
}

// ShareRestoreAttestation is a new seat holder's signed statement about one
// restore of its seat's share: either that the share is restored, with the
// restored share's public part, or why it is not.
//
// Before attesting a restored share, the new holder checks the copy it is
// about to restore with CheckBackupForRound and the base certificate,
// passing the vault version the copy names, taken from its own verified
// lineage and never one handed over with the bundle, and the key set hash
// the copy names. It did not build that key set, so the check shows only
// that the copy was made for that version by that seat's holder at the
// time. A check with its own, later version cannot pass, since the seat's
// holder changed. After decrypting, it compares the restored share's public
// part with the one the base certificate records for the seat (layout 2) or
// with the copy's own public share (layout 1).
type ShareRestoreAttestation struct {
	Version             uint64
	VaultID             uuid.UUID
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	Seat                string
	AttemptID           uuid.UUID
	BackupHash          string
	// SignerID is the new holder.
	SignerID uuid.UUID
	// Refusal is empty when the share is restored.
	Refusal RestoreAttestationRefusal
	// OwnPublicShare is the restored share's public part, a 33-byte SEC1
	// compressed secp256k1 point, when the share is restored; empty on a
	// refusal.
	OwnPublicShare    []byte
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewShareRestoreAttestation builds and signs a ShareRestoreAttestation
// from the values a carries. Version and IdentitySignature are always the
// constructor's own. It refuses with ErrInvalid, before signing, every
// value Verify refuses.
func NewShareRestoreAttestation(priv identity.PrivateKey, a ShareRestoreAttestation,
) (*ShareRestoreAttestation, error) {
	err := a.validateFields()
	if err != nil {
		return nil, err
	}

	a.Version = ShareRestoreAttestationVersion
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainShareRestoreAttestation, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing restore attestation: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's canonical encoding without IdentitySignature, which
// stands over these bytes. The fields are encoded in declaration order:
// Uint64 Version, Bytes VaultID, Bytes AccountID, String
// AccountManifestHash, Uint64 KeyEpoch, String Seat, Bytes AttemptID,
// String BackupHash, Bytes SignerID, String Refusal, Bytes OwnPublicShare,
// Int64 CreatedAtUnixMs.
func (a *ShareRestoreAttestation) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.VaultID[:]).
		Bytes(a.AccountID[:]).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		String(a.Seat).
		Bytes(a.AttemptID[:]).
		String(a.BackupHash).
		Bytes(a.SignerID[:]).
		String(string(a.Refusal)).
		Bytes(a.OwnPublicShare).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// vault, account, attempt and signer id; a key epoch of at least 1, since a
// restore continues a certificate and an account's first certificate is at
// epoch 0; well-formed account manifest and backup hashes; a valid seat name; a Refusal that is empty or one of the
// three codes; that an empty Refusal comes with an own public share that is
// a compressed point on secp256k1 and a refusal with no share; and that
// a.IdentitySignature stands over a.Canonical() under pub
// (ErrSignatureInvalid). Shape and content failures, and a nil a, wrap
// ErrInvalid.
//
// Verify does not establish that pub is the new holder's key, that the
// signer holds the seat, or that the share is the one the account's
// certificate records: the caller compares pub with the fingerprint its
// vault version records for SignerID, and the share with its certificate.
func (a *ShareRestoreAttestation) Verify(pub identity.PublicKey) error {
	if a == nil {
		return fmt.Errorf("%w: no restore attestation", ErrInvalid)
	}

	if a.Version != ShareRestoreAttestationVersion {
		return fmt.Errorf("%w: restore attestation version %d, want %d",
			ErrUnsupported, a.Version, ShareRestoreAttestationVersion)
	}

	err := a.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainShareRestoreAttestation, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying restore attestation: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields applies every rule of Verify except the layout and the
// signature.
func (a *ShareRestoreAttestation) validateFields() error {
	switch {
	case a.VaultID == uuid.Nil:
		return fmt.Errorf("%w: restore attestation vault_id is required", ErrInvalid)
	case a.AccountID == uuid.Nil:
		return fmt.Errorf("%w: restore attestation account_id is required", ErrInvalid)
	case a.AttemptID == uuid.Nil:
		return fmt.Errorf("%w: restore attestation attempt_id is required", ErrInvalid)
	case a.SignerID == uuid.Nil:
		return fmt.Errorf("%w: restore attestation signer_id is required", ErrInvalid)
	case a.KeyEpoch == 0:
		return fmt.Errorf("%w: restore attestation key_epoch 0 is the epoch of an account's first certificate",
			ErrInvalid)
	case !validCanonicalHash(a.AccountManifestHash):
		return fmt.Errorf("%w: restore attestation account_manifest_hash is not a well-formed hash", ErrInvalid)
	case !validCanonicalHash(a.BackupHash):
		return fmt.Errorf("%w: restore attestation backup_hash is not a well-formed hash", ErrInvalid)
	}

	err := ValidateSeat(a.Seat)
	if err != nil {
		return err
	}

	return a.checkOutcome()
}

// checkOutcome checks the refusal and the own public share: a known
// refusal with no share, or no refusal and a compressed point on
// secp256k1.
func (a *ShareRestoreAttestation) checkOutcome() error {
	if a.Refusal != "" {
		if !slices.Contains(restoreAttestationRefusals(), a.Refusal) {
			return fmt.Errorf("%w: restore attestation refusal %q is not a known code", ErrInvalid, a.Refusal)
		}

		if len(a.OwnPublicShare) != 0 {
			return fmt.Errorf("%w: a refused restore carries no own public share", ErrInvalid)
		}

		return nil
	}

	err := secp256k1.ValidateCompressedPoint(a.OwnPublicShare)
	if err != nil {
		return fmt.Errorf("%w: restore attestation own public share: %w", ErrInvalid, err)
	}

	return nil
}
