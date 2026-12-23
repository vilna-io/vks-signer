package artifacts

import (
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// BackupAttestationVersion is the only BackupAttestation.Version this
// package produces and accepts.
const BackupAttestationVersion uint64 = 1

// BackupRef names one share backup of a round: the seat it backs up and the
// backup's Hash.
type BackupRef struct {
	Seat       string
	BackupHash string
}

// BackupAttestation is a seat holder's signed statement that it received
// and verified the share backups of one backup round: the copies listed in
// Backups, made for one account in one vault version and encrypted to one
// recovery key set. Every holder of the version attests the same round;
// ConfirmBackupRound decides whether they all agree.
//
// The signature asserts that, before signing, the holder:
//
//   - checked every listed copy with CheckBackupForRound against the round
//     the holder itself checked: its own current accepted version of the
//     vault and a key set it built itself;
//   - verified each copy's ciphertext with the encryption scheme against
//     that key set and the copy's Label;
//   - compared each copy's own public share: for its own seat with the
//     share it holds, and for another seat with every copy of that seat it
//     already stores (the comparison with a layout-2 certificate's record
//     is made by CheckBackupForRound itself). Where it stores no copy of a
//     seat and the certificate records no share for it, there was nothing to
//     compare with: that share stays its holder's signed claim, and the
//     attestation does not show that the seat can be restored to the
//     account's key;
//   - still holds the recovery key issue the key set names for its own
//     seat.
//
// This package cannot check any of these; it only carries the claim.
type BackupAttestation struct {
	Version   uint64
	VaultID   uuid.UUID
	AccountID uuid.UUID
	// VaultHash is the hash of the vault version the round was made for.
	VaultHash string
	// KeySetHash is the hash of the recovery key set the copies are
	// encrypted to.
	KeySetHash string
	RoundID    uuid.UUID
	// SignerID is the attesting holder.
	SignerID uuid.UUID
	// Backups lists the copies the holder verified, strictly ascending by
	// the bytes of Seat (so one copy per seat), 1 to
	// accessrule.MaxParticipants entries.
	Backups           []BackupRef
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewBackupAttestation builds and signs a BackupAttestation from the values
// a carries. Version and IdentitySignature are always the constructor's
// own. It refuses with ErrInvalid, before signing, every value Verify
// refuses; it does not sort Backups.
func NewBackupAttestation(priv identity.PrivateKey, a BackupAttestation) (*BackupAttestation, error) {
	err := a.validateFields()
	if err != nil {
		return nil, err
	}

	a.Version = BackupAttestationVersion
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainBackupAttestation, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing backup attestation: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's canonical encoding without IdentitySignature, which
// stands over these bytes: Version, VaultID, AccountID, VaultHash,
// KeySetHash, RoundID, SignerID, Backups in their order (each nested Seat
// and BackupHash), CreatedAtUnixMs.
func (a *BackupAttestation) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.VaultID[:]).
		Bytes(a.AccountID[:]).
		String(a.VaultHash).
		String(a.KeySetHash).
		Bytes(a.RoundID[:]).
		Bytes(a.SignerID[:]).
		Repeated(len(a.Backups), func(i int, sub *canonical.Encoder) {
			sub.Nested(canonical.New().String(a.Backups[i].Seat).String(a.Backups[i].BackupHash).Finish())
		}).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// vault id, account id, round id and signer id; that the vault hash and the
// key set hash are well-formed hashes; that Backups holds 1 to
// accessrule.MaxParticipants copies, each with a valid seat name and a
// well-formed backup hash, strictly ascending by seat; and that
// a.IdentitySignature stands over a.Canonical() under pub
// (ErrSignatureInvalid). Shape and content failures, and a nil a, wrap
// ErrInvalid.
//
// Verify does not establish that pub belongs to the signer: ConfirmBackupRound
// compares it with the fingerprint the vault version records first.
func (a *BackupAttestation) Verify(pub identity.PublicKey) error {
	if a == nil {
		return fmt.Errorf("%w: no backup attestation", ErrInvalid)
	}

	if a.Version != BackupAttestationVersion {
		return fmt.Errorf("%w: backup attestation version %d, want %d",
			ErrUnsupported, a.Version, BackupAttestationVersion)
	}

	err := a.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainBackupAttestation, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying backup attestation: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields applies every rule of Verify except the layout and the
// signature.
func (a *BackupAttestation) validateFields() error {
	switch {
	case a.VaultID == uuid.Nil:
		return fmt.Errorf("%w: backup attestation vault_id is required", ErrInvalid)
	case a.AccountID == uuid.Nil:
		return fmt.Errorf("%w: backup attestation account_id is required", ErrInvalid)
	case a.RoundID == uuid.Nil:
		return fmt.Errorf("%w: backup attestation round_id is required", ErrInvalid)
	case a.SignerID == uuid.Nil:
		return fmt.Errorf("%w: backup attestation signer_id is required", ErrInvalid)
	case !validCanonicalHash(a.VaultHash):
		return fmt.Errorf("%w: backup attestation vault_hash is not a well-formed hash", ErrInvalid)
	case !validCanonicalHash(a.KeySetHash):
		return fmt.Errorf("%w: backup attestation key_set_hash is not a well-formed hash", ErrInvalid)
	}

	return validateBackupRefs(a.Backups)
}

// validateBackupRefs checks that refs holds 1 to accessrule.MaxParticipants
// copies with valid seats and well-formed hashes, strictly ascending by
// seat.
func validateBackupRefs(refs []BackupRef) error {
	if len(refs) == 0 || len(refs) > accessrule.MaxParticipants {
		return fmt.Errorf("%w: a backup attestation lists %d copies, want 1 to %d",
			ErrInvalid, len(refs), accessrule.MaxParticipants)
	}

	for i, ref := range refs {
		err := ValidateSeat(ref.Seat)
		if err != nil {
			return fmt.Errorf("backup attestation copy %d: %w", i, err)
		}

		if !validCanonicalHash(ref.BackupHash) {
			return fmt.Errorf("%w: backup attestation copy %d has a malformed backup hash", ErrInvalid, i)
		}

		if i > 0 && strings.Compare(refs[i-1].Seat, ref.Seat) >= 0 {
			return fmt.Errorf("%w: backup attestation copies are not strictly ascending by seat at %d",
				ErrInvalid, i)
		}
	}

	return nil
}

// DecodeBackupAttestation reverses BackupAttestation.Canonical. It reads
// the layout first and refuses any other with ErrUnsupported; a malformed
// encoding, including trailing bytes and more than
// accessrule.MaxParticipants copies, wraps ErrInvalid. The copy count is
// checked before the copies are decoded. The copies keep their encoded
// order; Verify refuses one that is not ascending.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the
// attestation.
func DecodeBackupAttestation(canonicalBytes []byte) (*BackupAttestation, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a backup attestation: %w", ErrInvalid, err)
	}

	var att BackupAttestation

	err = decodeBackupAttestationHeader(dec, &att)
	if err != nil {
		return nil, err
	}

	att.RoundID, err = decodeUUIDField(dec, "round_id")
	if err != nil {
		return nil, err
	}

	att.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return nil, err
	}

	att.Backups, err = decodeBackupRefs(dec)
	if err != nil {
		return nil, err
	}

	att.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the backup attestation created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a backup attestation decode: %w", ErrInvalid, err)
	}

	return &att, nil
}

// decodeBackupAttestationHeader reads the layout, the vault id, the account
// id, the vault hash and the key set hash.
func decodeBackupAttestationHeader(dec *canonical.Decoder, att *BackupAttestation) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the backup attestation version: %w", ErrInvalid, err)
	}

	if version != BackupAttestationVersion {
		return fmt.Errorf("%w: backup attestation version %d, want %d",
			ErrUnsupported, version, BackupAttestationVersion)
	}

	att.Version = BackupAttestationVersion

	att.VaultID, err = decodeUUIDField(dec, "vault_id")
	if err != nil {
		return err
	}

	att.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	att.VaultHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the backup attestation vault_hash: %w", ErrInvalid, err)
	}

	att.KeySetHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the backup attestation key_set_hash: %w", ErrInvalid, err)
	}

	return nil
}

// decodeBackupRefs reads the copies, refusing more than
// accessrule.MaxParticipants before decoding the elements. An empty list decodes
// as nil.
func decodeBackupRefs(dec *canonical.Decoder) ([]BackupRef, error) {
	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the backup attestation copies: %w", ErrInvalid, err)
	}

	if len(elems) > accessrule.MaxParticipants {
		return nil, fmt.Errorf("%w: a backup attestation lists %d copies, at most %d allowed",
			ErrInvalid, len(elems), accessrule.MaxParticipants)
	}

	if len(elems) == 0 {
		return nil, nil
	}

	refs := make([]BackupRef, 0, len(elems))

	for i, elem := range elems {
		ref, refErr := decodeBackupRef(elem)
		if refErr != nil {
			return nil, fmt.Errorf("reading backup attestation copy %d: %w", i, refErr)
		}

		refs = append(refs, ref)
	}

	return refs, nil
}

// decodeBackupRef reads one copy: its seat and its backup hash.
func decodeBackupRef(raw []byte) (BackupRef, error) {
	var none BackupRef

	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return none, fmt.Errorf("%w: decoding a copy reference: %w", ErrInvalid, err)
	}

	seat, err := dec.String()
	if err != nil {
		return none, fmt.Errorf("%w: reading the copy seat: %w", ErrInvalid, err)
	}

	hash, err := dec.String()
	if err != nil {
		return none, fmt.Errorf("%w: reading the copy backup hash: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return none, fmt.Errorf("%w: finishing a copy reference decode: %w", ErrInvalid, err)
	}

	return BackupRef{Seat: seat, BackupHash: hash}, nil
}
