package artifacts

import (
	"crypto/ed25519"
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// maxPublicShareBytes bounds a decoded own public share: the largest share
// of any key profile, with room. The profile checks the exact encoding.
const maxPublicShareBytes = 64

// maxLibrarySessionIDBytes bounds a decoded library session id; Verify
// requires exactly 32 bytes.
const maxLibrarySessionIDBytes = 64

// DecodeKeyAttestation reverses KeyAttestation.Canonical: 14 fields. It
// reads the version first and refuses any other with ErrUnsupported; a
// malformed encoding, including trailing bytes, an own public share or a
// library session id longer than 64 bytes and an identity public key other
// than 32 bytes, wraps ErrInvalid; those lengths are checked before the bytes
// are copied. Retained byte slices are owned copies.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify with the account's key
// profile before trusting the attestation.
func DecodeKeyAttestation(canonicalBytes []byte) (*KeyAttestation, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a key attestation: %w", ErrInvalid, err)
	}

	var att KeyAttestation

	err = decodeKeyAttestationHeader(dec, &att)
	if err != nil {
		return nil, err
	}

	err = decodeKeyAttestationKey(dec, &att)
	if err != nil {
		return nil, err
	}

	err = decodeKeyAttestationHolding(dec, &att)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a key attestation decode: %w", ErrInvalid, err)
	}

	return &att, nil
}

// decodeKeyAttestationHeader reads the version, the account id, the account
// manifest hash, the key epoch and the attempt id.
func decodeKeyAttestationHeader(dec *canonical.Decoder, att *KeyAttestation) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation version: %w", ErrInvalid, err)
	}

	if version != KeyAttestationVersion {
		return fmt.Errorf(
			"%w: key attestation version %d, want %d", ErrUnsupported, version, KeyAttestationVersion)
	}

	att.Version = KeyAttestationVersion

	att.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	att.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}

	att.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}

	att.AttemptID, err = decodeUUIDField(dec, "attempt_id")

	return err
}

// decodeKeyAttestationKey reads the account public key, the address and the
// attesting signer.
func decodeKeyAttestationKey(dec *canonical.Decoder, att *KeyAttestation) error {
	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation public_key: %w", ErrInvalid, err)
	}

	att.PublicKey = cloneBytes(raw)

	att.Address, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation address: %w", ErrInvalid, err)
	}

	att.SignerID, err = decodeUUIDField(dec, "signer_id")

	return err
}

// decodeKeyAttestationHolding reads the seat, the own public share, the
// library session id, the base certificate hash, the identity public key and
// the time.
func decodeKeyAttestationHolding(dec *canonical.Decoder, att *KeyAttestation) error {
	var err error

	att.Seat, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation seat: %w", ErrInvalid, err)
	}

	att.OwnPublicShare, err = decodeBoundedBytes(dec, "key attestation own_public_share", maxPublicShareBytes)
	if err != nil {
		return err
	}

	att.LibrarySessionID, err = decodeBoundedBytes(
		dec, "key attestation library_session_id", maxLibrarySessionIDBytes)
	if err != nil {
		return err
	}

	att.BaseCertificateHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading base_certificate_hash: %w", ErrInvalid, err)
	}

	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation identity public key: %w", ErrInvalid, err)
	}

	if len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: key attestation identity public key has %d bytes, want %d",
			ErrInvalid, len(raw), ed25519.PublicKeySize)
	}

	raw = cloneBytes(raw)

	att.IdentityPublicKey = identity.PublicKey(raw)

	att.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

// decodeBoundedBytes reads one bytes field and refuses it, before copying,
// when it is longer than limit.
func decodeBoundedBytes(dec *canonical.Decoder, name string, limit int) ([]byte, error) {
	raw, err := dec.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the %s: %w", ErrInvalid, name, err)
	}

	if len(raw) > limit {
		return nil, fmt.Errorf("%w: %s has %d bytes, at most %d allowed", ErrInvalid, name, len(raw), limit)
	}

	return cloneBytes(raw), nil
}
