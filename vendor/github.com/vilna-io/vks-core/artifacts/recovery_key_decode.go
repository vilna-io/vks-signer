package artifacts

import (
	"encoding/binary"
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// heldIssueBytes is the wire width of one held issue: a canonical Uint64.
const heldIssueBytes = 8

// DecodeRecoveryKey reverses RecoveryKey.Canonical. It reads the layout
// first and refuses any other with ErrUnsupported; a malformed encoding,
// including trailing bytes, more than MaxHeldRecoveryIssues held issues and
// a public key longer than MaxRecoveryPublicKeyBytes (checked before the key
// is copied), wraps ErrInvalid. Retained byte slices are owned copies.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the key.
func DecodeRecoveryKey(canonicalBytes []byte) (*RecoveryKey, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a recovery key: %w", ErrInvalid, err)
	}

	var key RecoveryKey

	err = decodeRecoveryKeyHeader(dec, &key)
	if err != nil {
		return nil, err
	}

	err = decodeRecoveryKeyBody(dec, &key)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a recovery key decode: %w", ErrInvalid, err)
	}

	return &key, nil
}

// decodeRecoveryKeyHeader reads the layout, the vault id and the signer id.
func decodeRecoveryKeyHeader(dec *canonical.Decoder, key *RecoveryKey) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the recovery key version: %w", ErrInvalid, err)
	}

	if version != RecoveryKeyVersion {
		return fmt.Errorf("%w: recovery key version %d, want %d", ErrUnsupported, version, RecoveryKeyVersion)
	}

	key.Version = RecoveryKeyVersion

	key.VaultID, err = decodeUUIDField(dec, "vault_id")
	if err != nil {
		return err
	}

	key.SignerID, err = decodeUUIDField(dec, "signer_id")

	return err
}

// decodeRecoveryKeyBody reads the issue, the public key, the held issues and
// the time.
func decodeRecoveryKeyBody(dec *canonical.Decoder, key *RecoveryKey) error {
	var err error

	key.Issue, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the recovery key issue: %w", ErrInvalid, err)
	}

	key.PublicKey, err = decodeBoundedBytes(dec, "recovery public key", MaxRecoveryPublicKeyBytes)
	if err != nil {
		return err
	}

	key.HeldIssues, err = decodeHeldIssues(dec)
	if err != nil {
		return err
	}

	key.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the recovery key created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

// decodeHeldIssues reads the held issues, refusing more than
// MaxHeldRecoveryIssues before allocating them. An empty list decodes as
// nil.
func decodeHeldIssues(dec *canonical.Decoder) ([]uint64, error) {
	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading held issues: %w", ErrInvalid, err)
	}

	if len(elems) > MaxHeldRecoveryIssues {
		return nil, fmt.Errorf("%w: %d held issues, at most %d allowed",
			ErrInvalid, len(elems), MaxHeldRecoveryIssues)
	}

	if len(elems) == 0 {
		return nil, nil
	}

	held := make([]uint64, 0, len(elems))

	for i, elem := range elems {
		if len(elem) != heldIssueBytes {
			return nil, fmt.Errorf("%w: held issue %d has %d bytes, want %d",
				ErrInvalid, i, len(elem), heldIssueBytes)
		}

		held = append(held, binary.BigEndian.Uint64(elem))
	}

	return held, nil
}
