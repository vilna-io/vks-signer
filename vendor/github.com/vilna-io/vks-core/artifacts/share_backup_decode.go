package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeShareBackup reverses ShareBackup.Canonical. It reads the layout
// first and refuses any other with ErrUnsupported; a malformed encoding,
// including trailing bytes and an own public share, public share or
// ciphertext longer than its bound, wraps ErrInvalid. Lengths are checked
// before anything is copied. Retained byte slices are owned copies.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the backup.
func DecodeShareBackup(canonicalBytes []byte) (*ShareBackup, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a share backup: %w", ErrInvalid, err)
	}

	var backup ShareBackup

	err = decodeShareBackupHeader(dec, &backup)
	if err != nil {
		return nil, err
	}

	err = decodeShareBackupBinding(dec, &backup)
	if err != nil {
		return nil, err
	}

	err = decodeShareBackupPayload(dec, &backup)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a share backup decode: %w", ErrInvalid, err)
	}

	return &backup, nil
}

// decodeShareBackupHeader reads the layout, the vault id, the account id,
// the seat and the signer id.
func decodeShareBackupHeader(dec *canonical.Decoder, backup *ShareBackup) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the share backup version: %w", ErrInvalid, err)
	}

	if version != ShareBackupVersion {
		return fmt.Errorf("%w: share backup version %d, want %d", ErrUnsupported, version, ShareBackupVersion)
	}

	backup.Version = ShareBackupVersion

	backup.VaultID, err = decodeUUIDField(dec, "vault_id")
	if err != nil {
		return err
	}

	backup.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	backup.Seat, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the share backup seat: %w", ErrInvalid, err)
	}

	backup.SignerID, err = decodeUUIDField(dec, "signer_id")

	return err
}

// decodeShareBackupBinding reads the vault hash, the key set hash and the
// round id.
func decodeShareBackupBinding(dec *canonical.Decoder, backup *ShareBackup) error {
	var err error

	backup.VaultHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the share backup vault_hash: %w", ErrInvalid, err)
	}

	backup.KeySetHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the share backup key_set_hash: %w", ErrInvalid, err)
	}

	backup.RoundID, err = decodeUUIDField(dec, "round_id")

	return err
}

// decodeShareBackupPayload reads the own public share, the public share,
// the ciphertext and the time.
func decodeShareBackupPayload(dec *canonical.Decoder, backup *ShareBackup) error {
	var err error

	backup.OwnPublicShare, err = decodeShareBackupBytes(dec, "own public share", ownPublicShareBytes)
	if err != nil {
		return err
	}

	backup.PublicShare, err = decodeShareBackupBytes(dec, "public share", MaxBackupPublicShareBytes)
	if err != nil {
		return err
	}

	backup.Ciphertext, err = decodeShareBackupBytes(dec, "ciphertext", MaxBackupCiphertextBytes)
	if err != nil {
		return err
	}

	backup.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the share backup created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

// decodeShareBackupBytes reads one byte field and returns an owned copy of it,
// refusing a field longer than limit before copying it. An empty field
// decodes as nil.
func decodeShareBackupBytes(dec *canonical.Decoder, name string, limit int) ([]byte, error) {
	raw, err := dec.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the share backup %s: %w", ErrInvalid, name, err)
	}

	if len(raw) > limit {
		return nil, fmt.Errorf("%w: share backup %s has %d bytes, at most %d allowed",
			ErrInvalid, name, len(raw), limit)
	}

	return cloneBytes(raw), nil
}
