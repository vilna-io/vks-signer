package artifacts

import (
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
)

// DecodeShareRestorePart reverses ShareRestorePart.Canonical. It reads the
// layout first and refuses any other with ErrUnsupported, as it does an
// envelope header layout or signer protocol the envelope package does not
// speak; a malformed encoding, including trailing bytes, an envelope field
// longer than its bound and an envelope whose encapsulation, ciphertext or
// signature is longer than Verify allows, wraps ErrInvalid. Lengths are
// checked before anything is copied. Retained byte slices are owned copies.
// An empty envelope field decodes as a nil Part.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the part.
func DecodeShareRestorePart(canonicalBytes []byte) (*ShareRestorePart, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a restore part: %w", ErrInvalid, err)
	}

	var part ShareRestorePart

	err = decodeRestorePartHeader(dec, &part)
	if err != nil {
		return nil, err
	}

	err = decodeRestorePartBinding(dec, &part)
	if err != nil {
		return nil, err
	}

	err = decodeRestorePartTail(dec, &part)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a restore part decode: %w", ErrInvalid, err)
	}

	return &part, nil
}

// decodeRestorePartHeader reads the layout, the vault id, the account id,
// the account manifest hash, the key epoch and the seat.
func decodeRestorePartHeader(dec *canonical.Decoder, part *ShareRestorePart) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the restore part version: %w", ErrInvalid, err)
	}

	if version != ShareRestorePartVersion {
		return fmt.Errorf("%w: restore part version %d, want %d", ErrUnsupported, version, ShareRestorePartVersion)
	}

	part.Version = ShareRestorePartVersion

	scope, err := decodeRestoreScope(dec, "restore part")
	if err != nil {
		return err
	}

	part.VaultID, part.AccountID, part.AccountManifestHash = scope.vaultID, scope.accountID, scope.manifestHash
	part.KeyEpoch, part.Seat = scope.keyEpoch, scope.seat

	return nil
}

// restoreScope is the vault, account, account manifest, key epoch and seat
// both restore artifacts encode right after their layout.
type restoreScope struct {
	vaultID      uuid.UUID
	accountID    uuid.UUID
	manifestHash string
	keyEpoch     uint64
	seat         string
}

// decodeRestoreScope reads a restoreScope; artifact names the artifact in
// errors.
func decodeRestoreScope(dec *canonical.Decoder, artifact string) (restoreScope, error) {
	var (
		scope restoreScope
		err   error
	)

	scope.vaultID, err = decodeUUIDField(dec, "vault_id")
	if err != nil {
		return scope, err
	}

	scope.accountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return scope, err
	}

	scope.manifestHash, err = dec.String()
	if err != nil {
		return scope, fmt.Errorf("%w: reading the %s account_manifest_hash: %w", ErrInvalid, artifact, err)
	}

	scope.keyEpoch, err = dec.Uint64()
	if err != nil {
		return scope, fmt.Errorf("%w: reading the %s key_epoch: %w", ErrInvalid, artifact, err)
	}

	scope.seat, err = dec.String()
	if err != nil {
		return scope, fmt.Errorf("%w: reading the %s seat: %w", ErrInvalid, artifact, err)
	}

	return scope, nil
}

// decodeRestorePartBinding reads the attempt id, the backup hash, the
// issuer and recipient ids and the refusal.
func decodeRestorePartBinding(dec *canonical.Decoder, part *ShareRestorePart) error {
	var err error

	part.AttemptID, err = decodeUUIDField(dec, "attempt_id")
	if err != nil {
		return err
	}

	part.BackupHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the restore part backup_hash: %w", ErrInvalid, err)
	}

	part.IssuerSignerID, err = decodeUUIDField(dec, "issuer_signer_id")
	if err != nil {
		return err
	}

	part.RecipientSignerID, err = decodeUUIDField(dec, "recipient_signer_id")
	if err != nil {
		return err
	}

	refusal, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the restore part refusal: %w", ErrInvalid, err)
	}

	part.Refusal = RestoreRefusal(refusal)

	return nil
}

// decodeRestorePartTail reads the envelope field and the time.
func decodeRestorePartTail(dec *canonical.Decoder, part *ShareRestorePart) error {
	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the restore part envelope: %w", ErrInvalid, err)
	}

	if len(raw) > maxRestorePartEnvelopeBytes {
		return fmt.Errorf("%w: restore part envelope has %d bytes, at most %d allowed",
			ErrInvalid, len(raw), maxRestorePartEnvelopeBytes)
	}

	part.Part, err = decodeRestoreEnvelope(raw)
	if err != nil {
		return err
	}

	part.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the restore part created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

// decodeRestoreEnvelope reverses encodeRestoreEnvelope. An empty field is a
// nil envelope.
func decodeRestoreEnvelope(raw []byte) (*envelope.Envelope, error) {
	if len(raw) == 0 {
		return nil, nil //nolint:nilnil // an empty field is a refusal, which carries no envelope
	}

	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a restore part envelope: %w", ErrInvalid, err)
	}

	headerBytes, err := dec.Nested()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the restore part envelope header: %w", ErrInvalid, err)
	}

	header, err := envelope.DecodeHeader(headerBytes)
	if err != nil {
		if errors.Is(err, envelope.ErrUnsupportedVersion) {
			return nil, fmt.Errorf("%w: restore part envelope header: %w", ErrUnsupported, err)
		}

		return nil, fmt.Errorf("%w: restore part envelope header: %w", ErrInvalid, err)
	}

	env := envelope.Envelope{Header: header, Encapsulation: nil, Ciphertext: nil, SenderSignature: nil}

	env.Encapsulation, err = decodeRestoreBytes(dec, "encapsulation", restoreEncapsulationBytes)
	if err != nil {
		return nil, err
	}

	env.Ciphertext, err = decodeRestoreBytes(dec, "ciphertext", MaxRestorePartBytes+restoreAEADTagBytes)
	if err != nil {
		return nil, err
	}

	env.SenderSignature, err = decodeRestoreBytes(dec, "sender signature", restoreSenderSignatureBytes)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a restore part envelope decode: %w", ErrInvalid, err)
	}

	return &env, nil
}

// decodeRestoreBytes reads one byte field and returns an owned copy of it,
// refusing a field longer than limit before copying it. An empty field
// decodes as nil.
func decodeRestoreBytes(dec *canonical.Decoder, name string, limit int) ([]byte, error) {
	raw, err := dec.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the restore %s: %w", ErrInvalid, name, err)
	}

	if len(raw) > limit {
		return nil, fmt.Errorf("%w: restore %s has %d bytes, at most %d allowed", ErrInvalid, name, len(raw), limit)
	}

	return cloneBytes(raw), nil
}

// DecodeShareRestoreAttestation reverses ShareRestoreAttestation.Canonical.
// It reads the layout first and refuses any other with ErrUnsupported; a
// malformed encoding, including trailing bytes and an own public share
// longer than 33 bytes, wraps ErrInvalid. Retained byte slices are owned
// copies.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the
// attestation.
func DecodeShareRestoreAttestation(canonicalBytes []byte) (*ShareRestoreAttestation, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a restore attestation: %w", ErrInvalid, err)
	}

	var att ShareRestoreAttestation

	err = decodeRestoreAttestationHeader(dec, &att)
	if err != nil {
		return nil, err
	}

	err = decodeRestoreAttestationTail(dec, &att)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a restore attestation decode: %w", ErrInvalid, err)
	}

	return &att, nil
}

// decodeRestoreAttestationHeader reads the layout, the vault id, the
// account id, the account manifest hash, the key epoch and the seat.
func decodeRestoreAttestationHeader(dec *canonical.Decoder, att *ShareRestoreAttestation) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the restore attestation version: %w", ErrInvalid, err)
	}

	if version != ShareRestoreAttestationVersion {
		return fmt.Errorf("%w: restore attestation version %d, want %d",
			ErrUnsupported, version, ShareRestoreAttestationVersion)
	}

	att.Version = ShareRestoreAttestationVersion

	scope, err := decodeRestoreScope(dec, "restore attestation")
	if err != nil {
		return err
	}

	att.VaultID, att.AccountID, att.AccountManifestHash = scope.vaultID, scope.accountID, scope.manifestHash
	att.KeyEpoch, att.Seat = scope.keyEpoch, scope.seat

	return nil
}

// decodeRestoreAttestationTail reads the attempt id, the backup hash, the
// signer id, the refusal, the own public share and the time.
func decodeRestoreAttestationTail(dec *canonical.Decoder, att *ShareRestoreAttestation) error {
	var err error

	att.AttemptID, err = decodeUUIDField(dec, "attempt_id")
	if err != nil {
		return err
	}

	att.BackupHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the restore attestation backup_hash: %w", ErrInvalid, err)
	}

	att.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return err
	}

	refusal, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the restore attestation refusal: %w", ErrInvalid, err)
	}

	att.Refusal = RestoreAttestationRefusal(refusal)

	att.OwnPublicShare, err = decodeRestoreBytes(dec, "own public share", ownPublicShareBytes)
	if err != nil {
		return err
	}

	att.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the restore attestation created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}
