package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// DecodeVaultManifest reverses VaultManifest.Canonical: it reads the version
// first and refuses, with ErrUnsupported, any version but
// VaultManifestVersion before it reads another field.
//
// It validates nothing beyond the shape of the encoding: a decoded manifest
// is untrusted input that has been parsed, not one anyone has accepted.
// Validate is the caller's next call.
func DecodeVaultManifest(canonicalBytes []byte) (*VaultManifest, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a vault manifest: %w", ErrInvalid, err)
	}

	manifest, err := decodeVaultManifestHeader(dec)
	if err != nil {
		return nil, err
	}

	err = decodeVaultManifestBody(dec, &manifest)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: finishing the vault manifest decode: %w", ErrInvalid, err)
	}

	return &manifest, nil
}

func decodeVaultManifestHeader(dec *canonical.Decoder) (VaultManifest, error) {
	var manifest VaultManifest

	version, err := dec.Uint64()
	if err != nil {
		return manifest, fmt.Errorf(
			"%w: reading the vault manifest version: %w", ErrInvalid, err)
	}
	if version != VaultManifestVersion {
		return manifest, fmt.Errorf(
			"%w: vault manifest version %d, want %d", ErrUnsupported, version, VaultManifestVersion)
	}
	manifest.Version = VaultManifestVersion

	manifest.VaultID, err = decodeUUIDField(dec, "vault_id")
	if err != nil {
		return manifest, err
	}

	return manifest, decodeVaultLineagePosition(dec, &manifest)
}

func decodeVaultManifestBody(dec *canonical.Decoder, manifest *VaultManifest) error {
	elements, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the participant list: %w", ErrInvalid, err)
	}

	manifest.Participants, err = decodeVaultParticipants(elements)
	if err != nil {
		return err
	}

	raw, err := dec.Nested()
	if err != nil {
		return fmt.Errorf("%w: reading the access rule: %w", ErrInvalid, err)
	}
	manifest.AccessRule, err = accessrule.Decode(raw)
	if err != nil {
		return fmt.Errorf("decoding the vault access rule: %w", err)
	}

	manifest.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrInvalid, err)
	}
	manifest.ExpiresAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading expires_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

func decodeVaultParticipants(elements [][]byte) ([]Participant, error) {
	if len(elements) == 0 {
		return nil, nil
	}

	participants := make([]Participant, len(elements))
	for i, raw := range elements {
		participant, err := decodeVaultParticipant(raw)
		if err != nil {
			return nil, fmt.Errorf("decoding participant %d: %w", i, err)
		}
		participants[i] = participant
	}

	return participants, nil
}

// decodeVaultLineagePosition reads the three fields that follow the vault
// id: Sequence, PreviousVaultHash and Change.
func decodeVaultLineagePosition(dec *canonical.Decoder, manifest *VaultManifest) error {
	var err error

	manifest.Sequence, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading sequence: %w", ErrInvalid, err)
	}

	manifest.PreviousVaultHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading previous_vault_hash: %w", ErrInvalid, err)
	}

	change, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading change: %w", ErrInvalid, err)
	}
	manifest.Change = ChangeKind(change)

	return nil
}

// decodeVaultParticipant reads a participant: SignerID, Seat and the two
// key fingerprints. A participant written without a seat fails here rather
// than decoding into shifted fields.
func decodeVaultParticipant(raw []byte) (Participant, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return Participant{}, fmt.Errorf("%w: decoding a participant: %w", ErrInvalid, err)
	}

	var participant Participant

	participant.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return Participant{}, err
	}

	participant.Seat, err = dec.String()
	if err != nil {
		return Participant{}, fmt.Errorf("%w: reading seat: %w", ErrInvalid, err)
	}

	identityFingerprint, err := dec.String()
	if err != nil {
		return Participant{}, fmt.Errorf("%w: reading identity_key_fingerprint: %w", ErrInvalid, err)
	}
	participant.IdentityKeyFingerprint = identity.Fingerprint(identityFingerprint)

	encryptionFingerprint, err := dec.String()
	if err != nil {
		return Participant{}, fmt.Errorf("%w: reading encryption_key_fingerprint: %w", ErrInvalid, err)
	}
	participant.EncryptionKeyFingerprint = identity.Fingerprint(encryptionFingerprint)

	err = dec.Finish()
	if err != nil {
		return Participant{}, fmt.Errorf("%w: finishing a participant decode: %w", ErrInvalid, err)
	}

	return participant, nil
}
