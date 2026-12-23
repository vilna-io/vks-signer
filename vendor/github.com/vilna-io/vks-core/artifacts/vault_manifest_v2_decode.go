package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// decodeVaultLineagePosition reads the three layout-2 fields that follow the
// vault id: Sequence, PreviousVaultHash and Change.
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

// decodeVaultParticipantV2 reads a layout-2 participant: SignerID, Seat and
// the two key fingerprints. A layout-1 participant, which has no seat, fails
// here rather than decoding into shifted fields.
func decodeVaultParticipantV2(raw []byte) (Participant, error) {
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
