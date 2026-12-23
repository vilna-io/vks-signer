package artifacts

import (
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// MaxLineageLength is the most versions one vault's lineage may hold. It
// also bounds Sequence: a layout-2 manifest's Sequence is at most
// MaxLineageLength-1.
const MaxLineageLength = 64

// canonicalV2 is the layout-2 encoding: Version, VaultID, Sequence,
// PreviousVaultHash, Change, the participants sorted by SignerID (each
// SignerID, Seat, identity and encryption key fingerprints), AccessRule,
// CreatedAtUnixMs, ExpiresAtUnixMs.
func (m VaultManifest) canonicalV2() []byte {
	participants := sortedParticipants(m.Participants)

	return canonical.New().
		Uint64(m.Version).
		Bytes(m.VaultID[:]).
		Uint64(m.Sequence).
		String(m.PreviousVaultHash).
		String(string(m.Change)).
		Repeated(len(participants), func(i int, sub *canonical.Encoder) {
			sub.Nested(encodeParticipantV2(participants[i]))
		}).
		Nested(m.AccessRule.Canonical()).
		Int64(m.CreatedAtUnixMs).
		Int64(m.ExpiresAtUnixMs).
		Finish()
}

func encodeParticipantV2(participant Participant) []byte {
	return canonical.New().
		Bytes(participant.SignerID[:]).
		String(participant.Seat).
		String(string(participant.IdentityKeyFingerprint)).
		String(string(participant.EncryptionKeyFingerprint)).
		Finish()
}

// validateV2 checks a layout-2 manifest: the vault id, its position in the
// lineage, the roster as in layout 1, that every key fingerprint in the
// version is distinct, the seats, the order of the access rule's member
// lists, the access rule and the window.
func (m VaultManifest) validateV2() error {
	if m.VaultID == uuid.Nil {
		return fmt.Errorf("%w: vault_id is nil", ErrInvalid)
	}

	err := m.validateLineagePosition()
	if err != nil {
		return err
	}

	err = validateVaultParticipants(m.Participants)
	if err != nil {
		return err
	}

	err = validateDistinctKeys(m.Participants)
	if err != nil {
		return err
	}

	err = validateVaultSeats(m.Change, m.Participants)
	if err != nil {
		return err
	}

	err = validateRuleOrder(m.AccessRule)
	if err != nil {
		return err
	}

	return m.validateRuleAndWindow()
}

// validateLineagePosition checks that Change, Sequence and PreviousVaultHash
// agree: a created version is sequence 0 with no predecessor, a replacement
// is a later sequence naming its predecessor's hash, and no lineage is longer
// than MaxLineageLength.
func (m VaultManifest) validateLineagePosition() error {
	if m.Change != ChangeCreated && m.Change != ChangeReplacement {
		return fmt.Errorf("%w: vault change %q is not %q or %q", ErrInvalid, m.Change,
			ChangeCreated, ChangeReplacement)
	}

	first := m.Change == ChangeCreated
	if (m.Sequence == 0) != first || (m.PreviousVaultHash == "") != first {
		return fmt.Errorf(
			"%w: a %q vault version has sequence %d and previous_vault_hash %q; "+
				"only a created version is sequence 0, and only it has no predecessor",
			ErrInvalid, m.Change, m.Sequence, m.PreviousVaultHash)
	}

	if m.PreviousVaultHash != "" && !validCanonicalHash(m.PreviousVaultHash) {
		return fmt.Errorf("%w: previous_vault_hash is malformed", ErrInvalid)
	}

	if m.Sequence > MaxLineageLength-1 {
		return fmt.Errorf("%w: vault sequence %d exceeds the lineage limit of %d versions", ErrInvalid,
			m.Sequence, MaxLineageLength)
	}

	return nil
}

// validateDistinctKeys refuses a layout-2 version in which one fingerprint
// names two keys: every identity and encryption fingerprint of every
// participant must differ from every other fingerprint in the version, of
// either kind, including the participant's own other key. Layout 1 checks
// each kind on its own and keeps doing so, so existing vaults stay valid.
func validateDistinctKeys(participants []Participant) error {
	seen := make(map[identity.Fingerprint]struct{})

	for _, participant := range participants {
		for _, fingerprint := range []identity.Fingerprint{
			participant.IdentityKeyFingerprint, participant.EncryptionKeyFingerprint,
		} {
			if _, repeated := seen[fingerprint]; repeated {
				return fmt.Errorf("%w: participant %s: key fingerprint %q names another key of this vault version",
					ErrInvalid, participant.SignerID, fingerprint)
			}

			seen[fingerprint] = struct{}{}
		}
	}

	return nil
}

// validateVaultSeats checks that every participant holds a well-formed seat
// and that no two hold the same one.
//
// A version never mixes the two seat forms: either every seat is under
// SeatPrefix or every seat is a derived "urn:vks:signer:" seat. A created
// version may only use SeatPrefix: the derived seats exist only in vaults that
// began in layout 1, and a later version can only inherit them, all together.
func validateVaultSeats(change ChangeKind, participants []Participant) error {
	seen := make(map[string]struct{}, len(participants))
	wantPrefix := SeatPrefix

	for i, participant := range participants {
		err := ValidateSeat(participant.Seat)
		if err != nil {
			return fmt.Errorf("participant %s: %w", participant.SignerID, err)
		}

		prefix := seatPrefixOf(participant.Seat)
		if i == 0 && change != ChangeCreated {
			wantPrefix = prefix
		}

		if prefix != wantPrefix {
			return fmt.Errorf(
				"%w: participant %s holds seat %q, but this %q vault version uses only seats under %s",
				ErrInvalid, participant.SignerID, participant.Seat, change, wantPrefix)
		}

		if _, ok := seen[participant.Seat]; ok {
			return fmt.Errorf("%w: seat %q appears more than once", ErrInvalid, participant.Seat)
		}

		seen[participant.Seat] = struct{}{}
	}

	return nil
}

// seatPrefixOf returns the prefix of a seat that passed ValidateSeat.
func seatPrefixOf(seat string) string {
	if strings.HasPrefix(seat, SeatPrefix) {
		return SeatPrefix
	}

	return signerSeatPrefix
}

// validateRuleOrder requires the access rule's Required and Optional lists in
// the order Canonical encodes them, ascending by signer id, as the roster is.
// Canonical sorts copies, so without this two values differing only in that
// order would share one hash. Layout 1 does not require it, so existing
// vaults stay valid.
func validateRuleOrder(rule accessrule.Rule) error {
	sorted := rule.Canonicalize()
	if !slices.Equal(rule.Required, sorted.Required) || !slices.Equal(rule.Optional, sorted.Optional) {
		return fmt.Errorf("%w: the access rule's member lists are not sorted by signer id", ErrInvalid)
	}

	return nil
}
