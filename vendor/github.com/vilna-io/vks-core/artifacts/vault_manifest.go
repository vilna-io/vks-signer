// Package artifacts implements the canonical security artifacts shared by
// every VKS producer and consumer.
//
// Two entities carry the model: a vault is a set of signers under one access
// rule, and an account is one key in one address format inside a vault. Every
// artifact below belongs to one of them, and the certificate is what ties an
// account's key back to the vault that authorised it.
package artifacts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// VaultManifestVersion is the only VaultManifest format this package
// writes and accepts. A manifest is one version in a vault's lineage: it
// records each participant's seat, its position in the lineage and what
// changed from its predecessor.
const VaultManifestVersion uint64 = 1

// MaxLineageLength is the most versions one vault's lineage may hold. It
// also bounds Sequence: a manifest's Sequence is at most MaxLineageLength-1.
const MaxLineageLength = 64

// ChangeKind is what a vault version did relative to its predecessor.
type ChangeKind string

const (
	// ChangeCreated is the first version of a vault: sequence 0, no
	// predecessor.
	ChangeCreated ChangeKind = "created"
	// ChangeReplacement is a later version in which the holders of one or
	// more seats changed.
	ChangeReplacement ChangeKind = "replacement"
)

const (
	partyNamePrefix = "urn:vks:signer:"
	hashPrefix      = "sha256:"
	hashHexLen      = sha256.Size * 2
)

// Participant is one signer in a vault. It carries only protocol identity:
// a stable id and the fingerprints of the two long-lived keys that identity
// rests on. Display roles, node names and labels are deliberately absent and
// therefore cannot influence the vault hash — a node renaming itself does not
// invalidate a manifest managers have already accepted.
//
// The cb-mpc party name is the participant's seat. It is stored, because a
// seat keeps its name when its holder changes, and it is covered by the vault
// hash like every other field.
type Participant struct {
	SignerID uuid.UUID
	// Seat is the participant's seat (see ValidateSeat).
	Seat                     string
	IdentityKeyFingerprint   identity.Fingerprint
	EncryptionKeyFingerprint identity.Fingerprint
}

// PartyName names a signer: "urn:vks:signer:" followed by its signer id. It
// is not a seat, and ValidateSeat refuses it: a seat outlives the signer
// holding it, a signer's name does not.
func PartyName(id uuid.UUID) string { return partyNamePrefix + id.String() }

// ProtocolBlock names the cryptographic protocol an account's key was
// produced under.
type ProtocolBlock struct {
	Suite          protocol.Suite
	Scheme         protocol.Scheme
	Curve          protocol.Curve
	Backend        string
	BackendVersion string
}

// VaultManifest is the invitation a manager decides on, and the single
// immutable identity of a set of signers under one access rule. Its hash is
// the vault hash every account inside it points back to.
//
// What is NOT in it is as load-bearing as what is: no protocol block, no
// address format, no account template. A vault says who may sign and in what
// combination; which keys exist inside it is each AccountManifest's own
// statement, so an account can be created inside an accepted vault without
// asking the managers again.
//
// A manifest is one version of a vault: Sequence counts versions from 0,
// PreviousVaultHash is the hash of the version it succeeds, and Change says
// what happened.
type VaultManifest struct {
	Version           uint64
	VaultID           uuid.UUID
	Sequence          uint64
	PreviousVaultHash string
	Change            ChangeKind
	Participants      []Participant
	AccessRule        accessrule.Rule
	CreatedAtUnixMs   int64
	ExpiresAtUnixMs   int64
}

// Canonical returns the manifest's exact domain-independent encoding.
// Set-like inputs are sorted on copies, never in place, so the hash is a
// function of the roster rather than of the order a caller happened to build
// it in. Validate additionally requires the caller's own slice to be in that
// order, so one vault has one value as well as one hash.
//
// The fields are Version, VaultID, Sequence, PreviousVaultHash, Change, the
// participants sorted by SignerID (each SignerID, Seat, identity and
// encryption key fingerprints), AccessRule, CreatedAtUnixMs and
// ExpiresAtUnixMs. Validate and DecodeVaultManifest refuse any version but
// VaultManifestVersion.
func (m VaultManifest) Canonical() []byte {
	participants := sortedParticipants(m.Participants)

	return canonical.New().
		Uint64(m.Version).
		Bytes(m.VaultID[:]).
		Uint64(m.Sequence).
		String(m.PreviousVaultHash).
		String(string(m.Change)).
		Repeated(len(participants), func(i int, sub *canonical.Encoder) {
			sub.Nested(encodeParticipant(participants[i]))
		}).
		Nested(m.AccessRule.Canonical()).
		Int64(m.CreatedAtUnixMs).
		Int64(m.ExpiresAtUnixMs).
		Finish()
}

// Hash is the sole VaultHash: domain-separated SHA-256 over Canonical,
// formatted as sha256:<lowercase hex>.
func (m VaultManifest) Hash() string {
	return canonical.HashString(canonical.DomainVaultManifest, m.Canonical())
}

// ParticipantIDs returns the vault's signer IDs in the caller's order.
func (m VaultManifest) ParticipantIDs() []uuid.UUID {
	ids := make([]uuid.UUID, len(m.Participants))
	for i, participant := range m.Participants {
		ids[i] = participant.SignerID
	}

	return ids
}

// SeatOf returns the seat signerID holds. It reports false when the
// manifest does not name signerID, stores no seat for it or carries a
// version this package does not support. The answer is only meaningful for a
// manifest that passed Validate.
func (m VaultManifest) SeatOf(signerID uuid.UUID) (string, bool) {
	if m.Version != VaultManifestVersion {
		return "", false
	}

	for _, participant := range m.Participants {
		if participant.SignerID == signerID {
			return participant.Seat, participant.Seat != ""
		}
	}

	return "", false
}

// HolderOf returns the participant holding seat, exactly as the manifest
// stores it. It reports false for an empty seat, a seat the manifest does not
// contain and a version this package does not support. The answer is only
// meaningful for a manifest that passed Validate.
func (m VaultManifest) HolderOf(seat string) (Participant, bool) {
	var none Participant

	if seat == "" || m.Version != VaultManifestVersion {
		return none, false
	}

	for _, participant := range m.Participants {
		if participant.Seat == seat {
			return participant, true
		}
	}

	return none, false
}

// Validate checks the manifest version, the vault id, the manifest's
// position in its lineage, the roster, that every key fingerprint in the
// version is distinct, the seats, the order of the access rule's member
// lists, the access rule against the roster, and the invitation window.
//
// The window check is structural, not a clock reading: this module is the one
// code hub and signer execute byte for byte identically, so whether the window
// has actually elapsed is the caller's business (see TransactionIntent.Validate).
func (m VaultManifest) Validate() error {
	if m.Version != VaultManifestVersion {
		return fmt.Errorf(
			"%w: vault manifest version %d, want %d", ErrUnsupported, m.Version, VaultManifestVersion)
	}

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

	err = validateVaultSeats(m.Participants)
	if err != nil {
		return err
	}

	err = validateRuleOrder(m.AccessRule)
	if err != nil {
		return err
	}

	return m.validateRuleAndWindow()
}

// validateRuleAndWindow checks the access rule against the roster and the
// invitation window, the last two checks of Validate.
func (m VaultManifest) validateRuleAndWindow() error {
	err := m.AccessRule.Validate(m.ParticipantIDs())
	if err != nil {
		return fmt.Errorf("vault access rule: %w", err)
	}

	if m.ExpiresAtUnixMs <= m.CreatedAtUnixMs {
		return fmt.Errorf(
			"%w: expires_at_unix_ms %d does not come after created_at_unix_ms %d", ErrInvalid,
			m.ExpiresAtUnixMs, m.CreatedAtUnixMs)
	}

	return nil
}

// sortedParticipants returns a copy of participants ordered by SignerID, the
// order Canonical encodes and Validate demands.
func sortedParticipants(participants []Participant) []Participant {
	sorted := append([]Participant(nil), participants...)
	slices.SortFunc(sorted, func(a, b Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	return sorted
}

// validateVaultParticipants checks the roster: size within the access
// structure's bounds, ascending signer ids with no repeat, and a distinct
// well-formed fingerprint for each of the two key kinds.
//
// Ascending order is required rather than merely encoded, because Canonical
// sorts a copy: without this, two manifests differing only in participant
// order would hash identically while comparing unequal as Go values, and hub
// and signer would each be right about a different one.
func validateVaultParticipants(participants []Participant) error {
	count := len(participants)
	if count < accessrule.MinParticipants || count > accessrule.MaxParticipants {
		return fmt.Errorf(
			"%w: vault has %d participants, want between %d and %d", ErrInvalid,
			count, accessrule.MinParticipants, accessrule.MaxParticipants)
	}

	err := checkParticipantOrder(participants)
	if err != nil {
		return err
	}

	seenIdentityKeys := make(map[identity.Fingerprint]struct{}, count)
	seenEncryptionKeys := make(map[identity.Fingerprint]struct{}, count)

	for _, participant := range participants {
		err = validateParticipantFingerprints(participant, seenIdentityKeys, seenEncryptionKeys)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkParticipantOrder walks the roster once and refuses a nil, repeated or
// out-of-order signer id.
func checkParticipantOrder(participants []Participant) error {
	for i, participant := range participants {
		if participant.SignerID == uuid.Nil {
			return fmt.Errorf("%w: participant signer_id is nil", ErrInvalid)
		}

		if i == 0 {
			continue
		}

		err := checkAscendingSignerIDs(participants[i-1], participant)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkAscendingSignerIDs rejects a repeated or out-of-order signer id. Two
// conditions, one comparison: a duplicate and an inversion are both "not
// strictly ascending", and separating them would only give the caller two
// names for one broken roster.
func checkAscendingSignerIDs(previous, current Participant) error {
	switch bytes.Compare(previous.SignerID[:], current.SignerID[:]) {
	case 0:
		return fmt.Errorf(
			"%w: signer %s appears more than once", ErrInvalid, current.SignerID)
	case 1:
		return fmt.Errorf(
			"%w: participants are not sorted by signer_id: %s follows %s", ErrInvalid,
			current.SignerID, previous.SignerID)
	}

	return nil
}

func validateParticipantFingerprints(
	participant Participant,
	seenIdentityKeys, seenEncryptionKeys map[identity.Fingerprint]struct{},
) error {
	if !validCanonicalHash(string(participant.IdentityKeyFingerprint)) {
		return fmt.Errorf(
			"%w: participant %s has a malformed identity key fingerprint", ErrInvalid, participant.SignerID)
	}
	if _, ok := seenIdentityKeys[participant.IdentityKeyFingerprint]; ok {
		return fmt.Errorf(
			"%w: identity key fingerprint %q appears more than once", ErrInvalid, participant.IdentityKeyFingerprint)
	}
	seenIdentityKeys[participant.IdentityKeyFingerprint] = struct{}{}

	if !validCanonicalHash(string(participant.EncryptionKeyFingerprint)) {
		return fmt.Errorf(
			"%w: participant %s has a malformed encryption key fingerprint", ErrInvalid, participant.SignerID)
	}
	if _, ok := seenEncryptionKeys[participant.EncryptionKeyFingerprint]; ok {
		return fmt.Errorf(
			"%w: encryption key fingerprint %q appears more than once",
			ErrInvalid,
			participant.EncryptionKeyFingerprint,
		)
	}
	seenEncryptionKeys[participant.EncryptionKeyFingerprint] = struct{}{}

	return nil
}

// validateProtocolBlock checks a block against protocol's own authoritative
// suite tables: the curve and the scheme must be the ones the suite selects,
// and the backend must name itself.
func validateProtocolBlock(block ProtocolBlock) error {
	curve, ok := protocol.CurveOf(block.Suite)
	if !ok || curve != block.Curve {
		return fmt.Errorf(
			"%w: suite %q does not use curve %q", ErrUnsupported, block.Suite, block.Curve)
	}

	if block.Scheme == "" || block.Backend == "" || block.BackendVersion == "" {
		return fmt.Errorf(
			"%w: protocol scheme, backend and backend_version are required", ErrInvalid)
	}

	scheme, ok := protocol.SchemeOf(block.Suite)
	if !ok || scheme != block.Scheme {
		return fmt.Errorf(
			"%w: suite %q does not use scheme %q", ErrUnsupported, block.Suite, block.Scheme)
	}

	return nil
}

func encodeProtocolBlock(block ProtocolBlock) []byte {
	return canonical.New().
		String(string(block.Suite)).
		String(string(block.Scheme)).
		String(string(block.Curve)).
		String(block.Backend).
		String(block.BackendVersion).
		Finish()
}

// validCanonicalHash reports whether value has the shape every Hash method in
// this module produces: "sha256:" followed by exactly 64 lowercase hex
// characters. Canonical encoding is byte-sensitive, so "sha256:AB..." and
// "sha256:ab..." name one digest but produce two different artifacts, and a
// validator looser than its producer is a divergence vector.
func validCanonicalHash(value string) bool {
	if !strings.HasPrefix(value, hashPrefix) {
		return false
	}

	digest := value[len(hashPrefix):]
	if len(digest) != hashHexLen {
		return false
	}

	for _, character := range digest {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}

	_, err := hex.DecodeString(digest)

	return err == nil
}

// validateAccountAttemptBinding is the check every attempt-scoped artifact
// shares: it names a real account, a real attempt, and the exact account
// manifest the attempt runs under.
func validateAccountAttemptBinding(
	accountID, attemptID uuid.UUID, accountManifestHash string,
) error {
	if accountID == uuid.Nil {
		return fmt.Errorf("%w: account_id is required", ErrInvalid)
	}
	if attemptID == uuid.Nil {
		return fmt.Errorf("%w: attempt_id is required", ErrInvalid)
	}
	if !validCanonicalHash(accountManifestHash) {
		return fmt.Errorf("%w: account_manifest_hash is malformed", ErrInvalid)
	}

	return nil
}

func encodeParticipant(participant Participant) []byte {
	return canonical.New().
		Bytes(participant.SignerID[:]).
		String(participant.Seat).
		String(string(participant.IdentityKeyFingerprint)).
		String(string(participant.EncryptionKeyFingerprint)).
		Finish()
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

// validateDistinctKeys refuses a version in which one fingerprint names two
// keys: every identity and encryption fingerprint of every participant must
// differ from every other fingerprint in the version, of either kind,
// including the participant's own other key.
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
// (ValidateSeat) and that no two hold the same one.
func validateVaultSeats(participants []Participant) error {
	seen := make(map[string]struct{}, len(participants))

	for _, participant := range participants {
		err := ValidateSeat(participant.Seat)
		if err != nil {
			return fmt.Errorf("participant %s: %w", participant.SignerID, err)
		}

		if _, ok := seen[participant.Seat]; ok {
			return fmt.Errorf("%w: seat %q appears more than once", ErrInvalid, participant.Seat)
		}

		seen[participant.Seat] = struct{}{}
	}

	return nil
}

// validateRuleOrder requires the access rule's Required and Optional lists in
// the order Canonical encodes them, ascending by signer id, as the roster is.
// Canonical sorts copies, so without this two values differing only in that
// order would share one hash.
func validateRuleOrder(rule accessrule.Rule) error {
	sorted := rule.Canonicalize()
	if !slices.Equal(rule.Required, sorted.Required) || !slices.Equal(rule.Optional, sorted.Optional) {
		return fmt.Errorf("%w: the access rule's member lists are not sorted by signer id", ErrInvalid)
	}

	return nil
}
