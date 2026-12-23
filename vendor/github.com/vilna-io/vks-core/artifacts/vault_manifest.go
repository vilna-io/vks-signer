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

// The VaultManifest layouts this package accepts.
//
// Layout 1 is a single, immutable roster whose seats are derived from the
// signer ids. Layout 2 is one version in a vault's lineage: it records each
// participant's seat, its position in the lineage and what changed from its
// predecessor. A layout-1 manifest encodes exactly the bytes it always has,
// so its hash, and every acceptance of it, stay valid.
const (
	VaultManifestVersion1 uint64 = 1
	VaultManifestVersion2 uint64 = 2
)

// vaultManifestLayouts is the list Validate and DecodeVaultManifest accept.
//
//nolint:gochecknoglobals // accepted layout list, read by Validate and the decoder only
var vaultManifestLayouts = []uint64{VaultManifestVersion1, VaultManifestVersion2}

// ChangeKind is what a layout-2 vault version did relative to its
// predecessor.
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
// The cb-mpc party name is the participant's seat. In layout 1 it is not a
// field: it is a function of SignerID (PartyName below), so there is nothing
// for a hostile hub to disagree with, and Seat must be empty. In layout 2 the
// seat is stored, because a seat keeps its name when its holder changes; it
// is covered by the vault hash like every other field.
type Participant struct {
	SignerID uuid.UUID
	// Seat is the participant's seat in a layout-2 manifest; empty in
	// layout 1.
	Seat                     string
	IdentityKeyFingerprint   identity.Fingerprint
	EncryptionKeyFingerprint identity.Fingerprint
}

// PartyName is the seat, and so the cb-mpc party name, of a layout-1
// participant: "urn:vks:signer:" followed by its signer id. It is derived
// rather than stored so hub and signer cannot hold two different names for
// one participant. A layout-2 manifest that replaces holders of a layout-1
// vault keeps these names as its seats.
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
// A layout-2 manifest is one version of a vault: Sequence counts versions
// from 0, PreviousVaultHash is the hash of the version it succeeds, and
// Change says what happened. The three fields are zero in layout 1.
type VaultManifest struct {
	Version           uint64
	VaultID           uuid.UUID
	Sequence          uint64     // layout 2 only
	PreviousVaultHash string     // layout 2 only
	Change            ChangeKind // layout 2 only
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
// Version 2 selects the layout-2 encoding. Every other version is encoded in
// layout 1, which leaves out Sequence, PreviousVaultHash, Change and every
// participant's Seat; Validate refuses a layout-1 manifest that sets any of
// them, because the hash would not cover them.
func (m VaultManifest) Canonical() []byte {
	if m.Version == VaultManifestVersion2 {
		return m.canonicalV2()
	}

	return m.canonicalV1()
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

// SeatOf returns the seat signerID holds: in layout 1 the seat derived from
// the id (PartyName), in layout 2 the stored one. It reports false when the
// manifest does not name signerID or its layout is not supported. The answer
// is only meaningful for a manifest that passed Validate.
func (m VaultManifest) SeatOf(signerID uuid.UUID) (string, bool) {
	for _, participant := range m.Participants {
		if participant.SignerID != signerID {
			continue
		}

		switch m.Version {
		case VaultManifestVersion1:
			return PartyName(signerID), true
		case VaultManifestVersion2:
			return participant.Seat, participant.Seat != ""
		}

		return "", false
	}

	return "", false
}

// HolderOf returns the participant holding seat, exactly as the manifest
// stores it. In layout 1 that is the participant whose derived seat
// (PartyName of its SignerID) equals seat; in layout 2 the one whose stored
// Seat does. It reports false for an empty seat, a seat the manifest does not
// contain and an unsupported layout. The answer is only meaningful for a
// manifest that passed Validate.
func (m VaultManifest) HolderOf(seat string) (Participant, bool) {
	var none Participant

	if seat == "" {
		return none, false
	}

	for _, participant := range m.Participants {
		switch m.Version {
		case VaultManifestVersion1:
			if PartyName(participant.SignerID) == seat {
				return participant, true
			}
		case VaultManifestVersion2:
			if participant.Seat == seat {
				return participant, true
			}
		default:
			return none, false
		}
	}

	return none, false
}

// Validate checks the manifest layout, the roster and the access rule that
// covers it, and the invitation window; for layout 2 also the manifest's
// position in its lineage and its seats.
//
// The window check is structural, not a clock reading: this module is the one
// code hub and signer execute byte for byte identically, so whether the window
// has actually elapsed is the caller's business (see TransactionIntent.Validate).
func (m VaultManifest) Validate() error {
	if !slices.Contains(vaultManifestLayouts, m.Version) {
		return fmt.Errorf(
			"%w: vault manifest version %d, want one of %v", ErrUnsupported, m.Version, vaultManifestLayouts)
	}

	if m.Version == VaultManifestVersion2 {
		return m.validateV2()
	}

	return m.validateV1()
}

// canonicalV1 is the layout-1 encoding, unchanged since the layout was
// introduced: Version, VaultID, the participants sorted by SignerID (each
// SignerID and the two key fingerprints), AccessRule, CreatedAtUnixMs,
// ExpiresAtUnixMs.
func (m VaultManifest) canonicalV1() []byte {
	participants := sortedParticipants(m.Participants)

	return canonical.New().
		Uint64(m.Version).
		Bytes(m.VaultID[:]).
		Repeated(len(participants), func(i int, sub *canonical.Encoder) {
			sub.Nested(encodeParticipant(participants[i]))
		}).
		Nested(m.AccessRule.Canonical()).
		Int64(m.CreatedAtUnixMs).
		Int64(m.ExpiresAtUnixMs).
		Finish()
}

// validateV1 checks a layout-1 manifest. Its encoding leaves out every
// layout-2 field, so a value setting one would hash like a manifest that does
// not: such a value is refused rather than silently dropped.
func (m VaultManifest) validateV1() error {
	if m.Sequence != 0 || m.PreviousVaultHash != "" || m.Change != "" {
		return fmt.Errorf(
			"%w: a layout-1 vault manifest has no sequence, previous_vault_hash or change", ErrInvalid)
	}

	for _, participant := range m.Participants {
		if participant.Seat != "" {
			return fmt.Errorf(
				"%w: participant %s of a layout-1 vault manifest stores a seat", ErrInvalid, participant.SignerID)
		}
	}

	if m.VaultID == uuid.Nil {
		return fmt.Errorf("%w: vault_id is nil", ErrInvalid)
	}

	err := validateVaultParticipants(m.Participants)
	if err != nil {
		return err
	}

	return m.validateRuleAndWindow()
}

// validateRuleAndWindow checks the access rule against the roster and the
// invitation window, the last two checks of every layout.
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

func encodeParticipant(participant Participant) []byte {
	return canonical.New().
		Bytes(participant.SignerID[:]).
		String(string(participant.IdentityKeyFingerprint)).
		String(string(participant.EncryptionKeyFingerprint)).
		Finish()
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
