package artifacts

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// SignedVaultDecision is one participant's signed decision on a vault
// version, with the identity public key that signed it. The acceptance does
// not carry the key; VerifyVaultDecision checks it against the identity key
// fingerprint the version records for the signer.
type SignedVaultDecision struct {
	Acceptance        *VaultAcceptance
	IdentityPublicKey identity.PublicKey
}

// LineageEntry is one version of a vault with the acceptances that made it
// final.
//
// A layout-2 entry carries exactly one accepted decision per participant,
// ascending by signer id with no element nil. A layout-1 entry can only be
// the root of a lineage and carries no acceptances: its acceptances predate
// lineages and are not part of one.
//
// The entry's encoding has no layout number of its own: an entry exists only
// inside a layout-2 account certificate and changes only with that layout.
type LineageEntry struct {
	Manifest    VaultManifest
	Acceptances []SignedVaultDecision
}

// Canonical returns the entry's encoding: the manifest's canonical bytes,
// then the decisions sorted by signer id on a copy, each the acceptance's
// canonical bytes, its identity signature and the identity public key.
//
// It is total: a nil Acceptance sorts first and encodes as three empty
// fields, which DecodeLineageEntry refuses and VerifyAcceptances reports, so
// a nil decision never verifies.
func (e LineageEntry) Canonical() []byte {
	decisions := sortedDecisions(e.Acceptances)

	return canonical.New().
		Nested(e.Manifest.Canonical()).
		Repeated(len(decisions), func(i int, sub *canonical.Encoder) {
			sub.Nested(encodeSignedVaultDecision(decisions[i]))
		}).
		Finish()
}

func encodeSignedVaultDecision(decision SignedVaultDecision) []byte {
	if decision.Acceptance == nil {
		return canonical.New().Bytes(nil).Bytes(nil).Bytes(nil).Finish()
	}

	return canonical.New().
		Bytes(decision.Acceptance.Canonical()).
		Bytes(decision.Acceptance.IdentitySignature).
		Bytes(decision.IdentityPublicKey).
		Finish()
}

// sortedDecisions returns a copy of decisions ordered by signer id, nil
// acceptances first.
func sortedDecisions(decisions []SignedVaultDecision) []SignedVaultDecision {
	sorted := slices.Clone(decisions)
	slices.SortStableFunc(sorted, compareDecisions)

	return sorted
}

func compareDecisions(a, b SignedVaultDecision) int {
	switch {
	case a.Acceptance == nil && b.Acceptance == nil:
		return 0
	case a.Acceptance == nil:
		return -1
	case b.Acceptance == nil:
		return 1
	}

	return bytes.Compare(a.Acceptance.SignerID[:], b.Acceptance.SignerID[:])
}

// VerifyAcceptances checks the entry's decisions against its manifest. A
// layout-2 entry needs exactly one decision per participant, ascending by
// signer id, each an acceptance that passes VerifyVaultDecision. A layout-1
// entry needs none. Errors wrap ErrInvalid, or ErrSignatureInvalid for a
// signature that does not verify; another layout is ErrUnsupported.
//
// It does not validate the manifest or the lineage the entry belongs to: it
// says who accepted the version, not that the version is one to trust. Use
// VerifyLineage to trust a version.
func (e LineageEntry) VerifyAcceptances() error {
	switch e.Manifest.Version {
	case VaultManifestVersion1:
		if len(e.Acceptances) != 0 {
			return fmt.Errorf("%w: a layout-1 vault version carries %d acceptances, want none",
				ErrInvalid, len(e.Acceptances))
		}

		return nil
	case VaultManifestVersion2:
		return e.verifyAcceptancesV2()
	}

	return fmt.Errorf("%w: vault manifest version %d", ErrUnsupported, e.Manifest.Version)
}

func (e LineageEntry) verifyAcceptancesV2() error {
	participants := e.Manifest.Participants
	if len(e.Acceptances) != len(participants) {
		return fmt.Errorf("%w: %d decisions for %d participants", ErrInvalid,
			len(e.Acceptances), len(participants))
	}

	// One decision per participant: as many decisions as participants, each
	// by a participant (VerifyVaultDecision) and strictly ascending by signer
	// id, so no participant is counted twice.
	for i, decision := range e.Acceptances {
		err := VerifyVaultDecision(e.Manifest, decision)
		if err != nil {
			return fmt.Errorf("decision %d: %w", i, err)
		}

		if decision.Acceptance.Decision != DecisionAccepted {
			return fmt.Errorf("%w: signer %s decided %q, want %q", ErrInvalid,
				decision.Acceptance.SignerID, decision.Acceptance.Decision, DecisionAccepted)
		}

		if i > 0 && compareDecisions(e.Acceptances[i-1], decision) >= 0 {
			return fmt.Errorf("%w: decisions are not strictly ascending by signer id at signer %s", ErrInvalid,
				decision.Acceptance.SignerID)
		}
	}

	return nil
}

// VerifyVaultDecision checks that decision is a participant's authentic
// decision on version: the acceptance is present and valid, decides on the
// version's hash, is by one of its participants, and is signed by an
// identity key that is well formed, has the fingerprint the version records
// for that participant and verifies the signature. It does not judge the
// Decision itself: a verified rejection passes.
//
// It does not validate version or place it in a lineage: it says who decided
// on version, not that version is one to trust. VerifyLineage does that.
//
// Errors wrap ErrInvalid (or ErrUnsupported for the acceptance's layout),
// and ErrSignatureInvalid for a signature that does not verify. A
// well-formed identity key that is not the one version records for the
// signer is also ErrSignatureInvalid: whatever it verifies is not that
// participant's signature. A malformed key is ErrInvalid.
func VerifyVaultDecision(version VaultManifest, decision SignedVaultDecision) error {
	acceptance := decision.Acceptance
	if acceptance == nil {
		return fmt.Errorf("%w: the decision has no acceptance", ErrInvalid)
	}

	err := acceptance.Validate()
	if err != nil {
		return err
	}

	if acceptance.VaultHash != version.Hash() {
		return fmt.Errorf("%w: signer %s decided on another vault version", ErrInvalid, acceptance.SignerID)
	}

	participant, ok := participantByID(version, acceptance.SignerID)
	if !ok {
		return fmt.Errorf("%w: signer %s is not a participant of the vault version", ErrInvalid, acceptance.SignerID)
	}

	err = decision.IdentityPublicKey.Valid()
	if err != nil {
		return fmt.Errorf("%w: signer %s identity public key: %w", ErrInvalid, acceptance.SignerID, err)
	}

	if decision.IdentityPublicKey.Fingerprint() != participant.IdentityKeyFingerprint {
		return fmt.Errorf("%w: signer %s identity public key is not the one the vault version records",
			ErrSignatureInvalid, acceptance.SignerID)
	}

	return acceptance.Verify(decision.IdentityPublicKey)
}

func participantByID(m VaultManifest, signerID uuid.UUID) (Participant, bool) {
	for _, participant := range m.Participants {
		if participant.SignerID == signerID {
			return participant, true
		}
	}

	return Participant{SignerID: uuid.Nil, Seat: "", IdentityKeyFingerprint: "", EncryptionKeyFingerprint: ""}, false
}

// LineagePart names the part of VerifyLineage a lineage failed.
type LineagePart string

const (
	// LineagePartContinuity: the list is not one unbroken chain of valid
	// versions of one vault from its first version.
	LineagePartContinuity LineagePart = "continuity"
	// LineagePartAcceptances: a layout-2 version is not accepted, under
	// verified signatures, by every one of its participants.
	LineagePartAcceptances LineagePart = "acceptances"
	// LineagePartInvariants: a version is not a valid successor of the one
	// before it (CheckSuccessor).
	LineagePartInvariants LineagePart = "invariants"
	// LineagePartFreshness: a new holder of a seat is, or reuses a key of,
	// a participant of an earlier version.
	LineagePartFreshness LineagePart = "freshness"
)

// LineageError is the refusal of VerifyLineage: the part that failed, the
// entry it failed at (-1 for the list as a whole) and the cause. It unwraps
// to the cause, which wraps ErrInvalid, ErrUnsupported (a manifest or
// acceptance of a layout this package does not know) or ErrSignatureInvalid;
// for the invariants part it is a *SuccessorError.
type LineageError struct {
	Index int
	Part  LineagePart
	Err   error
}

// Error returns the part, the entry and the cause.
func (e *LineageError) Error() string {
	if e.Index < 0 {
		return fmt.Sprintf("vault lineage %s: %v", e.Part, e.Err)
	}

	return fmt.Sprintf("vault lineage %s at version %d: %v", e.Part, e.Index, e.Err)
}

// Unwrap returns the cause.
func (e *LineageError) Unwrap() error { return e.Err }

// lineageError builds the refusal of one part. It returns error, not
// *LineageError, so the parts can only ever return an untyped nil.
func lineageError(part LineagePart, index int, err error) error {
	return &LineageError{Index: index, Part: part, Err: err}
}

// VerifyLineage checks that entries is a consistent lineage of one vault:
// the chain holds together from its first entry, and every layout-2 version
// in it was accepted, under verified signatures, by all of that version's
// own participants. It runs four parts in order and returns the first
// failure as a *LineageError:
//
//   - continuity: 1 to MaxLineageLength entries, each manifest valid; the
//     first is a layout-1 manifest carrying no acceptances or a layout-2
//     created version; every later one is a layout-2 version of the same
//     vault whose sequence is its index and which names the hash of the
//     entry before it as its predecessor;
//   - acceptances: the first entry, if layout 1, carries no acceptances, and
//     every layout-2 version carries one verified acceptance by each of its
//     participants (VerifyAcceptances);
//   - invariants: every version is a valid successor of the one before it
//     (CheckSuccessor);
//   - freshness: every holder that a version puts on a seat, other than the
//     unchanged holder of that seat in the version before, has a signer id
//     no earlier version names, and neither of its key fingerprints equals
//     any key fingerprint, of either kind, of any earlier version. A former
//     participant can therefore never return, on its own seat or another.
//
// What a verified lineage does not prove stays with the caller:
//
//   - that the first entry is the vault's genuine first version. Anyone can
//     build a self-consistent chain from participants they made up, and a
//     layout-1 first entry carries no acceptances, so the lineage does not
//     authenticate it at all. The caller anchors the first entry, for
//     example against a version it accepted itself or a vault hash it trusts;
//   - that the last entry is the version the caller expects. Every prefix of
//     a genuine lineage verifies too, so the caller compares the last entry
//     with the current version it knows of.
//
// The decision time inside each acceptance is the participant's own signed
// claim; it is recorded and not judged.
//
// The successor conditions applied between neighbours, including the
// smallest-signing-set bound (MinSigningSetSize) and the acceptance window
// limit (RevisionMaxWindowMs), are part of this lineage layout. Relaxing them
// would let a weaker lineage verify, and tightening them would make lineages
// that verified before stop verifying, so neither can change without a new
// vault manifest layout and a new layout of every artifact that carries a
// lineage.
//
// VerifyLineage reads no clock.
func VerifyLineage(entries []LineageEntry) error {
	parts := []func([]LineageEntry) error{
		verifyLineageContinuity,
		verifyLineageAcceptances,
		verifyLineageInvariants,
		verifyLineageFreshness,
	}

	for _, part := range parts {
		err := part(entries)
		if err != nil {
			return err
		}
	}

	return nil
}

func verifyLineageContinuity(entries []LineageEntry) error {
	if len(entries) == 0 || len(entries) > MaxLineageLength {
		return lineageError(LineagePartContinuity, -1, fmt.Errorf(
			"%w: a lineage has %d versions, want between 1 and %d", ErrInvalid, len(entries), MaxLineageLength))
	}

	for i, entry := range entries {
		err := entry.Manifest.Validate()
		if err != nil {
			return lineageError(LineagePartContinuity, i, err)
		}

		if i == 0 {
			err = checkLineageRoot(entry)
		} else {
			err = checkLineageLink(entries[i-1].Manifest, entry.Manifest, i)
		}

		if err != nil {
			return lineageError(LineagePartContinuity, i, err)
		}
	}

	return nil
}

// checkLineageRoot accepts a layout-1 manifest without acceptances or a
// layout-2 created version.
func checkLineageRoot(root LineageEntry) error {
	switch {
	case root.Manifest.Version == VaultManifestVersion1 && len(root.Acceptances) != 0:
		return fmt.Errorf("%w: a layout-1 lineage root carries %d acceptances, want none",
			ErrInvalid, len(root.Acceptances))
	case root.Manifest.Version == VaultManifestVersion2 && root.Manifest.Change != ChangeCreated:
		return fmt.Errorf("%w: the lineage root is a %q version, want %q", ErrInvalid,
			root.Manifest.Change, ChangeCreated)
	}

	return nil
}

// checkLineageLink checks that next, at index, directly follows previous.
func checkLineageLink(previous, next VaultManifest, index int) error {
	// A layout-1 manifest always has sequence 0, so the sequence check
	// would refuse one here as well; the layout is named first so that no
	// other layout can ever follow the root.
	switch {
	case next.Version != VaultManifestVersion2:
		return fmt.Errorf("%w: a later lineage version has layout %d, want %d", ErrInvalid,
			next.Version, VaultManifestVersion2)
	case next.VaultID != previous.VaultID:
		return fmt.Errorf("%w: version of vault %s in the lineage of vault %s", ErrInvalid,
			next.VaultID, previous.VaultID)
	case next.Sequence != uint64(index): //nolint:gosec // index is between 1 and MaxLineageLength-1
		return fmt.Errorf("%w: version has sequence %d, want %d", ErrInvalid, next.Sequence, index)
	case next.PreviousVaultHash != previous.Hash():
		return fmt.Errorf("%w: version does not name the hash of the version before it", ErrInvalid)
	}

	return nil
}

func verifyLineageAcceptances(entries []LineageEntry) error {
	for i, entry := range entries {
		// Only the first entry may be layout 1, and it then carries no
		// acceptances. Checked here as well as in continuity, so the part
		// is correct when it runs on its own.
		if i > 0 && entry.Manifest.Version == VaultManifestVersion1 {
			return lineageError(LineagePartAcceptances, i, fmt.Errorf(
				"%w: a layout-1 vault version after the first is not accepted by anyone", ErrInvalid))
		}

		err := entry.VerifyAcceptances()
		if err != nil {
			return lineageError(LineagePartAcceptances, i, err)
		}
	}

	return nil
}

func verifyLineageInvariants(entries []LineageEntry) error {
	for i := 1; i < len(entries); i++ {
		err := CheckSuccessor(entries[i-1].Manifest, entries[i].Manifest)
		if err != nil {
			return lineageError(LineagePartInvariants, i, err)
		}
	}

	return nil
}

func verifyLineageFreshness(entries []LineageEntry) error {
	knownIDs := map[uuid.UUID]struct{}{}
	knownKeys := map[identity.Fingerprint]struct{}{}

	for i, entry := range entries {
		if i > 0 {
			err := checkFreshHolders(entries[i-1].Manifest, entry.Manifest, knownIDs, knownKeys)
			if err != nil {
				return lineageError(LineagePartFreshness, i, err)
			}
		}

		for _, participant := range entry.Manifest.Participants {
			knownIDs[participant.SignerID] = struct{}{}
			knownKeys[participant.IdentityKeyFingerprint] = struct{}{}
			knownKeys[participant.EncryptionKeyFingerprint] = struct{}{}
		}
	}

	return nil
}

// checkFreshHolders refuses a holder of next that is not the unchanged
// holder of its seat in previous and whose signer id or either key
// fingerprint is already known from an earlier version.
func checkFreshHolders(
	previous, next VaultManifest, knownIDs map[uuid.UUID]struct{}, knownKeys map[identity.Fingerprint]struct{},
) error {
	for _, participant := range next.Participants {
		if held, ok := previous.HolderOf(participant.Seat); ok && sameHolder(held, participant) {
			continue
		}

		err := checkUnknownHolder(participant, knownIDs, knownKeys)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkUnknownHolder refuses a participant whose signer id or either key
// fingerprint is known. knownKeys holds both fingerprint kinds together, so
// a fingerprint reused as the other kind is refused as well.
func checkUnknownHolder(
	participant Participant, knownIDs map[uuid.UUID]struct{}, knownKeys map[identity.Fingerprint]struct{},
) error {
	if _, known := knownIDs[participant.SignerID]; known {
		return fmt.Errorf("%w: seat %q: signer %s is a participant of an earlier version", ErrInvalid,
			participant.Seat, participant.SignerID)
	}

	for _, fingerprint := range []identity.Fingerprint{
		participant.IdentityKeyFingerprint, participant.EncryptionKeyFingerprint,
	} {
		if _, known := knownKeys[fingerprint]; known {
			return fmt.Errorf("%w: seat %q: key fingerprint %q belongs to a participant of an earlier version",
				ErrInvalid, participant.Seat, fingerprint)
		}
	}

	return nil
}
