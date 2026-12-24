package vault

import (
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// KnownOrigin says how a participant became known to the node in a vault and
// matches vault_known_participants_origin_check: from a version on the
// node's chain (chain), or from a version the node's managers accepted
// (accepted_proposal), which also names the version it follows.
//
// ENUM(chain, accepted_proposal)
//
//go:generate go tool go-enum --values
type KnownOrigin string

// LiveKind names what keeps an acceptance of this node live: the managers'
// acceptance on an invitation, their confirmation of a version that removes
// this node, or an acceptance of a version the node knows only by its hash.
//
// ENUM(invitation, removal_record, hash_only)
type LiveKind string

// KnownParticipant is a participant the node knows from a vault, and is
// therefore no newcomer to it. PreviousVaultHash is set for the origin
// accepted_proposal only.
type KnownParticipant struct {
	SignerID              ids.SignerID
	IdentityFingerprint   identity.Fingerprint
	EncryptionFingerprint identity.Fingerprint
	Seat                  string
	Origin                KnownOrigin
	SourceVaultHash       string
	PreviousVaultHash     string
}

// RemovedParticipant is a participant the node knows was removed from the
// vault, with the version that removed it: a version of the node's chain, a
// version of the lineage a newcomer joined through or the proposal it joined
// with, or a withdrawn version one deeper than the node's current final
// version. A removed participant is never let back in.
type RemovedParticipant struct {
	SignerID              ids.SignerID
	IdentityFingerprint   identity.Fingerprint
	EncryptionFingerprint identity.Fingerprint
	RemovedByVaultHash    string
}

// Conflict is two versions of one depth that both claim to be final: the
// node's own final version and the conflicting one, each with its lineage
// entry as it was signed.
type Conflict struct {
	OwnVaultHash         string
	ConflictingVaultHash string
	Own                  artifacts.LineageEntry
	Conflicting          artifacts.LineageEntry
	RecordedAt           time.Time
}

// VaultConflict is a Conflict with the vault it was recorded in.
type VaultConflict struct {
	VaultID  ids.VaultID
	Conflict Conflict
}

// RemovalRecord is the managers' confirmation that a version removing this
// node may follow the previous version. There is at most one per previous
// version.
type RemovalRecord struct {
	PreviousVaultHash string
	RemovingVaultHash string
	RecordedAt        time.Time
}

// HashOnly is the node's own acceptance of a version it knows only by its
// hash. Sequence is set once a manifest with that hash was seen.
type HashOnly struct {
	VaultHash string
	Sequence  null.Null[uint64]
}

// Memory is everything the node knows about one vault: the row (nil when
// there is none), the chain of final versions (index = sequence, Chain[0] the
// first version read through VersionZero), every stored version with a
// sequence of 1 and above, their invitations, the participants it knows and
// the ones it removed, the conflicts it recorded, the managers' removal
// records and its hash-only acceptances.
//
// Its queries decide whether the node accepts a change of the vault proposed
// by a hub it does not trust, so each one answers on storage it does not
// understand (a broken chain or walk, a missing or a duplicated row) in the
// direction that grants nothing: no current final version, no lineage, an
// acceptance kept live on every previous version, a version withdrawn.
type Memory struct {
	Vault       *Vault
	Chain       []Version
	Versions    []Version
	Invitations []Invitation
	Known       []KnownParticipant
	Removed     []RemovedParticipant
	Conflicts   []Conflict
	Removals    []RemovalRecord
	HashOnly    []HashOnly
}

// LiveAcceptance is an acceptance of this node that still binds it: the
// version it accepted and the previous version it accepted it on. An empty
// PreviousVaultHash binds it on every previous version.
type LiveAcceptance struct {
	PreviousVaultHash string
	VaultHash         string
	Kind              LiveKind
}

// CurrentFinal is the node's current final version of the vault: the last
// version of its chain, at the depth the vault row records. It answers false
// when the vault is not on the node's chain (no row, a row in any state but
// accepted or joined, or a joined row whose chain ends at its first version),
// or when the chain is not one the memory understands:
// not exactly FinalSequence+1 links, a first link other than the vault row, a
// link out of sequence, not final, not following its predecessor, not stored
// as that final version, or a stored final version the chain leaves out.
func (m Memory) CurrentFinal() (Version, bool) {
	var none Version

	zero, onChain := VersionZero(m.Vault)
	if !onChain {
		return none, false
	}

	depth, ok := m.chainDepth()
	if !ok {
		return none, false
	}

	if !sameFirstLink(m.Chain[0], zero) {
		return none, false
	}

	for index := 1; index < len(m.Chain); index++ {
		if !m.storedChainLink(m.Chain[index], m.Chain[index-1].VaultHash, uint64(index)) {
			return none, false
		}
	}

	if m.storedFinals() != depth {
		return none, false
	}

	return m.Chain[depth], true
}

// WithdrawnForNode reports whether the version can no longer become final for
// this node: it is stored withdrawn, or the managers revoked their acceptance
// of it. A first version the managers rejected is withdrawn as well. A hash
// the memory holds more than once, or a first version in a state the package
// does not declare, answers withdrawn.
//
// A hash the memory does not hold at all is not withdrawn: a version the node
// never stored has not been withdrawn for it. The answer says nothing about
// existence, so a caller that needs a version that is stored and still able to
// become final establishes that it is stored separately.
func (m Memory) WithdrawnForNode(vaultHash string) bool {
	matches, withdrawn := m.versionsWithHash(vaultHash)
	if matches > 1 || withdrawn {
		return true
	}

	for _, invitation := range m.Invitations {
		if invitation.Revocation != nil && invitation.VaultHash == vaultHash {
			return true
		}
	}

	return false
}

// LiveAcceptances lists the acceptances that still bind the node: every
// invitation its managers accepted and did not revoke whose version is
// neither final nor withdrawn, bound on that version's previous version;
// every removal record, bound on its previous version; every hash-only
// acceptance, bound on every previous version. An accepted invitation whose
// version the memory does not hold exactly once is bound on every previous
// version: an acceptance the memory cannot place still counts.
func (m Memory) LiveAcceptances() []LiveAcceptance {
	var live []LiveAcceptance

	for _, invitation := range m.Invitations {
		acceptance, ok := m.liveInvitation(invitation)
		if ok {
			live = append(live, acceptance)
		}
	}

	for _, removal := range m.Removals {
		live = append(live, LiveAcceptance{
			PreviousVaultHash: removal.PreviousVaultHash,
			VaultHash:         removal.RemovingVaultHash,
			Kind:              LiveKindRemovalRecord,
		})
	}

	for _, hashOnly := range m.HashOnly {
		live = append(live, LiveAcceptance{
			PreviousVaultHash: "",
			VaultHash:         hashOnly.VaultHash,
			Kind:              LiveKindHashOnly,
		})
	}

	return live
}

// IsRemoved reports whether a version on the node's chain removed the
// participant from the vault.
func (m Memory) IsRemoved(id ids.SignerID) bool { return isRemoved(m.Removed, id) }

// NewcomerLineage reads back the lineage that leads a joining node to a
// stored proposal, root entry first: the first version the vault row holds,
// with the acceptances stored for it (none for a first version of the first
// layout, and none yet when they were not stored), then each provisional
// version on the way to the proposal's previous version. The walk starts at
// the proposal's previous hash and follows each
// provisional row's previous hash until it reaches the root, one sequence
// lower at each step. It answers false when the vault is not joining, the
// proposal is not stored exactly once as a proposal, or the walk does not
// reach the root at sequence 0 through provisional rows, each stored exactly
// once with its entry.
//
// The entries are returned as stored, not verified: whoever relies on the
// lineage verifies it again.
func (m Memory) NewcomerLineage(proposalHash string) ([]artifacts.LineageEntry, bool) {
	if m.Vault == nil || m.Vault.State != StateJoining {
		return nil, false
	}

	proposal, ok := m.storedVersion(proposalHash)
	if !ok || proposal.Status == VersionStatusProvisional || proposal.Sequence == 0 ||
		proposal.Sequence > MaxSequence {
		return nil, false
	}

	lineage := make([]artifacts.LineageEntry, proposal.Sequence)
	lineage[0] = *m.Vault.rootEntry()
	cursor := proposal.PreviousVaultHash

	for sequence := proposal.Sequence - 1; sequence > 0; sequence-- {
		entry, previous, found := m.provisionalEntry(cursor, sequence)
		if !found {
			return nil, false
		}

		lineage[sequence] = entry
		cursor = previous
	}

	if cursor != m.Vault.VaultHash {
		return nil, false
	}

	return lineage, true
}

// HasManagerDecision reports whether the managers decided anything in the
// vault: a decision on the first version in the vault row, or an invitation
// to a later version they accepted, rejected or revoked. The node's own
// rejection is not a manager decision.
func (m Memory) HasManagerDecision() bool {
	if m.Vault != nil && (m.Vault.Acceptance != nil ||
		m.Vault.State == StateAccepted || m.Vault.State == StateRejected) {
		return true
	}

	for _, invitation := range m.Invitations {
		if invitation.Manager != nil || invitation.Revocation != nil || invitation.State == InvitationStateAccepted {
			return true
		}
	}

	return false
}

// RetainsOwnRejection reports whether the vault holds a version the node
// rejected on its own that it must still remember at now: one whose deadline
// or rejection is not yet at or before RetentionCutoff(now). A rejection on a
// version the memory does not hold exactly once is remembered.
func (m Memory) RetainsOwnRejection(now time.Time) bool {
	for _, invitation := range m.Invitations {
		if invitation.NodeRejection == nil {
			continue
		}

		version, ok := m.storedVersion(invitation.VaultHash)
		if !ok || !OwnRejectionForgettable(version.ExpiresAt, invitation.NodeRejection.DecidedAt, now) {
			return true
		}
	}

	return false
}

// RootFixed reports whether a joining vault's first version, and the lineage
// entries its stored proposals rest on, must stay as they are at now: its
// managers decided something in the vault, or the node rejected on its own a
// proposal resting on them that it must still remember. A hub that sends
// another first version for the vault meanwhile is refused; an honest one
// never does. One that does delays this node's joining the vault until the
// retention has passed after the later of each such rejection and that
// proposal's deadline -- a rejection after a client stop can come long
// before the deadline -- and every new rejection of a proposal on the same
// first version starts that wait again.
func (m Memory) RootFixed(now time.Time) bool {
	return m.HasManagerDecision() || m.RetainsOwnRejection(now)
}

// chainDepth is the depth the vault row records for the node's chain, when
// the chain holds exactly that many links after the first version. A joined
// vault's first version is the root of the lineage the node joined through,
// a version it never took part in, so its depth is at least 1.
func (m Memory) chainDepth() (uint64, bool) {
	depth := m.Vault.FinalSequence
	if depth > MaxSequence || uint64(len(m.Chain)) != depth+1 {
		return 0, false
	}

	return depth, m.Vault.State != StateJoined || depth >= 1
}

// storedChainLink reports whether link is a final version at this sequence
// that follows previousHash, and is stored as exactly that.
func (m Memory) storedChainLink(link Version, previousHash string, sequence uint64) bool {
	if link.PreviousVaultHash != previousHash || link.Sequence != sequence || link.Status != VersionStatusFinal {
		return false
	}

	stored, ok := m.storedVersion(link.VaultHash)

	return ok && stored.PreviousVaultHash == link.PreviousVaultHash && stored.Sequence == link.Sequence &&
		stored.Status == VersionStatusFinal
}

// storedFinals counts the stored versions that are final.
func (m Memory) storedFinals() uint64 {
	var finals uint64

	for _, version := range m.Versions {
		if version.Status == VersionStatusFinal {
			finals++
		}
	}

	return finals
}

// versionsWithHash counts the versions with this hash, the first version
// included, and reports whether any of them is withdrawn.
func (m Memory) versionsWithHash(vaultHash string) (int, bool) {
	matches := 0
	withdrawn := false

	for _, version := range m.Versions {
		if version.VaultHash == vaultHash {
			matches++
			withdrawn = withdrawn || version.Status == VersionStatusWithdrawn
		}
	}

	if m.Vault != nil && m.Vault.VaultHash == vaultHash {
		matches++
		zero, _ := VersionZero(m.Vault)
		withdrawn = withdrawn || zero.Status == VersionStatusWithdrawn
	}

	return matches, withdrawn
}

// liveInvitation is the live acceptance an invitation carries, if any.
func (m Memory) liveInvitation(invitation Invitation) (LiveAcceptance, bool) {
	var none LiveAcceptance

	if invitation.Revocation != nil || !invitation.managerAccepted() {
		return none, false
	}

	version, ok := m.storedVersion(invitation.VaultHash)
	if !ok {
		return LiveAcceptance{PreviousVaultHash: "", VaultHash: invitation.VaultHash, Kind: LiveKindInvitation}, true
	}

	if version.Status == VersionStatusFinal || version.Status == VersionStatusWithdrawn {
		return none, false
	}

	return LiveAcceptance{
		PreviousVaultHash: version.PreviousVaultHash,
		VaultHash:         version.VaultHash,
		Kind:              LiveKindInvitation,
	}, true
}

// provisionalEntry is the entry of the provisional row with this hash at this
// sequence, and the hash it follows. It answers false for the root's hash, a
// row not stored exactly once, a row that is not provisional, has no entry or
// sits at another sequence.
func (m Memory) provisionalEntry(vaultHash string, sequence uint64) (artifacts.LineageEntry, string, bool) {
	var none artifacts.LineageEntry

	if vaultHash == m.Vault.VaultHash {
		return none, "", false
	}

	row, ok := m.storedVersion(vaultHash)
	if !ok || row.Entry == nil || row.Sequence != sequence || row.Status != VersionStatusProvisional {
		return none, "", false
	}

	return *row.Entry, row.PreviousVaultHash, true
}

// sameFirstLink reports whether the chain's first link is the first version
// the vault row holds.
func sameFirstLink(link, zero Version) bool {
	return link.VaultHash == zero.VaultHash && link.PreviousVaultHash == "" &&
		link.Sequence == 0 && link.Status == VersionStatusFinal
}

// storedVersion is the stored version with this hash, when the memory holds
// exactly one.
func (m Memory) storedVersion(vaultHash string) (Version, bool) {
	var found Version

	matches := 0

	for _, version := range m.Versions {
		if version.VaultHash == vaultHash {
			found = version
			matches++
		}
	}

	if matches != 1 {
		var none Version

		return none, false
	}

	return found, true
}
