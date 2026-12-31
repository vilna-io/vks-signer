package vault

import (
	"bytes"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// What the node's managers read about a vault and its invitations, taken
// from the node's own memory of the vault. Nothing here judges a version:
// where an invitation stands is the storage's one rule (ShownState), and
// whether a version may follow another is the evaluator's.

// ManifestOf is the manifest of a version the memory holds exactly once: the
// first version from the vault row, a later version from its own row.
func (m Memory) ManifestOf(vaultHash string) (artifacts.VaultManifest, bool) {
	var none artifacts.VaultManifest

	matches, _ := m.versionsWithHash(vaultHash)
	if matches != 1 {
		return none, false
	}

	if m.Vault != nil && m.Vault.VaultHash == vaultHash {
		return m.Vault.Manifest, true
	}

	version, ok := m.storedVersion(vaultHash)

	return version.Manifest, ok
}

// Manifests is ManifestOf for every hash at once: the manifest of each
// version the memory holds exactly once, by hash. A caller that looks up many
// versions builds it once instead of scanning the memory for each.
func (m Memory) Manifests() map[string]artifacts.VaultManifest {
	counts := make(map[string]int, len(m.Versions)+1)
	for _, version := range m.Versions {
		counts[version.VaultHash]++
	}

	if m.Vault != nil {
		counts[m.Vault.VaultHash]++
	}

	manifests := make(map[string]artifacts.VaultManifest, len(counts))

	for _, version := range m.Versions {
		if counts[version.VaultHash] == 1 {
			manifests[version.VaultHash] = version.Manifest
		}
	}

	if m.Vault != nil && counts[m.Vault.VaultHash] == 1 {
		manifests[m.Vault.VaultHash] = m.Vault.Manifest
	}

	return manifests
}

// ShownVersion is the version the vault is shown at to the node's managers,
// with the seat the node holds there: for a vault the node is a member of,
// its current final version; for a vault that replaced the node, the last
// version of its chain that seats it; otherwise -- a vault still at its first
// decision, or a chain the memory does not understand -- the first version
// the vault row holds. It answers false when there is no row, or when the
// version shown gives the node no seat.
func (m Memory) ShownVersion(self ids.SignerID) (Version, string, bool) {
	var none Version

	first, _ := VersionZero(m.Vault)
	if m.Vault == nil {
		return none, "", false
	}

	shown := first

	current, inForce := m.CurrentFinal()

	switch {
	case inForce && m.Vault.Membership == MembershipMember:
		shown = current
	case inForce && m.Vault.Membership == MembershipReplaced:
		for _, version := range slices.Backward(m.Chain) {
			if _, seated := version.Manifest.SeatOf(self.UUID()); seated {
				shown = version

				break
			}
		}
	default:
		// Every other vault is shown at its first version.
	}

	seat, seated := shown.Manifest.SeatOf(self.UUID())
	if !seated {
		return none, "", false
	}

	return shown, seat, true
}

// RemovedByAcceptances names, ascending by signer id, every participant that
// a version this node's managers accepted removes from the vault: a later
// version whose invitation they accepted, revoked or not, and a version they
// confirmed removes this node (a removal record). Both are the node's own
// records; nothing a hub sent counts unless the managers decided on it.
//
// A version is judged against the version it follows, which the memory
// holds for every such decision. When it does not (a decision names a
// version or a previous version the memory does not hold exactly once) the
// answer is ErrIncompleteMemory, so a caller never reads "no participant" for
// "unknown".
func (m Memory) RemovedByAcceptances() ([]ids.SignerID, error) {
	accepted, err := m.removedByAcceptedInvitations()
	if err != nil {
		return nil, err
	}

	recorded, err := m.removedByRemovalRecords()
	if err != nil {
		return nil, err
	}

	removed := slices.Concat(accepted, recorded)
	result := make([]ids.SignerID, 0, len(removed))

	for _, participant := range removed {
		result = append(result, ids.SignerID(participant.SignerID))
	}

	slices.SortFunc(result, func(a, b ids.SignerID) int {
		left, right := a.UUID(), b.UUID()

		return bytes.Compare(left[:], right[:])
	})

	return slices.Compact(result), nil
}

// removedByAcceptedInvitations is what every later version the managers
// accepted removes, revoked or not.
func (m Memory) removedByAcceptedInvitations() ([]artifacts.Participant, error) {
	var removed []artifacts.Participant

	for _, invitation := range m.Invitations {
		if !invitation.managerAccepted() {
			continue
		}

		version, ok := m.storedVersion(invitation.VaultHash)
		if !ok {
			return nil, werr.Wrapf(ErrIncompleteMemory, "an accepted version is not stored exactly once")
		}

		participants, err := m.removedFollowing(version, version.PreviousVaultHash)
		if err != nil {
			return nil, err
		}

		removed = append(removed, participants...)
	}

	return removed, nil
}

// removedByRemovalRecords is what every version the managers confirmed
// removes this node removes.
func (m Memory) removedByRemovalRecords() ([]artifacts.Participant, error) {
	var removed []artifacts.Participant

	for _, record := range m.Removals {
		version, ok := m.storedVersion(record.RemovingVaultHash)
		if !ok {
			return nil, werr.Wrapf(ErrIncompleteMemory, "a removal record names a version that is not stored")
		}

		participants, err := m.removedFollowing(version, record.PreviousVaultHash)
		if err != nil {
			return nil, err
		}

		removed = append(removed, participants...)
	}

	return removed, nil
}

// removedFollowing is what version removes from the version it follows,
// which the decision names as previousHash and the memory holds exactly once.
func (m Memory) removedFollowing(version Version, previousHash string) ([]artifacts.Participant, error) {
	if version.PreviousVaultHash != previousHash {
		return nil, werr.Wrapf(ErrIncompleteMemory, "a decision names a version that follows another one")
	}

	previous, ok := m.ManifestOf(previousHash)
	if !ok {
		return nil, werr.Wrapf(ErrIncompleteMemory, "the version a decided version follows is not stored")
	}

	return RemovedBy(previous, version.Manifest), nil
}

// InvitationDetail reads what the memory holds about one line of the
// managers' list. The line is the storage's; the memory must be the line's
// vault's, read in the same consistent read.
//
// For the first version of a vault the detail comes from the vault row: its
// manifest, and the managers' decision its state records. For a later
// version it comes from the version's row and its invitation: the manifest,
// the manifest of the version it follows, the decision (the managers', or the
// node's own rejection), the revocation and the expiry notice.
//
// A line the memory cannot place -- another vault, a version or invitation
// not stored exactly once, a previous version it does not hold -- is
// ErrIncompleteMemory: the line is not shown with less than the node holds.
func (m Memory) InvitationDetail(row InvitationRow) (InvitationDetail, error) {
	if m.Vault == nil || m.Vault.VaultID != row.VaultID {
		return InvitationDetail{}, werr.Wrapf(ErrIncompleteMemory, "the invitation's vault is not this memory's")
	}

	switch row.Kind {
	case InvitationKindVault:
		return m.firstVersionDetail(row)
	case InvitationKindReplacement:
		return m.laterVersionDetail(row)
	default:
		return InvitationDetail{}, werr.Wrapf(ErrIncompleteMemory, "invitation kind %q is not declared", row.Kind)
	}
}

func (m Memory) firstVersionDetail(row InvitationRow) (InvitationDetail, error) {
	if m.Vault.VaultHash != row.VaultHash || row.Sequence != 0 {
		return InvitationDetail{}, werr.Wrapf(ErrIncompleteMemory, "the first version is not the vault row's")
	}

	detail := InvitationDetail{
		Row: row, Manifest: m.Vault.Manifest, Previous: null.Null[artifacts.VaultManifest]{},
		Decision: null.Null[Decision]{}, DecidedAt: null.Null[time.Time]{}, RevokedAt: null.Null[time.Time]{},
		ExpiryNotice: nil,
	}

	// Only an accepted or a rejected row carries this signer's decision on
	// its first version; every other state, one the package does not declare
	// included, carries none.
	if m.Vault.State == StateAccepted || m.Vault.State == StateRejected {
		detail.Decision = null.From(Decision(m.Vault.State))
		detail.DecidedAt = m.Vault.DecidedAt
	}

	return detail, nil
}

func (m Memory) laterVersionDetail(row InvitationRow) (InvitationDetail, error) {
	var none InvitationDetail

	invitation, ok := m.invitationByID(row.InvitationID)
	if !ok || invitation.VaultHash != row.VaultHash {
		return none, werr.Wrapf(ErrIncompleteMemory, "the invitation is not stored exactly once")
	}

	version, ok := m.storedVersion(row.VaultHash)
	if !ok || version.Sequence != row.Sequence {
		return none, werr.Wrapf(ErrIncompleteMemory, "the invitation's version is not stored exactly once")
	}

	previous, ok := m.ManifestOf(version.PreviousVaultHash)
	if !ok {
		return none, werr.Wrapf(ErrIncompleteMemory, "the version the invitation's version follows is not stored")
	}

	decision, decidedAt, err := decisionOf(invitation)
	if err != nil {
		return none, err
	}

	detail := InvitationDetail{
		Row: row, Manifest: version.Manifest, Previous: null.From(previous),
		Decision: decision, DecidedAt: decidedAt, RevokedAt: null.Null[time.Time]{},
		ExpiryNotice: invitation.ExpiryNotice,
	}

	if invitation.Revocation != nil {
		detail.RevokedAt = null.From(invitation.Revocation.DecidedAt)
	}

	return detail, nil
}

// decisionOf is this signer's decision on a later version and when it was
// recorded: the node's own rejection, or the managers' acceptance or
// rejection as the invitation's state records it. A manager decision the
// state does not name is a storage fault.
func decisionOf(invitation Invitation) (null.Null[Decision], null.Null[time.Time], error) {
	none, never := null.Null[Decision]{}, null.Null[time.Time]{}

	switch {
	case invitation.NodeRejection != nil:
		return null.From(DecisionRejected), null.From(invitation.NodeRejection.DecidedAt), nil
	case invitation.Manager == nil:
		return none, never, nil
	case invitation.State == InvitationStateAccepted:
		return null.From(DecisionAccepted), null.From(invitation.Manager.DecidedAt), nil
	case invitation.State == InvitationStateRejected:
		return null.From(DecisionRejected), null.From(invitation.Manager.DecidedAt), nil
	default:
		return none, never, werr.Wrapf(ErrIncompleteMemory,
			"the managers' decision disagrees with the invitation's state")
	}
}

// invitationByID is the invitation to a later version with this id, when the
// memory holds exactly one.
func (m Memory) invitationByID(id ids.InvitationID) (Invitation, bool) {
	var found Invitation

	matches := 0

	for _, invitation := range m.Invitations {
		if invitation.InvitationID == id {
			found = invitation
			matches++
		}
	}

	return found, matches == 1
}
