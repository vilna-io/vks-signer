package vault

import (
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// InvitationState is the state of an invitation: accepted or rejected by the
// managers, rejected by the node itself, expired with no decision, or
// pending. For the invitation to a later version the database derives it from
// the invitation's decision columns.
//
// ENUM(pending, accepted, rejected, expired)
//
//go:generate go tool go-enum --values
type InvitationState string

// InvitationKind tells the invitation to a vault's first version (vault)
// from the invitation to a later version (replacement).
//
// ENUM(vault, replacement)
type InvitationKind string

// Invitation is this node's record of what its managers and the node itself
// decided on one version of a vault. The invitation to a vault's first
// version (kind vault) is read from the vault row; the invitation to a later
// version (kind replacement) is a row of its own, and only it can carry a
// revocation, the node's own rejection or an expiry notice.
//
// Manager is the managers' acceptance or rejection; Revocation the managers'
// revocation of their acceptance; NodeRejection the node's own signed
// rejection, at the deadline or after a client stop. A manager decision and
// the node's own rejection exclude each other. State is as the database
// derives it. ExpiredAt is set when the deadline passed with no decision, and
// ExpiryNotice holds the notice that the version expired, as it was received.
type Invitation struct {
	InvitationID  ids.InvitationID
	VaultID       ids.VaultID
	VaultHash     string
	Kind          InvitationKind
	State         InvitationState
	Manager       *StoredAcceptance
	NodeRejection *StoredAcceptance
	Revocation    *StoredAcceptance
	ExpiredAt     null.Null[time.Time]
	ExpiryNotice  *ExpiryNotice
	ExpiresAt     time.Time
	ReceivedAt    time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Latest is the decision the node answers with for this invitation: the
// revocation, else the node's own rejection, else the managers' decision, or
// nil when nothing was decided.
func (i Invitation) Latest() *StoredAcceptance {
	switch {
	case i.Revocation != nil:
		return i.Revocation
	case i.NodeRejection != nil:
		return i.NodeRejection
	default:
		return i.Manager
	}
}

// managerAccepted reports whether the invitation may carry the managers'
// acceptance: the database derives it as accepted, or it carries a manager
// decision the derived state does not call a rejection. An invitation whose
// columns disagree counts as accepted, so its acceptance stays live.
func (i Invitation) managerAccepted() bool {
	return i.State == InvitationStateAccepted || (i.Manager != nil && i.State != InvitationStateRejected)
}

// ExpiryNotice is the notice that a version expired: the version's lineage
// entry with the decisions it carried, as verified on receipt.
type ExpiryNotice struct {
	Entry      artifacts.LineageEntry
	ReceivedAt time.Time
}

// ShownState is where an invitation stands for the node's managers, as their
// list shows it. It adds final and withdrawn to the invitation's own state:
//
//   - pending: no decision of this signer, its deadline has not come by the
//     reader's clock, and the version is one the node could still take: it
//     follows the node's current final version one deeper in a vault with no
//     recorded conflict that the node still holds a seat in, or it is a
//     proposal of a vault the node is joining. That is not a promise that a
//     decision is accepted now: a live acceptance of another version on the
//     same previous version and the restore mark are refused when deciding;
//   - accepted: the managers accepted it and its version is neither final nor
//     withdrawn;
//   - rejected: this signer rejected it, its managers or the node on its own;
//   - expired: its deadline passed with no decision of this signer, on a
//     version the node could otherwise still take: recorded by the expiry
//     sweep, or not yet. A version the node first saw after its deadline is
//     shown so until the node's own rejection of it is stored;
//   - final: the node made its version final, whoever decided the invitation;
//   - withdrawn: its version is withdrawn, the managers revoked their
//     acceptance, or it is undecided and no longer one the node could take.
//
// The storage derives it, with one rule for the list, its filter and its
// count; nothing else derives it again.
//
// ENUM(pending, accepted, rejected, expired, final, withdrawn)
type ShownState string

// InvitationRow is one line of the managers' list of invitations, across the
// first versions of vaults and their later versions.
type InvitationRow struct {
	InvitationID ids.InvitationID
	Kind         InvitationKind
	VaultID      ids.VaultID
	VaultHash    string
	Sequence     uint64
	ShownState   ShownState
	ReceivedAt   time.Time
	ExpiresAt    time.Time
}

// InvitationQuery narrows the managers' list of invitations: to the shown
// states named (none: every state), and, when set, to one invitation id, to
// the invitations of one vault and to one kind. Now is the reader's clock,
// against which a pending invitation's deadline is judged.
type InvitationQuery struct {
	Shown        []ShownState
	InvitationID null.Null[ids.InvitationID]
	VaultID      null.Null[ids.VaultID]
	Kind         null.Null[InvitationKind]
	Now          time.Time
}

// InvitationDetail is one line of the managers' list with what the node
// stores about its version: the version's manifest, the manifest of the
// version it follows (none for a first version), and what this node decided
// on it and when, the revocation and the notice that the version expired.
//
// Decision is the node's own decision, its managers' or its own rejection
// alike: the two are one decision of this signer.
type InvitationDetail struct {
	Row          InvitationRow
	Manifest     artifacts.VaultManifest
	Previous     null.Null[artifacts.VaultManifest]
	Decision     null.Null[Decision]
	DecidedAt    null.Null[time.Time]
	RevokedAt    null.Null[time.Time]
	ExpiryNotice *ExpiryNotice
}
