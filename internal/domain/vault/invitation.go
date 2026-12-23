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

// InvitationRow is one line of the managers' list of invitations, across the
// first versions of vaults and their later versions. ShownState is the state
// the list shows, which adds final and withdrawn to the invitation's own.
type InvitationRow struct {
	InvitationID ids.InvitationID
	Kind         InvitationKind
	VaultID      ids.VaultID
	VaultHash    string
	Sequence     uint64
	ShownState   string
	ReceivedAt   time.Time
	ExpiresAt    time.Time
}
