package vault

import (
	"time"

	"github.com/vilna-io/vks-core/artifacts"
)

// The bounds on what a hub can make this node keep about a vault, and the
// delays the node waits by its own clock. Every table fed by hub input has
// one of these bounds, enforced by the transaction that inserts.
const (
	// RevocationDelay is how long after a version's deadline, by the node's
	// clock, the managers must wait before they may revoke their acceptance
	// of it.
	RevocationDelay = 20 * time.Minute

	// LineageRequestInterval is the shortest interval between two requests
	// for a vault's lineage within one hub session.
	LineageRequestInterval = 60 * time.Second

	// MaxUndecidedPerPredecessor is how many versions with no decision of
	// either kind are kept per vault and previous version; the oldest is
	// evicted to make room, so a new version is never refused for lack of it.
	MaxUndecidedPerPredecessor = 8

	// MaxUndecidedJoining is how many vaults this node is joining with no
	// decision of either kind it keeps; the oldest is evicted.
	MaxUndecidedJoining = 16

	// MaxOwnRejectionsPerPredecessor is how many versions the node itself
	// rejected it keeps per vault and previous version. With no room left the
	// node does not sign another rejection there.
	MaxOwnRejectionsPerPredecessor = 8

	// MaxRejectedNewcomerProposals is how many proposals the node rejected on
	// its own it keeps, across every vault it is joining whose managers have
	// decided nothing.
	MaxRejectedNewcomerProposals = 16

	// OwnRejectionRetention is how far in the past both a version's deadline
	// and the node's own rejection of it must lie before the rejection may be
	// evicted. The margin covers a node clock that steps back across the
	// deadline: a rejection forgotten too early could be followed by a manager
	// acceptance of the same version.
	OwnRejectionRetention = 24 * time.Hour

	// MaxHeldLineages is how many verified lineages the node holds for
	// versions that have not arrived yet: one per vault, the oldest evicted.
	MaxHeldLineages = 16

	// MaxConflictsPerVault is how many conflicting final versions the node
	// records per vault.
	MaxConflictsPerVault = 8

	// MaxSequence is the deepest version the node stores: a lineage holds at
	// most artifacts.MaxLineageLength versions, the first of them sequence 0.
	MaxSequence = artifacts.MaxLineageLength - 1

	// MaxManifestCanonicalBytes is the longest canonical vault manifest a
	// relay frame may carry. The largest manifest the core accepts -- five
	// participants under the longest seat names -- is about 1.3 KB, so the
	// bound refuses only bytes no genuine version can be, and does so before
	// anything decodes, hashes or verifies them.
	MaxManifestCanonicalBytes = 4096

	// MaxDecisionCanonicalBytes is the longest canonical vault decision -- an
	// acceptance or a rejection of one version -- a relay frame may carry. A
	// genuine one is about 120 bytes: a layout number, a version hash, a
	// signer id, the decision word and a timestamp.
	MaxDecisionCanonicalBytes = 1024

	// MaxOwnDecisions is the most decisions one relay frame returning this
	// node's own decisions of a vault may carry, as the relay contract fixes
	// it. The node has no tighter bound of its own: the list is every
	// decision it made in that vault, and the contract's limit keeps the
	// frame within the transport's message size.
	MaxOwnDecisions = 1024
)
