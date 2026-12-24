package vault

import "slices"

// Handling says what the node did with one frame a hub sent about a later
// version of a vault, about a vault's lineage, about where a version stands
// or about the node's own earlier decisions in a vault:
//
//   - stored_pending: a version stored with an invitation nobody decided: a
//     considered version for its managers, or one whose deadline had passed
//     when it arrived, which the node rejects on its own at its next deadline
//     sweep;
//   - answered_stored: a version the node stored before, answered with the
//     latest decision on it (none while it is undecided) and judged no
//     further;
//   - hash_only_updated: a version the node knew only by the hash of its own
//     acceptance, whose depth is now recorded;
//   - no_room: a version the bound on stored versions left no room for;
//   - refused: a version the node does not show; Reason says which rule;
//   - deferred: a version that waits while another acceptance of the node
//     binds it; Reason says which rule;
//   - lineage_requested: a version the node cannot judge without the vault's
//     lineage, which it asked the hub for;
//   - lineage_held: a lineage kept until the version it leads to arrives;
//   - lineage_applied: a lineage placed against the node's own chain;
//     Changes and Replaced say what it did;
//   - decisions_applied: the node's own decisions, verified and taken back;
//   - notice_applied: a notice of where a version stands, proven by the
//     decisions in it the node verified and acted on against its chain;
//     Changes and Replaced say what it did;
//   - expiry_recorded: a notice that a version expired before all its
//     participants accepted it, kept with its invitation;
//   - removal_offer_stored: a version that removes this node from the
//     vault, kept for its managers to confirm;
//   - hash_only_cleared: a verified rejection of a version the node knew
//     only by the hash of its own acceptance, which it let go;
//   - rejected_by_node: a version the node rejected on its own, at its
//     deadline or after the client stopped the revision, within the bound on
//     such rejections; Answer is the rejection as stored;
//   - no_rejection_slot: a version the node would have rejected on its own,
//     but the bound on such rejections left no room: nothing was signed;
//   - dropped: a frame the node acts on in no way; Drop says why;
//   - ignored: a frame the node does not read at all.
//
// ENUM(
// stored_pending,
// answered_stored,
// hash_only_updated,
// no_room,
// refused,
// deferred,
// lineage_requested,
// lineage_held,
// lineage_applied,
// decisions_applied,
// notice_applied,
// expiry_recorded,
// removal_offer_stored,
// hash_only_cleared,
// rejected_by_node,
// no_rejection_slot,
// dropped,
// ignored
// )
//
//go:generate go tool go-enum --values
type Handling string

// DropReason says why the node acted in no way on a frame:
//
//   - undecodable: the frame's artifacts do not decode;
//   - unverified: the lineage does not verify;
//   - other_vault: the lineage is of another vault than the frame names;
//   - root_layout: the lineage's first version is of no form a first version
//     takes: neither of the first layout nor a created version (IsFirstVersion);
//   - root_mismatch: the lineage starts at another first version than the
//     one the node's managers decided on, or than the one a proposal the
//     node rejected on its own, and must still remember, rests on;
//   - live_acceptance: the node joining the vault already holds a live
//     acceptance in it;
//   - not_joinable: the node holds the vault in a state no lineage changes;
//   - held_lineage_busy: another unit was changing the lineage held for the
//     vault; nothing was held, and the next delivery tries again;
//   - entry_stored: a lineage entry is stored as a version of its own;
//   - version_stored: the version is stored already with no invitation of
//     its own: as a lineage entry, a final version or a removal offer;
//   - no_vault: an expired version, or a notice, for a vault the node holds
//     no row of;
//   - lineage_not_held: an expired version of a vault the node is joining
//     that follows a version the vault does not hold;
//   - unproven: the decisions in a notice that the node verified do not
//     prove what the notice says;
//   - unplaced: the version the notice is about stands nowhere the outcome
//     changes anything for the node: not stored, not one the node's chain
//     can take, or not a proposal the node may join through;
//   - not_offered: a proposed version that is not the next version after
//     the node's current one, does not follow it validly, or does not
//     remove this node from it.
//
// ENUM(
// undecodable,
// unverified,
// other_vault,
// root_layout,
// root_mismatch,
// live_acceptance,
// not_joinable,
// held_lineage_busy,
// entry_stored,
// version_stored,
// no_vault,
// lineage_not_held,
// unproven,
// unplaced,
// not_offered
// )
type DropReason string

// Handled is what the node did with one frame about a vault's versions.
// Reason is set for refused and deferred, and for lineage_requested the rule
// that asked; Drop for dropped; Answer for answered_stored when a decision is
// stored, and for rejected_by_node; Changes and Replaced for lineage_applied
// and notice_applied.
type Handled struct {
	Handling Handling
	Reason   Reason
	Drop     DropReason
	Answer   *StoredAcceptance
	Changes  []ChainChange
	Replaced bool
}

// Quiet reports whether the outcome is one the node expects in ordinary
// work and needs no line of its own: something was stored or answered, a
// lineage was asked for or placed without a conflict or a lost seat, or the
// node's own decisions were taken back, or a notice was acted on without a
// conflict or a lost seat, or the node rejected a version on its own.
func (h Handled) Quiet() bool {
	switch h.Handling {
	case HandlingStoredPending, HandlingAnsweredStored, HandlingHashOnlyUpdated,
		HandlingLineageRequested, HandlingLineageHeld, HandlingDecisionsApplied, HandlingExpiryRecorded,
		HandlingRemovalOfferStored, HandlingHashOnlyCleared, HandlingRejectedByNode:
		return true
	case HandlingLineageApplied, HandlingNoticeApplied:
		return !h.Replaced && !h.conflicting()
	case HandlingNoRoom, HandlingRefused, HandlingDeferred, HandlingDropped, HandlingIgnored,
		HandlingNoRejectionSlot:
		return false
	}

	return false
}

// conflicting reports whether placing a lineage met a version that forks off
// the node's chain or conflicts with a final version of its own.
func (h Handled) conflicting() bool {
	return slices.ContainsFunc(h.Changes, func(change ChainChange) bool {
		return change == ChainChangeConflictRecorded || change == ChainChangeConflictAtCap ||
			change == ChainChangeConflictKnown || change == ChainChangeRemovedOnly
	})
}

// HandledAs is an outcome with no detail.
func HandledAs(handling Handling) Handled {
	return Handled{Handling: handling, Reason: "", Drop: "", Answer: nil, Changes: nil, Replaced: false}
}

// DroppedFor is the dropped outcome with its reason.
func DroppedFor(reason DropReason) Handled {
	dropped := HandledAs(HandlingDropped)
	dropped.Drop = reason

	return dropped
}
