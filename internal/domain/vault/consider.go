package vault

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Outcome is what the node does with a later version a hub proposes:
//
//   - considered: it is shown to the node's managers for a decision;
//   - expired_only: it passes every rule but its deadline has passed: it can
//     no longer be accepted, and the node, which did not decide it in time,
//     rejects it on its own;
//   - deferred: another acceptance of this node is live on the same previous
//     version, so the version is not shown while that one binds the node;
//   - need_lineage: the node cannot judge it without the vault's lineage, and
//     asks for it;
//   - refused: it is never shown; Reason says which rule refused it.
//
// ENUM(considered, expired_only, deferred, need_lineage, refused)
//
//go:generate go tool go-enum --values
type Outcome string

// Reason names the rule that decided a verdict other than considered. The
// names of the conditions the vault library checks on two manifests are the
// library's own (artifacts.SuccessorRule). Four name why the node did not
// reject a version on its own: the version is not pending on its stored,
// undecided invitation (not_pending), its deadline has not come by the node's
// clock (not_due), an acceptance of this node binds it (own_acceptance), or
// what kept it from signing at its first read no longer held under the vault
// lock, and at the deadline the invitation was marked expired unsigned
// (state_changed).
//
// ENUM(
// manifest_invalid,
// first_version,
// not_next,
// fork_below,
// shape_changed,
// holder_not_fresh,
// quorum_lost,
// no_change,
// window_too_long,
// created_in_future,
// own_seat_lost,
// newcomer_misnamed,
// conflict_recorded,
// restored_from_backup,
// sibling_live,
// deadline_passed,
// lineage_mismatch,
// root_mismatch,
// membership_replaced,
// withdrawn,
// not_pending,
// not_due,
// own_acceptance,
// state_changed
// )
type Reason string

// Self is this node as the evaluator needs it: its signer id and the
// fingerprints of its identity and encryption keys.
type Self struct {
	SignerID              ids.SignerID
	IdentityFingerprint   identity.Fingerprint
	EncryptionFingerprint identity.Fingerprint
}

// Verdict is the answer of Consider. Reason is empty for considered. Removed
// and Newcomers are set for considered and expired_only only: the holders of
// the version the proposal follows that it replaces, as that version names
// them, and the holders it seats in their place, as the proposal names them,
// each ascending by signer id.
type Verdict struct {
	Outcome   Outcome
	Reason    Reason
	Removed   []artifacts.Participant
	Newcomers []artifacts.Participant
}

// ConsiderInput is what Consider judges: the node's memory of the vault, the
// proposed version, the node itself and the instant by its clock. Lineage is
// read only for a node that is not yet in the vault: the lineage bound to the
// proposal, rebuilt from the node's own storage.
//
// The caller loads Memory by the proposal's vault id; Consider refuses a
// proposal of another vault than the row the memory holds.
type ConsiderInput struct {
	Memory   Memory
	Proposed artifacts.VaultManifest
	Lineage  []artifacts.LineageEntry
	Self     Self
	Now      time.Time
}

// Consider decides whether the node shows a later version of a vault,
// proposed by a hub it does not trust, to its managers. It reads nothing but
// its input and never panics on what a hub can send.
//
// The rules run in a fixed order and the first that fails decides, because a
// later rule can only answer more softly: a version refused for who it seats
// must never come back as deferred or expired. For a node that holds the
// vault (a row in any state but joining) they are, in order:
//
//   - the proposal is a valid later version of the memory's vault within the
//     deepest sequence the node stores (manifest_invalid; a first version is
//     first_version);
//   - the node still holds a seat in the vault (membership_replaced);
//   - the proposal is not withdrawn for the node (withdrawn);
//   - the vault is not marked as restored from a backup (restored_from_backup);
//   - the node recorded no conflict in the vault (conflict_recorded);
//   - the proposal follows the node's current final version, one sequence
//     deeper. A proposal on an earlier version of the node's chain is a fork
//     below it (fork_below); one deeper still whose previous version is not
//     on the node's chain needs the lineage (need_lineage, not_next),
//     whatever else the memory holds about that version; anything else, a node
//     with no current final version included, is not_next;
//   - the library's successor conditions between the current final version
//     and the proposal (artifacts.CheckSuccessor, its rule as the reason);
//   - every holder new on its seat is fresh to the node's memory of the
//     vault (holder_not_fresh);
//   - the node keeps its own seat with its own keys (own_seat_lost);
//   - the proposal was not created more than artifacts.RevisionMaxFutureSkewMs
//     ahead of the node's clock (created_in_future);
//   - no other acceptance of this node is live on the same previous version
//     (deferred, sibling_live);
//   - its deadline has not passed (expired_only, deadline_passed).
//
// A node that is not yet in the vault (no row, or a row in state joining)
// judges the proposal on Lineage instead of a chain of its own, in order: the
// proposal is a valid later version (of the row's vault, when there is a
// row), not withdrawn for the node, in a vault not marked as restored; the
// lineage leads to the proposal
// (CheckNewcomerLineage: with no lineage need_lineage, otherwise refused, both
// lineage_mismatch); its root is the one the row holds unless the managers
// decided nothing in the vault yet and the node keeps no rejection of its own
// there it must still remember (root_mismatch, Memory.RootFixed); the successor conditions
// and fresh holders against the lineage's last version, every version of the
// lineage counting as seen; the node is named exactly once, with its own
// keys, as a holder new on its seat (newcomer_misnamed); the creation time;
// no other acceptance of this node is live anywhere in the vault (deferred,
// sibling_live); the deadline.
func Consider(input ConsiderInput) Verdict {
	rules := memberRules()
	if input.Memory.Vault == nil || input.Memory.Vault.State == StateJoining {
		rules = newcomerRules()
	}

	return evaluate(input, rules)
}

// CheckLaterVersion judges a later version of a vault the node holds as a
// member that the node does not decide itself, on the node's own record of
// the vault: a version every participant accepted that would move the node's
// chain, and the version behind a removal offer. Its rules are Consider's
// rules for a member about the version itself that do not depend on the node
// keeping its seat, in Consider's order: a valid later version of the vault
// (manifest_invalid, first_version); the node still holds a seat
// (membership_replaced); the version follows the node's current final
// version (fork_below, need_lineage, not_next); the library's successor
// conditions; every holder new on its seat is fresh to the node's chain, to
// the participants it knows and to those it holds as removed
// (holder_not_fresh), so a former participant is never seated again however
// the version reached the node. Considered means every rule passed.
//
// The rules about the node's own decision -- its own seat, the creation time,
// a sibling acceptance and the deadline -- are not among them: the node
// decides nothing here. Neither are the gates that keep the node from
// deciding anything in the vault; a removal offer, which its managers
// decide, adds them (ConsiderRemovalOffer).
func CheckLaterVersion(memory Memory, version artifacts.VaultManifest) Verdict {
	return evaluate(ConsiderInput{Memory: memory, Proposed: version, Lineage: nil, Self: nobody(), Now: time.Time{}},
		laterVersionRules(nil))
}

// ConsiderRemovalOffer judges a version a hub offers as removing this node,
// when it is stored and again when the managers confirm the removal:
// CheckLaterVersion's rules, after the gates Consider applies before them to
// anything the managers decide -- the version is not withdrawn for the node
// (withdrawn), the vault is not marked restored from a backup
// (restored_from_backup) and holds no recorded conflict (conflict_recorded).
// Whether the version removes this node is the caller's to check.
func ConsiderRemovalOffer(memory Memory, version artifacts.VaultManifest) Verdict {
	return evaluate(ConsiderInput{Memory: memory, Proposed: version, Lineage: nil, Self: nobody(), Now: time.Time{}},
		laterVersionRules(decisionGates()))
}

// nobody is the empty Self of a check that reads nothing about the node's
// own seat or keys.
func nobody() Self {
	var none Self

	return none
}

// evaluate runs rules in order on input; the first that fails decides.
func evaluate(input ConsiderInput, rules []rule) Verdict {
	var run evaluation

	run.in = input

	for _, check := range rules {
		verdict, passed := check(&run)
		if !passed {
			return verdict
		}
	}

	return run.shown(OutcomeConsidered, "")
}

// rule is one check of Consider: it passes, or it fails with the verdict
// that decides.
type rule func(*evaluation) (Verdict, bool)

// memberRules is the rules about the version itself (laterVersionRules) with
// the gates of a decision in their place, then the rules about the node's own
// decision: its seat, the creation time, a sibling acceptance, the deadline.
func memberRules() []rule {
	return append(laterVersionRules(decisionGates()), keepsOwnSeat, notCreatedInFuture, noSiblingLive, beforeDeadline)
}

// decisionGates keep the node from deciding anything in a vault: a version
// withdrawn for it, a restore mark, a recorded conflict.
func decisionGates() []rule {
	return []rule{notWithdrawnForNode, notRestoredFromBackup, noConflictRecorded}
}

// laterVersionRules is CheckLaterVersion's rules, with gates run after the
// node's seat and before the version is placed against the chain, where
// Consider runs them.
func laterVersionRules(gates []rule) []rule {
	rules := make([]rule, 0, len(gates)+5) //nolint:mnd // the five rules listed below.
	rules = append(rules, validLaterVersion, stillHoldsASeat)
	rules = append(rules, gates...)

	return append(rules, followsCurrentFinal, validSuccessor, freshHolders)
}

func newcomerRules() []rule {
	return []rule{
		validLaterVersion,
		notWithdrawnForNode,
		notRestoredFromBackup,
		leadsFromLineage,
		sameRoot,
		validSuccessor,
		freshHolders,
		namedOnceAsNewcomer,
		notCreatedInFuture,
		noLiveAcceptanceInVault,
		beforeDeadline,
	}
}

// evaluation is one run of Consider: its input, the proposal's hash once it
// is valid, the version the proposal must follow once it is found, and the
// manifests of the versions the node relies on for it (its chain, or the
// lineage it joins through).
type evaluation struct {
	in      ConsiderInput
	hash    string
	current artifacts.VaultManifest
	seen    []artifacts.VaultManifest
}

func passed() (Verdict, bool) {
	var none Verdict

	return none, true
}

func decided(outcome Outcome, reason Reason) (Verdict, bool) {
	return Verdict{Outcome: outcome, Reason: reason, Removed: nil, Newcomers: nil}, false
}

func refused(reason Reason) (Verdict, bool) { return decided(OutcomeRefused, reason) }

// shown is a verdict that shows the proposal to the managers, with what it
// changes against the version it follows.
func (e *evaluation) shown(outcome Outcome, reason Reason) Verdict {
	changes := seatChanges(e.current, e.in.Proposed)
	removed := make([]artifacts.Participant, 0, len(changes))
	newcomers := make([]artifacts.Participant, 0, len(changes))

	for _, change := range changes {
		removed = append(removed, change.held)
		newcomers = append(newcomers, change.seated)
	}

	slices.SortFunc(removed, bySignerID)
	slices.SortFunc(newcomers, bySignerID)

	return Verdict{Outcome: outcome, Reason: reason, Removed: removed, Newcomers: newcomers}
}

// RemovedBy names the holders of previous that version removes from the
// vault, as previous names them, ascending by signer id: every holder whose
// seat version gives to another holder. A holder version keeps on its seat is
// never among them.
//
// The answer is meaningful for a version that is a valid successor of
// previous (artifacts.CheckSuccessor), and every caller establishes that
// first. Under that check a seat's holder either stays the same holder --
// the same signer id with both its keys -- or is a newcomer unknown to
// previous, so a holder that keeps its signer id keeps its seat and its keys,
// and is never named here.
func RemovedBy(previous, version artifacts.VaultManifest) []artifacts.Participant {
	changes := seatChanges(previous, version)
	removed := make([]artifacts.Participant, 0, len(changes))

	for _, change := range changes {
		removed = append(removed, change.held)
	}

	slices.SortFunc(removed, bySignerID)

	return removed
}

// seatChange is one seat whose holder a version changes: the holder the
// version before named, and the holder the version seats there instead.
type seatChange struct {
	held, seated artifacts.Participant
}

// seatChanges lists the seats of previous whose holder version changes, in
// the order previous names their holders.
func seatChanges(previous, version artifacts.VaultManifest) []seatChange {
	var changes []seatChange

	for _, held := range previous.Participants {
		seat, _ := previous.SeatOf(held.SignerID)

		holder, _ := version.HolderOf(seat)
		if !SameHolder(held, holder) {
			changes = append(changes, seatChange{held: held, seated: holder})
		}
	}

	return changes
}

// validLaterVersion: the proposal passes the library's validation, is of the
// layout of later versions, lies within the deepest sequence the node stores
// and belongs to the vault the memory holds. It runs first, so every later
// rule reads seats and holders of a manifest that is valid.
func validLaterVersion(run *evaluation) (Verdict, bool) {
	proposed, row := run.in.Proposed, run.in.Memory.Vault

	if proposed.Validate() != nil {
		return refused(ReasonManifestInvalid)
	}

	if proposed.Sequence == 0 {
		return refused(ReasonFirstVersion)
	}

	// Validate already refuses both today; the check stays as a second line
	// in case the library's own layouts or sequence bound move.
	if proposed.Version != artifacts.VaultManifestVersion2 || proposed.Sequence > MaxSequence {
		return refused(ReasonManifestInvalid)
	}

	if row != nil && ids.VaultID(proposed.VaultID) != row.VaultID {
		return refused(ReasonManifestInvalid)
	}

	run.hash = proposed.Hash()

	return passed()
}

// stillHoldsASeat: a node a final version left out of the vault never takes
// part in it again.
func stillHoldsASeat(run *evaluation) (Verdict, bool) {
	if run.in.Memory.Vault == nil || run.in.Memory.Vault.Membership == MembershipReplaced {
		return refused(ReasonMembershipReplaced)
	}

	return passed()
}

// notWithdrawnForNode: a version that can no longer become final for the
// node is not offered to it again.
func notWithdrawnForNode(run *evaluation) (Verdict, bool) {
	if run.in.Memory.WithdrawnForNode(run.hash) {
		return refused(ReasonWithdrawn)
	}

	return passed()
}

// notRestoredFromBackup: a node restored from a backup may have forgotten
// decisions it signed, so it takes part in no later version of the vault.
func notRestoredFromBackup(run *evaluation) (Verdict, bool) {
	if run.in.Memory.Vault != nil && run.in.Memory.Vault.RestoredFromBackup {
		return refused(ReasonRestoredFromBackup)
	}

	return passed()
}

// noConflictRecorded: once two versions of one depth both claimed to be final,
// the node follows no later version of the vault.
func noConflictRecorded(run *evaluation) (Verdict, bool) {
	if len(run.in.Memory.Conflicts) > 0 {
		return refused(ReasonConflictRecorded)
	}

	return passed()
}

// followsCurrentFinal: the proposal names the node's current final version as
// its predecessor and is one sequence deeper. A node with no current final
// version follows nothing. A proposal on an earlier version of the chain
// would fork the vault's history below the node. A proposal more than one
// sequence deeper whose previous version is not on the node's chain may
// follow versions that became final without the node, or a fork; only the
// lineage shows which, so the node asks for it, whatever the memory holds
// about that previous version otherwise. Asking stores nothing.
func followsCurrentFinal(run *evaluation) (Verdict, bool) {
	memory, proposed := run.in.Memory, run.in.Proposed

	current, ok := memory.CurrentFinal()
	if !ok {
		return refused(ReasonNotNext)
	}

	if proposed.PreviousVaultHash == current.VaultHash && proposed.Sequence == current.Sequence+1 {
		run.current = current.Manifest
		run.seen = make([]artifacts.VaultManifest, 0, len(memory.Chain))

		for _, link := range memory.Chain {
			run.seen = append(run.seen, link.Manifest)
		}

		return passed()
	}

	// CurrentFinal holds the chain to exactly current.Sequence+1 links.
	for _, link := range memory.Chain[:current.Sequence] {
		if link.VaultHash == proposed.PreviousVaultHash {
			return refused(ReasonForkBelow)
		}
	}

	// Every earlier chain version was ruled out above, so the previous
	// version is on the chain only if it is the current final one.
	if proposed.Sequence > current.Sequence+1 && proposed.PreviousVaultHash != current.VaultHash {
		return decided(OutcomeNeedLineage, ReasonNotNext)
	}

	return refused(ReasonNotNext)
}

// validSuccessor: the conditions two manifests decide on their own, checked
// by the vault library between the version the proposal follows and the
// proposal: the next version of the vault, the same shape and access rule,
// newcomers unknown to the version before, a kept quorum, at least one
// change and a window of at most artifacts.RevisionMaxWindowMs.
func validSuccessor(run *evaluation) (Verdict, bool) {
	err := artifacts.CheckSuccessor(run.current, run.in.Proposed)
	if err == nil {
		return passed()
	}

	refusal, ok := errors.AsType[*artifacts.SuccessorError](err)
	if !ok {
		return refused(ReasonManifestInvalid)
	}

	return refused(successorReason(refusal.Rule))
}

// successorReason names the library's successor rule; a rule this node does
// not know refuses as an invalid manifest.
func successorReason(successor artifacts.SuccessorRule) Reason {
	switch successor {
	case artifacts.SuccessorManifestInvalid:
		return ReasonManifestInvalid
	case artifacts.SuccessorNotNext:
		return ReasonNotNext
	case artifacts.SuccessorShapeChanged:
		return ReasonShapeChanged
	case artifacts.SuccessorHolderNotFresh:
		return ReasonHolderNotFresh
	case artifacts.SuccessorQuorumLost:
		return ReasonQuorumLost
	case artifacts.SuccessorNoChange:
		return ReasonNoChange
	case artifacts.SuccessorWindowTooLong:
		return ReasonWindowTooLong
	}

	return ReasonManifestInvalid
}

// freshHolders: no holder new on its seat is, or reuses a key of, a
// participant the node has seen in the vault, so a current or former
// participant is never seated again. A participant is seen when a version the
// node relies on names it, when the memory knows it or when the memory holds
// it as removed; it is matched by its signer id or by either fingerprint,
// whatever its kind.
//
// The one exception is a holder the node's managers already accepted in a
// sibling proposal that did not complete: it is fresh when every match is
// such an acceptance on the same previous version, the same seat, with the
// same signer id and both fingerprints.
func freshHolders(run *evaluation) (Verdict, bool) {
	proposed := run.in.Proposed

	for _, holder := range proposed.Participants {
		seat, _ := proposed.SeatOf(holder.SignerID)
		if held, ok := run.current.HolderOf(seat); ok && SameHolder(held, holder) {
			continue
		}

		if !run.fresh(holder, seat) {
			return refused(ReasonHolderNotFresh)
		}
	}

	return passed()
}

func (e *evaluation) fresh(holder artifacts.Participant, seat string) bool {
	return !e.seenInRelied(holder) && !e.seenRemoved(holder) && e.knownOnlyAsAcceptedHere(holder, seat)
}

// seenInRelied reports whether a version the node relies on names holder.
func (e *evaluation) seenInRelied(holder artifacts.Participant) bool {
	for _, version := range e.seen {
		for _, participant := range version.Participants {
			if matches(holder, ids.SignerID(participant.SignerID), participant.IdentityKeyFingerprint,
				participant.EncryptionKeyFingerprint) {
				return true
			}
		}
	}

	return false
}

// seenRemoved reports whether the memory holds holder as removed.
func (e *evaluation) seenRemoved(holder artifacts.Participant) bool {
	for _, removed := range e.in.Memory.Removed {
		if matches(holder, removed.SignerID, removed.IdentityFingerprint, removed.EncryptionFingerprint) {
			return true
		}
	}

	return false
}

// knownOnlyAsAcceptedHere reports whether every participant the memory knows
// that matches holder is the managers' acceptance of exactly this holder on
// this seat after the proposal's previous version; no match at all answers
// true.
func (e *evaluation) knownOnlyAsAcceptedHere(holder artifacts.Participant, seat string) bool {
	holderID := ids.SignerID(holder.SignerID)

	for _, known := range e.in.Memory.Known {
		if !matches(holder, known.SignerID, known.IdentityFingerprint, known.EncryptionFingerprint) {
			continue
		}

		sameHolderHere := known.SignerID == holderID &&
			known.IdentityFingerprint == holder.IdentityKeyFingerprint &&
			known.EncryptionFingerprint == holder.EncryptionKeyFingerprint &&
			known.Seat == seat
		if known.Origin != KnownOriginAcceptedProposal ||
			known.PreviousVaultHash != e.in.Proposed.PreviousVaultHash || !sameHolderHere {
			return false
		}
	}

	return true
}

// matches reports whether holder has this signer id or uses either of the
// two fingerprints, as either kind of key.
func matches(holder artifacts.Participant, id ids.SignerID, identityKey, encryptionKey identity.Fingerprint) bool {
	holderID := ids.SignerID(holder.SignerID)

	return holderID == id ||
		holder.IdentityKeyFingerprint == identityKey || holder.IdentityKeyFingerprint == encryptionKey ||
		holder.EncryptionKeyFingerprint == identityKey || holder.EncryptionKeyFingerprint == encryptionKey
}

// keepsOwnSeat: the proposal seats the node on the seat it holds in the
// current final version, with its own signer id and both its fingerprints.
func keepsOwnSeat(run *evaluation) (Verdict, bool) {
	self := run.in.Self

	seat, ok := run.current.SeatOf(self.SignerID.UUID())
	if !ok {
		return refused(ReasonOwnSeatLost)
	}

	holder, ok := run.in.Proposed.HolderOf(seat)
	if !ok || !isSelf(holder, self) {
		return refused(ReasonOwnSeatLost)
	}

	return passed()
}

// namedOnceAsNewcomer: a node joining the vault is named exactly once, by its
// signer id or either of its fingerprints, and that once with its own signer
// id and both its fingerprints, on a seat whose holder changes.
func namedOnceAsNewcomer(run *evaluation) (Verdict, bool) {
	self := run.in.Self

	var named []artifacts.Participant

	for _, participant := range run.in.Proposed.Participants {
		if matches(participant, self.SignerID, self.IdentityFingerprint, self.EncryptionFingerprint) {
			named = append(named, participant)
		}
	}

	if len(named) != 1 || !isSelf(named[0], self) {
		return refused(ReasonNewcomerMisnamed)
	}

	seat, _ := run.in.Proposed.SeatOf(named[0].SignerID)
	if held, ok := run.current.HolderOf(seat); ok && SameHolder(held, named[0]) {
		return refused(ReasonNewcomerMisnamed)
	}

	return passed()
}

// notCreatedInFuture: a proposal dated more than
// artifacts.RevisionMaxFutureSkewMs after the node's clock would stretch its
// window past what the node can check.
func notCreatedInFuture(run *evaluation) (Verdict, bool) {
	latest := run.in.Now.Add(time.Duration(artifacts.RevisionMaxFutureSkewMs) * time.Millisecond)
	if time.UnixMilli(run.in.Proposed.CreatedAtUnixMs).After(latest) {
		return refused(ReasonCreatedInFuture)
	}

	return passed()
}

// noSiblingLive: at most one acceptance of this node is live per previous
// version, so while another one binds the node on the proposal's previous
// version (or on every previous version) the proposal waits.
func noSiblingLive(run *evaluation) (Verdict, bool) {
	for _, live := range run.in.Memory.LiveAcceptances() {
		if live.VaultHash == run.hash {
			continue
		}

		if live.PreviousVaultHash == "" || live.PreviousVaultHash == run.in.Proposed.PreviousVaultHash {
			return decided(OutcomeDeferred, ReasonSiblingLive)
		}
	}

	return passed()
}

// noLiveAcceptanceInVault: a node joining the vault holds at most one live
// acceptance in it, whatever version it follows.
func noLiveAcceptanceInVault(run *evaluation) (Verdict, bool) {
	for _, live := range run.in.Memory.LiveAcceptances() {
		if live.VaultHash != run.hash {
			return decided(OutcomeDeferred, ReasonSiblingLive)
		}
	}

	return passed()
}

// beforeDeadline: a proposal whose deadline has passed by the node's clock is
// expired_only: never accepted, and rejected by the node on its own; the
// deadline instant itself has passed.
func beforeDeadline(run *evaluation) (Verdict, bool) {
	if !run.in.Now.Before(time.UnixMilli(run.in.Proposed.ExpiresAtUnixMs)) {
		return run.shown(OutcomeExpiredOnly, ReasonDeadlinePassed), false
	}

	return passed()
}

// leadsFromLineage: a node joining the vault judges the proposal on the
// lineage bound to it, which must verify and end at the proposal's previous
// version. With no lineage at all it asks for one.
func leadsFromLineage(run *evaluation) (Verdict, bool) {
	lineage := run.in.Lineage
	if len(lineage) == 0 {
		return decided(OutcomeNeedLineage, ReasonLineageMismatch)
	}

	if CheckNewcomerLineage(lineage, run.in.Proposed) != nil {
		return refused(ReasonLineageMismatch)
	}

	run.current = lineage[len(lineage)-1].Manifest
	run.seen = make([]artifacts.VaultManifest, 0, len(lineage))

	for _, entry := range lineage {
		run.seen = append(run.seen, entry.Manifest)
	}

	return passed()
}

// sameRoot: a vault has one first version. Once the managers decided anything
// in the vault, they did so on the root the row holds, and a lineage from
// another root is refused; so is one while the node must still remember a
// rejection of its own of a proposal resting on that root. Otherwise the root
// may still be replaced.
func sameRoot(run *evaluation) (Verdict, bool) {
	memory := run.in.Memory
	if memory.Vault == nil || run.in.Lineage[0].Manifest.Hash() == memory.Vault.VaultHash {
		return passed()
	}

	if memory.RootFixed(run.in.Now) {
		return refused(ReasonRootMismatch)
	}

	return passed()
}

func isSelf(participant artifacts.Participant, self Self) bool {
	participantID := ids.SignerID(participant.SignerID)

	return participantID == self.SignerID &&
		participant.IdentityKeyFingerprint == self.IdentityFingerprint &&
		participant.EncryptionKeyFingerprint == self.EncryptionFingerprint
}

// SameHolder reports whether two participants are one holder: the same signer
// id and both fingerprints. The seat is not compared; a first-layout
// participant stores none.
func SameHolder(a, b artifacts.Participant) bool {
	return a.SignerID == b.SignerID &&
		a.IdentityKeyFingerprint == b.IdentityKeyFingerprint &&
		a.EncryptionKeyFingerprint == b.EncryptionKeyFingerprint
}

func bySignerID(a, b artifacts.Participant) int { return bytes.Compare(a.SignerID[:], b.SignerID[:]) }
