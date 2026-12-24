package vaultservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The chain changes write every row first and append their audit links last,
// so the audit-chain lock is the last lock a change takes. They report no
// conflict themselves: the outcome carries the conflicts recorded, and the
// unit reports them once its transaction committed. A report that does not
// reach a session is not lost: every session reports the recorded conflicts
// again when it attaches.

// ChainOutcome is what one unit of chain changes did: what happened to each
// version it acted on, in order, whether this node gave up its seat in the
// vault in it, and the conflicts it recorded, which the unit reports to the
// hub once it committed. A refusal (ErrChainRefused) has no outcome.
type ChainOutcome struct {
	Changes  []VersionChange
	Replaced bool
	Reports  []vault.Conflict
}

// VersionChange is what a chain change did with one version.
type VersionChange struct {
	VaultHash string
	Change    vault.ChainChange
}

// makeFinal makes the version in entry final for this node. The entry must
// carry a valid later version and one verified acceptance by each of its
// participants (artifacts.LineageEntry.VerifyAcceptances); both are checked
// again here and refused otherwise.
//
// In order: a version withdrawn for the node is recorded as a conflict and
// goes no further; a member makes final only the next version after its
// current final one (artifacts.CheckSuccessor), and a node joining the vault
// only a proposal its managers accepted, on the lineage it stored for it,
// verified again. Then the version is final, the chain reaches it, its
// siblings are withdrawn, its participants are known and the holders it
// removes are removed, the records it settles are cleared, and this node,
// when it is among the removed, gives up its seat.
func (u vaultUnit) makeFinal(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry,
) (ChainOutcome, error) {
	changedAt := u.now()

	pending, err := u.finalize(ctx, memory, entry, changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	return u.finish(ctx, pending, changedAt)
}

// withdraw records that a stored version can no longer become final for this
// node, for a participant's verified rejection or a sibling that became
// final. A version already withdrawn stays as it is.
func (u vaultUnit) withdraw(
	ctx context.Context, memory vault.Memory, vaultHash string, cause vault.WithdrawalCause,
) (ChainOutcome, error) {
	if cause != vault.WithdrawalCauseRejected && cause != vault.WithdrawalCauseSiblingFinal {
		return ChainOutcome{}, werr.Wrapf(ErrChainRefused, "a version is not withdrawn for the cause %q", cause)
	}

	if memory.Vault == nil {
		return ChainOutcome{}, werr.Wrapf(ErrChainRefused, "the node holds no such vault")
	}

	row, err := u.lockedVault(ctx, memory, memory.Vault.VaultID)
	if err != nil {
		return ChainOutcome{}, err
	}

	err = stillSeated(row)
	if err != nil {
		return ChainOutcome{}, err
	}

	version, withdrawn, err := withdrawable(memory, vaultHash)
	if err != nil {
		return ChainOutcome{}, err
	}

	if withdrawn {
		return noChange(row.VaultID).with(vaultHash, vault.ChainChangeNothingChanged).outcome(), nil
	}

	changedAt := u.now()

	pending, err := u.withdrawRow(ctx, memory, row, version, cause, changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	return u.finish(ctx, pending.with(vaultHash, vault.ChainChangeWithdrawn), changedAt)
}

// recordConflict records the version in conflicting, verified like an entry
// made final, as a version of one depth with the node's own final version
// there. Its removed holders are removed either way, and when this node is
// among them it gives up its seat. When the node has no final version at
// that depth -- the version is one deeper than the node's current final one
// -- nothing else is recorded and nothing moves.
func (u vaultUnit) recordConflict(
	ctx context.Context, memory vault.Memory, conflicting artifacts.LineageEntry,
) (ChainOutcome, error) {
	changedAt := u.now()

	pending, err := u.conflict(ctx, memory, conflicting, changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	return u.finish(ctx, pending, changedAt)
}

// applyMemberLineage places a lineage a hub sent against the node's chain of
// a vault it holds and acts on what it finds: the versions after the chain's
// last are made final in order until the first one that cannot be; a fork
// removes the holders every forking version removed, gives up this node's
// seat when it is among them, records a conflict for each forking version
// withdrawn for the node, and never moves the chain. A lineage equal to the
// chain or a shorter start of it, one that does not start at the node's first
// version, and one for a vault with no final version of the node's own change
// nothing. Whatever it finds, a lineage that starts at the vault's own first
// version brings that version's acceptances, which the node keeps when it
// holds none yet (keepRootEntry). The outcome names what happened to each
// version acted on.
func (u vaultUnit) applyMemberLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (ChainOutcome, error) {
	if artifacts.VerifyLineage(entries) != nil {
		return ChainOutcome{}, werr.Wrapf(ErrChainRefused, "the lineage does not verify")
	}

	last := entries[len(entries)-1].Manifest.Hash()

	if memory.Vault == nil {
		nothing := noChange(ids.VaultID(entries[0].Manifest.VaultID))

		return nothing.with(last, vault.ChainChangeNothingChanged).outcome(), nil
	}

	if ids.VaultID(entries[0].Manifest.VaultID) != memory.Vault.VaultID {
		return ChainOutcome{}, werr.Wrapf(ErrChainRefused, "the lineage is of another vault")
	}

	row, err := u.lockedVault(ctx, memory, memory.Vault.VaultID)
	if err != nil {
		return ChainOutcome{}, err
	}

	err = stillSeated(row)
	if err != nil {
		return ChainOutcome{}, err
	}

	changedAt := u.now()

	kept, err := u.keepRootEntry(ctx, memory, row, entries[0], changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	if _, ok := kept.CurrentFinal(); !ok {
		return noChange(kept.Vault.VaultID).with(last, vault.ChainChangeNothingChanged).outcome(), nil
	}

	pending, err := u.placeLineage(ctx, kept, entries, changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	if len(pending.results) == 0 {
		pending = pending.with(last, vault.ChainChangeNothingChanged)
	}

	return u.finish(ctx, pending, changedAt)
}

// keepRootEntry stores root, the first entry of a verified lineage, as the
// vault's first version with every participant's acceptance, when it is the
// vault's own first version, names seats, and the row of a vault the node
// takes part in holds no such entry yet: whatever the lineage then shows
// against the chain, its root verified. The first entry kept stays; a later
// one in other bytes -- a participant may sign twice, a hub may send either
// -- is left as it is. After a write it reads the memory again, so the rest
// of the unit sees the row as it now stands.
func (u vaultUnit) keepRootEntry(
	ctx context.Context, memory vault.Memory, row *vault.Vault, root artifacts.LineageEntry, changedAt time.Time,
) (vault.Memory, error) {
	member := row.State == vault.StateAccepted || row.State == vault.StateJoined
	if !member || row.RootEntry != nil || root.Manifest.Version != artifacts.VaultManifestVersion2 ||
		root.Manifest.Hash() != row.VaultHash {
		return memory, nil
	}

	err := u.vaults.SetRootEntry(ctx, row.VaultID, root, changedAt)
	if err != nil {
		return memory, werr.Wrapf(err, "keeping the acceptances of the vault's first version")
	}

	return u.reread(ctx, memory)
}

// placeLineage writes every row of applyMemberLineage for the way the lineage
// stands against the node's chain, and returns what is left for its end.
func (s *Versions) placeLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry, changedAt time.Time,
) (change, error) {
	placed := vault.CompareLineage(memory.Chain, entries)

	switch placed.Relation {
	case vault.LineageRelationExtends:
		return s.extend(ctx, memory, placed.Extra, changedAt)
	case vault.LineageRelationFork:
		return s.fork(ctx, memory, entries, placed.ForkFrom, changedAt)
	case vault.LineageRelationEqual, vault.LineageRelationPrefix, vault.LineageRelationUnanchored:
		// Nothing the chain does not hold already, or nothing to place.
		return noChange(memory.Vault.VaultID), nil
	default:
		return change{}, werr.Wrapf(ErrChainRefused, "the lineage stands against the chain in no way the node knows")
	}
}

// change is what a chain change leaves for its end, once every row is
// written: the audit links to append, what happened to each version, whether
// this node gave up its seat, and the conflicts the unit reports after its
// commit.
type change struct {
	vaultID  ids.VaultID
	events   []pendingEvent
	reports  []vault.Conflict
	results  []VersionChange
	replaced bool
}

// pendingEvent is one audit link a change appends at its end.
type pendingEvent struct {
	subject audit.Subject
	kind    audit.EventType
	payload string
}

func noChange(vaultID ids.VaultID) change {
	return change{vaultID: vaultID, events: nil, reports: nil, results: nil, replaced: false}
}

func (c *change) then(next change) {
	if c.vaultID.IsZero() {
		c.vaultID = next.vaultID
	}

	c.events = append(c.events, next.events...)
	c.reports = append(c.reports, next.reports...)
	c.results = append(c.results, next.results...)
	c.replaced = c.replaced || next.replaced
}

func (c *change) record(subject audit.Subject, kind audit.EventType, payload string) {
	c.events = append(c.events, pendingEvent{subject: subject, kind: kind, payload: payload})
}

func (c change) with(vaultHash string, what vault.ChainChange) change {
	c.results = append(c.results, VersionChange{VaultHash: vaultHash, Change: what})

	return c
}

func (c change) outcome() ChainOutcome {
	return ChainOutcome{Changes: c.results, Replaced: c.replaced, Reports: c.reports}
}

// finish appends the change's audit links and returns its outcome.
func (s *Versions) finish(ctx context.Context, pending change, changedAt time.Time) (ChainOutcome, error) {
	for _, event := range pending.events {
		_, err := s.auditor.Append(ctx, event.subject, event.kind, event.payload, changedAt)
		if err != nil {
			return ChainOutcome{}, werr.Wrapf(err, "recording a change of the vault chain")
		}
	}

	return pending.outcome(), nil
}

// step is one version that becomes final with the version being made final,
// with the version it follows. The version being made final is the last step.
type step struct {
	entry    artifacts.LineageEntry
	previous artifacts.VaultManifest
}

// finalize writes every row of makeFinal and returns what is left for its end.
func (s *Versions) finalize(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry, changedAt time.Time,
) (change, error) {
	err := verifiedEntry(entry)
	if err != nil {
		return change{}, err
	}

	row, err := s.lockedVault(ctx, memory, ids.VaultID(entry.Manifest.VaultID))
	if err != nil {
		return change{}, err
	}

	if memory.WithdrawnForNode(entry.Manifest.Hash()) {
		return s.conflict(ctx, memory, entry, changedAt)
	}

	steps, err := finalSteps(memory, row, entry)
	if err != nil {
		return change{}, err
	}

	if row.State == vault.StateJoining {
		err = s.join(ctx, memory, row, steps, changedAt)
	} else {
		err = s.advance(ctx, memory, row, entry, changedAt)
	}

	if err != nil {
		return change{}, err
	}

	return s.settle(ctx, memory, row, steps, changedAt)
}

// finalSteps checks that the node may make the version final and lists what
// becomes final with it: for a member, the version alone, the next one after
// its current final version; for a node joining the vault, every entry of
// the lineage it stored for the proposal after its root, then the proposal.
func finalSteps(memory vault.Memory, row *vault.Vault, entry artifacts.LineageEntry) ([]step, error) {
	if row.State == vault.StateJoining {
		return joinSteps(memory, entry)
	}

	// The row is the one locked for this very step, so a seat given up by an
	// earlier step of the same unit is seen here.
	err := stillSeated(row)
	if err != nil {
		return nil, err
	}

	current, ok := memory.CurrentFinal()
	if !ok {
		return nil, werr.Wrapf(ErrChainRefused, "the node has no current final version of the vault")
	}

	// The node's own rules for a later version it does not decide, the same
	// whether the version came in a notice or in a lineage: the next version
	// after the current final one, a valid successor of it, and no former
	// participant seated again against everything the node remembers.
	if verdict := vault.CheckLaterVersion(memory, entry.Manifest); verdict.Outcome != vault.OutcomeConsidered {
		return nil, werr.Wrapf(ErrChainRefused, "the version fails this node's rules for a later version: %s",
			verdict.Reason)
	}

	return []step{{entry: entry, previous: current.Manifest}}, nil
}

// joinSteps checks that a node joining the vault may make the version final:
// a proposal its managers accepted and did not revoke, on the lineage the
// node stored for it, verified again together with the version.
func joinSteps(memory vault.Memory, entry artifacts.LineageEntry) ([]step, error) {
	hash := entry.Manifest.Hash()

	if !acceptedByManagers(memory, hash) {
		return nil, werr.Wrapf(ErrChainRefused, "the managers did not accept the proposal")
	}

	lineage, ok := memory.NewcomerLineage(hash)
	if !ok {
		return nil, werr.Wrapf(ErrChainRefused, "the node holds no lineage leading to the proposal")
	}

	if vault.CheckNewcomerLineage(lineage, entry.Manifest) != nil {
		return nil, werr.Wrapf(ErrChainRefused, "the stored lineage does not lead to the proposal")
	}

	if artifacts.VerifyLineage(append(slices.Clone(lineage), entry)) != nil {
		return nil, werr.Wrapf(ErrChainRefused, "the proposal does not continue its lineage")
	}

	steps := make([]step, 0, len(lineage))
	for index := 1; index < len(lineage); index++ {
		steps = append(steps, step{entry: lineage[index], previous: lineage[index-1].Manifest})
	}

	return append(steps, step{entry: entry, previous: lineage[len(lineage)-1].Manifest}), nil
}

// advance makes a member's version final and moves its chain one version
// deeper onto it.
func (s *Versions) advance(
	ctx context.Context, memory vault.Memory, row *vault.Vault, entry artifacts.LineageEntry, changedAt time.Time,
) error {
	err := s.finalRow(ctx, memory, entry, changedAt)
	if err != nil {
		return err
	}

	advanced, err := s.vaults.AdvanceFinal(ctx, row.VaultID, entry.Manifest.Sequence, changedAt)
	if err != nil {
		return werr.Wrapf(err, "advancing the vault chain")
	}

	return movedOne(advanced, "advancing the vault chain")
}

// join makes a joining vault's proposal final and the vault joined at its
// depth, makes the entries of the proposal's own lineage final and deletes
// every other lineage entry no stored proposal rests on. An entry another
// stored proposal of the vault rests on (one the node rejected, one the
// managers revoked) stays, so that proposal can still be shown as it was
// judged; it is off the node's chain and never made final, since a member
// takes only the next version after its current final one.
func (s *Versions) join(
	ctx context.Context, memory vault.Memory, row *vault.Vault, steps []step, changedAt time.Time,
) error {
	proposal := steps[len(steps)-1].entry

	err := s.finalRow(ctx, memory, proposal, changedAt)
	if err != nil {
		return err
	}

	joined, err := s.vaults.JoinChain(ctx, row.VaultID, proposal.Manifest.Sequence, changedAt)
	if err != nil {
		return werr.Wrapf(err, "joining the vault chain")
	}

	err = movedOne(joined, "joining the vault chain")
	if err != nil {
		return err
	}

	for _, earlier := range steps[:len(steps)-1] {
		err = s.finalEntry(ctx, earlier.entry, changedAt)
		if err != nil {
			return err
		}
	}

	_, err = s.versions.PruneProvisional(ctx, row.VaultID)
	if err != nil {
		return werr.Wrapf(err, "pruning the lineage entries off the chain")
	}

	return nil
}

// finalEntry makes one stored lineage entry final with the entry it holds.
func (s *Versions) finalEntry(ctx context.Context, entry artifacts.LineageEntry, changedAt time.Time) error {
	moved, err := s.versions.SetVersionStatus(ctx, ids.VaultID(entry.Manifest.VaultID), entry.Manifest.Hash(),
		vault.VersionStatusFinal,
		null.Null[vault.WithdrawalCause]{}, &entry, changedAt)
	if err != nil {
		return werr.Wrapf(err, "making a lineage entry final")
	}

	return movedOne(moved, "making a lineage entry final")
}

// finalRow makes the version's own row final with its entry, or stores it
// final when the node never stored it.
func (s *Versions) finalRow(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry, changedAt time.Time,
) error {
	version := entry.Manifest
	hash := version.Hash()

	switch storedTimes(memory, hash) {
	case 0:
	case 1:
		moved, err := s.versions.SetVersionStatus(ctx, ids.VaultID(version.VaultID), hash, vault.VersionStatusFinal,
			null.Null[vault.WithdrawalCause]{}, &entry, changedAt)
		if err != nil {
			return werr.Wrapf(err, "making the version final")
		}

		return movedOne(moved, "making the version final")
	default:
		return werr.Wrapf(errorz.StorageFailure, "the version is stored more than once")
	}

	err := s.versions.InsertVersion(ctx, vault.Version{
		VaultID: ids.VaultID(version.VaultID), VaultHash: hash, Sequence: version.Sequence,
		PreviousVaultHash: version.PreviousVaultHash, Manifest: version, Status: vault.VersionStatusFinal,
		BoundTo: "", Entry: &entry, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
		ExpiresAt: time.UnixMilli(version.ExpiresAtUnixMs).UTC(), ReceivedAt: changedAt, StatusAt: changedAt,
	})
	if err != nil {
		return werr.Wrapf(err, "storing the version final")
	}

	return nil
}

// settle writes what follows from the steps becoming final: their siblings
// withdrawn, their participants known and the holders they remove removed,
// the records they settle cleared, and this node's seat given up when it is
// among the removed. It returns the change's audit links.
func (s *Versions) settle(
	ctx context.Context, memory vault.Memory, row *vault.Vault, steps []step, changedAt time.Time,
) (change, error) {
	pending, err := s.withdrawSiblings(ctx, memory, row, steps, changedAt)
	if err != nil {
		return change{}, err
	}

	var root *artifacts.VaultManifest
	if row.State == vault.StateJoining {
		root = &row.Manifest
	}

	removed, err := s.recordParticipants(ctx, row.VaultID, root, steps, changedAt)
	if err != nil {
		return change{}, err
	}

	err = s.clearSettled(ctx, row.VaultID, steps)
	if err != nil {
		return change{}, err
	}

	seat, err := s.giveUpSeat(ctx, row.VaultID, removed, changedAt)
	if err != nil {
		return change{}, err
	}

	pending.then(seat)

	hash := steps[len(steps)-1].entry.Manifest.Hash()
	pending.record(audit.VaultSubject(row.VaultID), audit.EventTypeVaultVersionFinal, hash)

	return pending.with(hash, vault.ChainChangeMadeFinal), nil
}

// withdrawSiblings withdraws every stored version that follows the same
// version as a step and can still be decided: a sibling of a version that
// became final can no longer become final itself.
func (s *Versions) withdrawSiblings(
	ctx context.Context, memory vault.Memory, row *vault.Vault, steps []step, changedAt time.Time,
) (change, error) {
	pending := noChange(row.VaultID)

	for _, final := range steps {
		for _, sibling := range siblingsOf(memory, final.entry.Manifest) {
			withdrawn, err := s.withdrawRow(ctx, memory, row, sibling, vault.WithdrawalCauseSiblingFinal, changedAt)
			if err != nil {
				return pending, err
			}

			pending.then(withdrawn)
		}
	}

	return pending, nil
}

// recordParticipants records every participant of each step's version as
// known from the chain, and of the lineage's root for a node joining the
// vault, and every holder each step's version removes as removed. It returns
// the removed holders.
func (s *Versions) recordParticipants(
	ctx context.Context, vaultID ids.VaultID, root *artifacts.VaultManifest, steps []step, changedAt time.Time,
) ([]vault.RemovedParticipant, error) {
	known := make([]vault.KnownParticipant, 0, len(steps)+1)
	removed := make([]vault.RemovedParticipant, 0, len(steps))

	if root != nil {
		known = append(known, knownFrom(*root)...)
	}

	for _, final := range steps {
		known = append(known, knownFrom(final.entry.Manifest)...)
		removed = append(removed, removedBy(final.previous, final.entry.Manifest)...)
	}

	err := s.records.AddKnown(ctx, vaultID, known, changedAt)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the participants of the final version")
	}

	err = s.records.AddRemoved(ctx, vaultID, removed, changedAt)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the holders the final version removed")
	}

	return removed, nil
}

// clearSettled deletes what a version becoming final settles: the managers'
// removal record naming it, the node's acceptances known only by hash of it
// and of every other version of its depth, and the lineage held for the
// vault.
func (s *Versions) clearSettled(ctx context.Context, vaultID ids.VaultID, steps []step) error {
	for _, final := range steps {
		hash := final.entry.Manifest.Hash()

		_, err := s.records.DeleteRemovalRecord(ctx, vaultID, hash)
		if err != nil {
			return werr.Wrapf(err, "clearing the removal record of the final version")
		}

		_, err = s.records.DeleteHashOnly(ctx, vaultID, hash)
		if err != nil {
			return werr.Wrapf(err, "clearing the acceptance of the final version known only by hash")
		}

		_, err = s.records.DeleteHashOnlyAtDepth(ctx, vaultID, final.entry.Manifest.Sequence, hash)
		if err != nil {
			return werr.Wrapf(err, "clearing acceptances known only by hash at the final version's depth")
		}
	}

	_, err := s.lineages.DropHeldLineage(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "dropping the lineage held for the vault")
	}

	return nil
}

// giveUpSeat records that this node no longer holds a seat in the vault when
// it is among the removed holders: a version accepted by all its
// participants left it out. The seat is given up once; a later change that
// finds it given up already changes nothing and leaves no audit link. Every
// change that records removed holders runs it in the same transaction.
func (s *Versions) giveUpSeat(
	ctx context.Context, vaultID ids.VaultID, removed []vault.RemovedParticipant, changedAt time.Time,
) (change, error) {
	pending := noChange(vaultID)

	self, err := s.identity.Metadata(ctx)
	if err != nil {
		return pending, werr.Wrapf(err, "reading this signer's identity")
	}

	index := slices.IndexFunc(removed, func(gone vault.RemovedParticipant) bool {
		return gone.SignerID == self.SignerID
	})
	if index < 0 {
		return pending, nil
	}

	// Zero rows: the seat was given up already, by this unit or an earlier
	// one, and a seat given up is never taken back.
	affected, err := s.vaults.SetMembership(ctx, vaultID, vault.MembershipReplaced, changedAt)
	if err != nil {
		return pending, werr.Wrapf(err, "giving up this node's seat in the vault")
	}

	if affected == 1 {
		pending.replaced = true
		pending.record(audit.VaultSubject(vaultID), audit.EventTypeVaultReplaced, removed[index].RemovedByVaultHash)
	}

	return pending, nil
}

// withdrawRow withdraws one stored version for the cause, deletes the
// managers' removal record naming it, and leaves an audit link for the end
// when this node had decided anything on it.
func (s *Versions) withdrawRow(
	ctx context.Context,
	memory vault.Memory,
	row *vault.Vault,
	version vault.Version,
	cause vault.WithdrawalCause,
	changedAt time.Time,
) (change, error) {
	moved, err := s.versions.SetVersionStatus(ctx, row.VaultID, version.VaultHash, vault.VersionStatusWithdrawn,
		null.From(cause), nil, changedAt)
	if err != nil {
		return change{}, werr.Wrapf(err, "withdrawing the version")
	}

	err = movedOne(moved, "withdrawing the version")
	if err != nil {
		return change{}, err
	}

	_, err = s.records.DeleteRemovalRecord(ctx, row.VaultID, version.VaultHash)
	if err != nil {
		return change{}, werr.Wrapf(err, "clearing the removal record of the withdrawn version")
	}

	pending := noChange(row.VaultID)

	rejection, decided := nodeDecision(memory, version.VaultHash)
	if !decided {
		return pending, nil
	}

	// A joining vault whose managers decided nothing stays deletable, so
	// nothing that cannot be deleted names it: the link names the node, and
	// its payload is the node's own rejection.
	if namesNoVault(row.State, memory) {
		payload := version.VaultHash
		if rejection != nil {
			payload = rejection.ArtifactHash
		}

		pending.record(audit.NoSubject(), audit.EventTypeVaultVersionWithdrawn, payload)

		return pending, nil
	}

	pending.record(audit.VaultSubject(row.VaultID), audit.EventTypeVaultVersionWithdrawn, version.VaultHash)

	return pending, nil
}

// namesNoVault reports a vault in state that the node may still delete -- one
// it is joining whose managers decided nothing -- which no audit link may name,
// since a link cannot be deleted with it.
func namesNoVault(state vault.State, memory vault.Memory) bool {
	return state == vault.StateJoining && !memory.HasManagerDecision()
}

// placement is where a conflicting version stands against the node's chain:
// the node's own final version at its depth, if there is one, and the
// holders it removed from the version it follows, when that version is known
// and it is a valid successor of it.
type placement struct {
	own     *vault.Version
	removed []vault.RemovedParticipant
}

// conflict writes every row of recordConflict and returns what is left for
// its end.
func (s *Versions) conflict(
	ctx context.Context, memory vault.Memory, entry artifacts.LineageEntry, changedAt time.Time,
) (change, error) {
	err := verifiedEntry(entry)
	if err != nil {
		return change{}, err
	}

	vaultID := ids.VaultID(entry.Manifest.VaultID)

	row, err := s.lockedVault(ctx, memory, vaultID)
	if err != nil {
		return change{}, err
	}

	err = stillSeated(row)
	if err != nil {
		return change{}, err
	}

	placed, err := placeConflict(memory, entry.Manifest)
	if err != nil {
		return change{}, err
	}

	err = s.records.AddRemoved(ctx, vaultID, placed.removed, changedAt)
	if err != nil {
		return change{}, werr.Wrapf(err, "recording the holders the conflicting version removed")
	}

	pending, err := s.giveUpSeat(ctx, vaultID, placed.removed, changedAt)
	if err != nil {
		return change{}, err
	}

	hash := entry.Manifest.Hash()

	if placed.own == nil {
		return pending.with(hash, vault.ChainChangeRemovedOnly), nil
	}

	return s.recordNew(ctx, memory, pending, *placed.own, entry, changedAt)
}

// recordNew records the conflict between the node's own final version and
// the conflicting one unless it is recorded already or the vault holds as
// many conflicts as it keeps, and queues its audit link and its report.
func (s *Versions) recordNew(
	ctx context.Context,
	memory vault.Memory,
	pending change,
	own vault.Version,
	entry artifacts.LineageEntry,
	changedAt time.Time,
) (change, error) {
	hash := entry.Manifest.Hash()

	switch {
	case slices.ContainsFunc(memory.Conflicts, func(known vault.Conflict) bool {
		return known.OwnVaultHash == own.VaultHash && known.ConflictingVaultHash == hash
	}):
		return pending.with(hash, vault.ChainChangeConflictKnown), nil
	case len(memory.Conflicts) >= vault.MaxConflictsPerVault:
		return pending.with(hash, vault.ChainChangeConflictAtCap), nil
	}

	recorded := vault.Conflict{
		OwnVaultHash: own.VaultHash, ConflictingVaultHash: hash, Own: *own.Entry, Conflicting: entry,
		RecordedAt: changedAt,
	}

	inserted, err := s.records.InsertConflict(ctx, pending.vaultID, recorded)
	if err != nil {
		return change{}, werr.Wrapf(err, "recording the vault conflict")
	}

	// Under the vault lock the conflicts the memory holds are all there are,
	// so a conflict neither known nor past the bound is always inserted.
	if !inserted {
		return change{}, werr.Wrapf(errorz.StorageFailure, "a new vault conflict was not recorded")
	}

	pending.record(audit.VaultSubject(pending.vaultID), audit.EventTypeVaultConflictRecorded, hash)
	pending.reports = append(pending.reports, recorded)

	return pending.with(hash, vault.ChainChangeConflictRecorded), nil
}

// placeConflict places a verified conflicting version against the node's
// chain. One deeper than the node's current final version it must follow
// that version, and the node has no own version there; at a depth the chain
// reaches, the own version is the chain's, and must differ from it.
func placeConflict(memory vault.Memory, conflicting artifacts.VaultManifest) (placement, error) {
	current, ok := memory.CurrentFinal()
	if !ok || conflicting.Sequence > current.Sequence+1 {
		return placement{}, werr.Wrapf(ErrChainRefused, "the version cannot be placed against the node's chain")
	}

	removed, follows := removedByKnown(memory, conflicting)

	if conflicting.Sequence == current.Sequence+1 {
		if !follows || conflicting.PreviousVaultHash != current.VaultHash {
			return placement{}, werr.Wrapf(ErrChainRefused,
				"the version does not follow the node's current final version")
		}

		return placement{own: nil, removed: removed}, nil
	}

	own := memory.Chain[conflicting.Sequence]
	if own.VaultHash == conflicting.Hash() {
		return placement{}, werr.Wrapf(ErrChainRefused, "the version is the node's own final version")
	}

	if own.Entry == nil || own.Entry.VerifyAcceptances() != nil {
		return placement{}, werr.Wrapf(errorz.StorageFailure,
			"the node's final version is stored without verified acceptances")
	}

	return placement{own: &own, removed: removed}, nil
}

// removedByKnown is the holders a version removed from the version it
// follows, and whether it is a valid successor of that version: known only
// when the version it follows is on the node's chain or stored.
func removedByKnown(memory vault.Memory, version artifacts.VaultManifest) ([]vault.RemovedParticipant, bool) {
	previous, known := predecessor(memory, version)
	if !known || artifacts.CheckSuccessor(previous, version) != nil {
		return nil, false
	}

	return removedBy(previous, version), true
}

// extend makes each version after the chain's last final in order, reading
// the memory again after each, and stops at the first that cannot be.
func (s *Versions) extend(
	ctx context.Context, memory vault.Memory, extra []artifacts.LineageEntry, changedAt time.Time,
) (change, error) {
	pending := noChange(memory.Vault.VaultID)
	current := memory

	for _, entry := range extra {
		final, err := s.finalize(ctx, current, entry, changedAt)
		if errors.Is(err, ErrChainRefused) {
			return pending, nil
		}

		if err != nil {
			return pending, err
		}

		pending.then(final)

		current, err = s.versions.LoadMemory(ctx, memory.Vault.VaultID)
		if err != nil {
			return pending, werr.Wrapf(err, "reading the vault again")
		}
	}

	return pending, nil
}

// fork walks the versions of the lineage from the first that differs from
// the chain, in order: each removes the holders it removed from the version
// before it, records a conflict when the node holds a final version of its
// own at that depth or withdrew it, and gives up this node's seat when it is
// among them. The version that removes this
// node is the last one walked: nothing after it is recorded. The memory is
// read again after each version, so the next one is judged on what this
// unit wrote.
func (s *Versions) fork(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry, from int, changedAt time.Time,
) (change, error) {
	pending := noChange(memory.Vault.VaultID)
	placed := memory

	for index := from; index < len(entries); index++ {
		entry := entries[index]

		walked, err := s.forkStep(ctx, placed, entries[index-1].Manifest, entry, changedAt)
		if err != nil {
			return change{}, err
		}

		pending.then(walked)

		if walked.replaced {
			break
		}

		placed, err = s.versions.LoadMemory(ctx, memory.Vault.VaultID)
		if err != nil {
			return change{}, werr.Wrapf(err, "reading the vault again")
		}
	}

	return pending, nil
}

// forkStep records one forking version: the holders it removed from previous,
// a conflict, and this node's seat given up when it is among the removed.
//
// The conflict is recorded for every verified forking version at a depth the
// node's own chain holds a final version at, whether the node ever stored the
// forking one: one piece of verified evidence ends in the same rows whatever
// order the Hub delivered it in, and the cap per vault bounds them. A version
// one step past the node's current final version has no own final to conflict
// with; when the node withdrew it, conflict records its removed holders only.
func (s *Versions) forkStep(
	ctx context.Context, memory vault.Memory, previous artifacts.VaultManifest, entry artifacts.LineageEntry,
	changedAt time.Time,
) (change, error) {
	hash := entry.Manifest.Hash()
	removed := removedBy(previous, entry.Manifest)

	err := s.records.AddRemoved(ctx, memory.Vault.VaultID, removed, changedAt)
	if err != nil {
		return change{}, werr.Wrapf(err, "recording the holders the forking version removed")
	}

	pending := noChange(memory.Vault.VaultID)

	current, onChain := memory.CurrentFinal()
	ownAtDepth := onChain && entry.Manifest.Sequence <= current.Sequence

	if ownAtDepth || memory.WithdrawnForNode(hash) {
		recorded, conflictErr := s.conflict(ctx, memory, entry, changedAt)

		switch {
		case conflictErr == nil:
			pending.then(recorded)
		case !errors.Is(conflictErr, ErrChainRefused):
			return change{}, conflictErr
		default:
			pending = pending.with(hash, vault.ChainChangeRemovedOnly)
		}
	} else {
		pending = pending.with(hash, vault.ChainChangeRemovedOnly)
	}

	seat, err := s.giveUpSeat(ctx, memory.Vault.VaultID, removed, changedAt)
	if err != nil {
		return change{}, err
	}

	pending.then(seat)

	return pending, nil
}

// stillSeated refuses a change of a vault in which this node gave up its
// seat. The version that replaced the node is the last thing the node
// records about the vault: what was recorded up to it stays, and the session
// checks refuse every session there, but no later version is made final,
// withdrawn, placed or recorded as a conflict. Every chain change checks it
// on the row it locked, so a seat given up earlier in the same unit counts.
func stillSeated(row *vault.Vault) error {
	if row.Membership == vault.MembershipReplaced {
		return werr.Wrapf(ErrChainRefused, "this node gave up its seat in the vault")
	}

	return nil
}

// lockedVault takes the vault's row lock, which returns at once in a
// transaction that holds it already, and refuses a memory whose vault row is
// not the locked one: a memory read before the lock, or of another vault.
func (s *Versions) lockedVault(
	ctx context.Context, memory vault.Memory, vaultID ids.VaultID,
) (*vault.Vault, error) {
	row, found, err := s.vaults.GetLockByVaultID(ctx, vaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the vault")
	}

	if !found && memory.Vault == nil {
		return nil, werr.Wrapf(ErrChainRefused, "the node holds no such vault")
	}

	if !found || memory.Vault == nil || !sameRow(row, memory.Vault) {
		return nil, werr.Wrapf(errorz.BackendFailure, "the vault memory was not read under the vault lock")
	}

	return row, nil
}

func sameRow(locked, remembered *vault.Vault) bool {
	return locked.VaultID == remembered.VaultID && locked.VaultHash == remembered.VaultHash &&
		locked.State == remembered.State && locked.FinalSequence == remembered.FinalSequence &&
		locked.Membership == remembered.Membership && locked.RestoredFromBackup == remembered.RestoredFromBackup &&
		locked.UpdatedAt.Equal(remembered.UpdatedAt)
}

// verifiedEntry refuses an entry that is not a valid later version carrying
// one verified acceptance by each of its participants. Nothing unverified is
// made final or stored as a conflict.
func verifiedEntry(entry artifacts.LineageEntry) error {
	version := entry.Manifest
	if version.Sequence == 0 || version.Sequence > vault.MaxSequence ||
		version.Version != artifacts.VaultManifestVersion2 || version.Validate() != nil {
		return werr.Wrapf(ErrChainRefused, "the version is not a valid later vault version")
	}

	if entry.VerifyAcceptances() != nil {
		return werr.Wrapf(ErrChainRefused, "the version's acceptances do not verify")
	}

	return nil
}

// withdrawable reads the version to withdraw: refused unless it is stored
// exactly once and can still be decided, and reported as withdrawn already
// when it is.
func withdrawable(memory vault.Memory, vaultHash string) (vault.Version, bool, error) {
	version, stored := storedVersion(memory, vaultHash)

	switch {
	case !stored:
		return version, false, werr.Wrapf(ErrChainRefused, "the version is not stored exactly once")
	case version.Status == vault.VersionStatusWithdrawn:
		return version, true, nil
	case !undecidedStatus(version.Status):
		return version, false, werr.Wrapf(ErrChainRefused, "a %s version is not withdrawn", version.Status)
	}

	return version, false, nil
}

// predecessor is the manifest of the version the version follows: a version
// of the node's chain, or a version stored exactly once.
func predecessor(memory vault.Memory, version artifacts.VaultManifest) (artifacts.VaultManifest, bool) {
	if depth := version.Sequence - 1; depth < uint64(len(memory.Chain)) {
		if link := memory.Chain[depth]; link.VaultHash == version.PreviousVaultHash {
			return link.Manifest, true
		}
	}

	stored, ok := storedVersion(memory, version.PreviousVaultHash)

	return stored.Manifest, ok
}

// siblingsOf lists the stored versions that follow the same version as
// version, other than it, and can still be decided.
func siblingsOf(memory vault.Memory, version artifacts.VaultManifest) []vault.Version {
	hash := version.Hash()

	var siblings []vault.Version

	for _, sibling := range memory.Versions {
		if sibling.PreviousVaultHash == version.PreviousVaultHash && sibling.VaultHash != hash &&
			undecidedStatus(sibling.Status) {
			siblings = append(siblings, sibling)
		}
	}

	return siblings
}

// acceptedByManagers reports whether the version's invitation carries the
// managers' acceptance and no revocation.
func acceptedByManagers(memory vault.Memory, vaultHash string) bool {
	return slices.ContainsFunc(memory.Invitations, func(invitation vault.Invitation) bool {
		return invitation.VaultHash == vaultHash && invitation.Manager != nil &&
			invitation.State == vault.InvitationStateAccepted && invitation.Revocation == nil
	})
}

// nodeDecision reports whether this node decided anything on the version:
// its managers' decision or revocation, its own rejection, or the managers'
// removal record naming it. The decision returned is the node's own
// rejection, when there is one.
func nodeDecision(memory vault.Memory, vaultHash string) (*vault.StoredAcceptance, bool) {
	for _, invitation := range memory.Invitations {
		if invitation.VaultHash == vaultHash &&
			(invitation.Manager != nil || invitation.Revocation != nil || invitation.NodeRejection != nil) {
			return invitation.NodeRejection, true
		}
	}

	return nil, slices.ContainsFunc(memory.Removals, func(removal vault.RemovalRecord) bool {
		return removal.RemovingVaultHash == vaultHash
	})
}

// storedVersion is the stored version with this hash, when the memory holds
// exactly one.
func storedVersion(memory vault.Memory, vaultHash string) (vault.Version, bool) {
	index := slices.IndexFunc(memory.Versions, func(version vault.Version) bool {
		return version.VaultHash == vaultHash
	})
	if index < 0 || storedTimes(memory, vaultHash) != 1 {
		var none vault.Version

		return none, false
	}

	return memory.Versions[index], true
}

func storedTimes(memory vault.Memory, vaultHash string) int {
	times := 0

	for _, version := range memory.Versions {
		if version.VaultHash == vaultHash {
			times++
		}
	}

	return times
}

// undecidedStatus reports whether a stored version can still be decided:
// neither final, withdrawn nor a lineage entry.
func undecidedStatus(status vault.VersionStatus) bool {
	return status == vault.VersionStatusPending || status == vault.VersionStatusRemovalOffer
}

// knownFrom lists the participants of a version as known from the node's
// chain.
func knownFrom(version artifacts.VaultManifest) []vault.KnownParticipant {
	hash := version.Hash()
	known := make([]vault.KnownParticipant, 0, len(version.Participants))

	for _, participant := range version.Participants {
		seat, _ := version.SeatOf(participant.SignerID)
		known = append(known, vault.KnownParticipant{
			SignerID: ids.SignerID(participant.SignerID), IdentityFingerprint: participant.IdentityKeyFingerprint,
			EncryptionFingerprint: participant.EncryptionKeyFingerprint, Seat: seat,
			Origin: vault.KnownOriginChain, SourceVaultHash: hash, PreviousVaultHash: "",
		})
	}

	return known
}

// removedBy lists the holders of previous that version removes, as removed
// by version.
func removedBy(previous, version artifacts.VaultManifest) []vault.RemovedParticipant {
	hash := version.Hash()
	holders := vault.RemovedBy(previous, version)
	removed := make([]vault.RemovedParticipant, 0, len(holders))

	for _, holder := range holders {
		removed = append(removed, vault.RemovedParticipant{
			SignerID: ids.SignerID(holder.SignerID), IdentityFingerprint: holder.IdentityKeyFingerprint,
			EncryptionFingerprint: holder.EncryptionKeyFingerprint, RemovedByVaultHash: hash,
		})
	}

	return removed
}

// movedOne turns a statement that had to change exactly one row and changed
// another number into an error: under the vault lock the rows it reads cannot
// have moved, so the storage disagrees with the memory it was read into.
func movedOne(affected int64, what string) error {
	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "%s changed %d rows, want 1", what, affected)
	}

	return nil
}
