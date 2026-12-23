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

// chainUnit is the one handle the chain changes are reached through: inUnit
// alone makes one, inside the transaction it opened after locking the vault.
type chainUnit struct {
	*Versions
}

// afterCommit is what a unit hands to the hub once its transaction
// committed: the conflicts it recorded, and whether the vault's lineage is to
// be asked for. Neither may reach the hub before the rows it rests on are
// committed, and neither is sent when the unit rolls back.
type afterCommit struct {
	reports        []vault.Conflict
	requestLineage bool
}

// errDiscard ends a unit's work when what it found leaves nothing it wrote
// worth keeping -- no room for the version, a lineage entry stored otherwise,
// a held lineage another unit is changing. The unit rolls back, sends nothing
// and answers no error: the work's own outcome says what happened.
var errDiscard = errors.New("the unit keeps nothing it wrote")

// inUnit runs fn as one unit of work on the vault, the only way anything in
// Versions writes. In order it opens a transaction, takes the vault's row
// lock, hands the locked row to fn -- nil when the vault has no row, which
// locks nothing until fn inserts one -- commits, and only after the commit
// reports the conflicts fn recorded and asks for the vault's lineage when fn
// says so (a report or a request no session took is not an error). fn reads
// the node's memory of the vault itself, after the lock, so no memory it acts
// on is older than the lock. An error from fn -- ErrChainRefused included,
// which changes nothing -- rolls the unit back and sends nothing; errDiscard
// does the same and answers no error.
//
// It runs only as a unit of its own: called with a context that carries an
// open unit it is refused (the manager's ErrNotOutermost) before any lock or
// read, so nothing is written and nothing is sent. A caller with rows of its
// own to write in the same transaction writes them inside fn, on the context
// fn is given.
func (s *Versions) inUnit(
	ctx context.Context,
	vaultID ids.VaultID,
	fn func(ctx context.Context, unit chainUnit, row *vault.Vault) (afterCommit, error),
) error {
	var effects afterCommit

	err := s.manager.DoOutermost(ctx, func(ctx context.Context) error {
		row, _, err := s.vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "locking the vault")
		}

		effects, err = fn(ctx, chainUnit{Versions: s}, row)

		return err
	})
	if errors.Is(err, errDiscard) {
		return nil
	}

	if err != nil {
		return werr.Wrap(err)
	}

	for _, conflict := range effects.reports {
		s.reporter.ReportConflict(vaultID, conflict)
	}

	if effects.requestLineage {
		s.requester.RequestLineage(vaultID)
	}

	return nil
}

// runChain runs fn as one unit of the vault's chain changes and is the only
// way to reach them: inUnit, with the node's memory of the vault read under
// the lock and handed to fn with the unit's handle, and the conflicts fn's
// outcome recorded reported after the commit.
func (s *Versions) runChain(
	ctx context.Context,
	vaultID ids.VaultID,
	fn func(ctx context.Context, unit chainUnit, memory vault.Memory) (ChainOutcome, error),
) (ChainOutcome, error) {
	var outcome ChainOutcome

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit chainUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		outcome, err = fn(ctx, unit, memory)
		if err != nil {
			return afterCommit{}, err
		}

		return afterCommit{reports: outcome.Reports, requestLineage: false}, nil
	})
	if err != nil {
		return ChainOutcome{}, werr.Wrapf(err, "changing the vault chain")
	}

	return outcome, nil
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
func (u chainUnit) makeFinal(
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
func (u chainUnit) withdraw(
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
func (u chainUnit) recordConflict(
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
// nothing. The outcome names what happened to each version acted on.
func (u chainUnit) applyMemberLineage(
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

	_, err := u.lockedVault(ctx, memory, memory.Vault.VaultID)
	if err != nil {
		return ChainOutcome{}, err
	}

	if _, ok := memory.CurrentFinal(); !ok {
		return noChange(memory.Vault.VaultID).with(last, vault.ChainChangeNothingChanged).outcome(), nil
	}

	changedAt := u.now()

	pending, err := u.placeLineage(ctx, memory, entries, changedAt)
	if err != nil {
		return ChainOutcome{}, err
	}

	if len(pending.results) == 0 {
		pending = pending.with(last, vault.ChainChangeNothingChanged)
	}

	return u.finish(ctx, pending, changedAt)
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

	current, ok := memory.CurrentFinal()
	if !ok {
		return nil, werr.Wrapf(ErrChainRefused, "the node has no current final version of the vault")
	}

	if artifacts.CheckSuccessor(current.Manifest, entry.Manifest) != nil {
		return nil, werr.Wrapf(ErrChainRefused, "the version does not follow the node's current final version")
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
// every other lineage entry of the vault, so no version off the chain is ever
// made final.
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

	_, err = s.versions.DeleteProvisional(ctx, row.VaultID)
	if err != nil {
		return werr.Wrapf(err, "deleting the lineage entries off the chain")
	}

	return nil
}

// finalEntry makes one stored lineage entry final with the entry it holds.
func (s *Versions) finalEntry(ctx context.Context, entry artifacts.LineageEntry, changedAt time.Time) error {
	moved, err := s.versions.SetVersionStatus(ctx, entry.Manifest.Hash(), vault.VersionStatusFinal,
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
		moved, err := s.versions.SetVersionStatus(ctx, hash, vault.VersionStatusFinal,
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
	moved, err := s.versions.SetVersionStatus(ctx, version.VaultHash, vault.VersionStatusWithdrawn,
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
	if row.State == vault.StateJoining && !memory.HasManagerDecision() {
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

	_, err = s.lockedVault(ctx, memory, vaultID)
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

// fork removes the holders every version of the lineage from the first that
// differs from the chain removed, and records a conflict for each of those
// versions that is withdrawn for the node.
func (s *Versions) fork(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry, from int, changedAt time.Time,
) (change, error) {
	removed := make([]vault.RemovedParticipant, 0, len(entries)-from)

	for index := from; index < len(entries); index++ {
		removed = append(removed, removedBy(entries[index-1].Manifest, entries[index].Manifest)...)
	}

	err := s.records.AddRemoved(ctx, memory.Vault.VaultID, removed, changedAt)
	if err != nil {
		return change{}, werr.Wrapf(err, "recording the holders the forking versions removed")
	}

	pending, err := s.giveUpSeat(ctx, memory.Vault.VaultID, removed, changedAt)
	if err != nil {
		return change{}, err
	}

	placed := memory

	for _, entry := range entries[from:] {
		hash := entry.Manifest.Hash()

		if !memory.WithdrawnForNode(hash) {
			pending = pending.with(hash, vault.ChainChangeRemovedOnly)

			continue
		}

		recorded, conflictErr := s.conflict(ctx, placed, entry, changedAt)
		if errors.Is(conflictErr, ErrChainRefused) {
			pending = pending.with(hash, vault.ChainChangeRemovedOnly)

			continue
		}

		if conflictErr != nil {
			return change{}, conflictErr
		}

		pending.then(recorded)

		// The conflicts this unit recorded count toward the vault's bound and
		// are known from here on, as the stored ones are.
		placed.Conflicts = append(slices.Clone(placed.Conflicts), recorded.reports...)
	}

	return pending, nil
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
	return status == vault.VersionStatusPending || status == vault.VersionStatusExpiredOnly ||
		status == vault.VersionStatusRemovalOffer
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
