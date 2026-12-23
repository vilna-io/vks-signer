package vaultservice

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ErrChainRefused reports a change of a vault's chain this node does not make:
// a version that does not verify, does not follow the node's current final
// version, does not lead from the lineage the node stored for it, or cannot
// be placed against the node's chain. A refusal writes nothing.
var ErrChainRefused = errors.New("the vault chain does not take this change")

// Versions is the signer process's record of the later versions of each
// vault and of how its chain changes for this node. It takes what a hub sends
// about them -- a later version proposed, a vault's lineage, the node's own
// earlier decisions after a restore from a backup -- and the chain changes:
// a version becoming final, a version withdrawn, two versions of one depth
// that both claim to be final. It is the only writer of the participants
// removed from a vault and of this node giving up its seat, which the session
// checks read to refuse sessions.
//
// A hub this node does not trust decides what arrives, in any order and any
// number of times, so every frame is judged again on what the node stored,
// and a frame the node does not act on leaves nothing behind. Nothing here
// decides on the node's behalf: a version is stored for its managers to
// decide.
//
// Everything is reached through one unit (inUnit), which owns its
// transaction: it locks the vault row, hands the locked row to the work,
// which reads the node's memory of the vault after the lock, commits, and
// only after the commit reports the conflicts the work recorded and asks the
// hub for a lineage it needs. A memory read in a unit is therefore never
// older than the lock. Each chain change also compares the vault row of the
// memory it is given with the locked row and refuses one that differs, which
// catches a memory the change was handed from elsewhere when the vault row
// moved since; it cannot see a memory whose row is unchanged while other rows
// of the vault moved.
//
// Kind: worker-facing surface.
type Versions struct {
	manager   ChainManager
	versions  VersionStore
	records   VaultRecords
	lineages  HeldLineages
	vaults    ChainVaults
	auditor   AuditAppender
	identity  AnnouncementIdentity
	reporter  ConflictReporter
	requester LineageRequester
	now       func() time.Time
}

// ChainManager opens the transaction of one unit of chain changes. The unit
// is always its own: DoOutermost refuses a context that already carries an
// open unit, before anything runs.
type ChainManager interface {
	DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error
}

// VersionStore is the storage of a vault's later versions and their
// invitations. The statements that make room keep the bounds on what a hub
// can make the node store; the caller makes room before it stores.
type VersionStore interface {
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	InsertVersion(ctx context.Context, v vault.Version) error
	InsertInvitation(ctx context.Context, inv vault.Invitation) error
	MakeRoomOnPredecessor(ctx context.Context, vaultID ids.VaultID, previous string) (bool, error)
	DropProposal(ctx context.Context, vaultID ids.VaultID, proposalHash string) (int64, error)
	UpsertProvisional(
		ctx context.Context,
		vaultID ids.VaultID,
		entries []artifacts.LineageEntry,
		proposalHash string,
		changedAt time.Time,
	) error
	PruneProvisional(ctx context.Context, vaultID ids.VaultID) (int64, error)
	SetVersionStatus(
		ctx context.Context,
		vaultHash string,
		status vault.VersionStatus,
		cause null.Null[vault.WithdrawalCause],
		entry *artifacts.LineageEntry,
		changedAt time.Time,
	) (int64, error)
	DeleteProvisional(ctx context.Context, vaultID ids.VaultID) (int64, error)
}

// VaultRecords is what the node remembers about a vault beyond its versions:
// known and removed participants, conflicts, the managers' removal records and
// acceptances known only by hash.
type VaultRecords interface {
	AddKnown(ctx context.Context, vaultID ids.VaultID, p []vault.KnownParticipant, changedAt time.Time) error
	AddRemoved(ctx context.Context, vaultID ids.VaultID, p []vault.RemovedParticipant, changedAt time.Time) error
	InsertConflict(ctx context.Context, vaultID ids.VaultID, c vault.Conflict) (bool, error)
	DeleteRemovalRecord(ctx context.Context, vaultID ids.VaultID, removingHash string) (int64, error)
	DeleteHashOnly(ctx context.Context, vaultID ids.VaultID, vaultHash string) (int64, error)
	DeleteHashOnlyAtDepth(ctx context.Context, vaultID ids.VaultID, sequence uint64, except string) (int64, error)
	InsertHashOnly(
		ctx context.Context, vaultID ids.VaultID, h vault.HashOnly, acceptance []byte, changedAt time.Time,
	) error
	SetHashOnlySequence(ctx context.Context, vaultHash string, sequence uint64) (int64, error)
}

// HeldLineages is where a verified lineage waits for the version it leads to:
// one per vault, whether or not the vault has a row, bounded across vaults by
// the statement that holds one.
type HeldLineages interface {
	HoldLineage(ctx context.Context, vaultID ids.VaultID, entries []artifacts.LineageEntry, changedAt time.Time) error
	HeldLineage(ctx context.Context, vaultID ids.VaultID) ([]artifacts.LineageEntry, bool, error)
	DropHeldLineage(ctx context.Context, vaultID ids.VaultID) (int64, error)
}

// ChainVaults is the vaults table as Versions uses it: the row lock, how far
// the node's chain reaches, the node's seat, and the row of a vault the node
// joins through a later version.
type ChainVaults interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
	AdvanceFinal(ctx context.Context, vaultID ids.VaultID, sequence uint64, changedAt time.Time) (int64, error)
	JoinChain(ctx context.Context, vaultID ids.VaultID, sequence uint64, changedAt time.Time) (int64, error)
	SetMembership(
		ctx context.Context, vaultID ids.VaultID, membership vault.Membership, changedAt time.Time,
	) (int64, error)
	InsertJoining(ctx context.Context, v *vault.Vault) (bool, error)
	MakeRoomForJoining(ctx context.Context) (bool, error)
	ReplaceJoiningRoot(
		ctx context.Context, vaultID ids.VaultID, root artifacts.VaultManifest, changedAt time.Time,
	) (int64, error)
}

// VersionsParams is NewVersions' argument.
type VersionsParams struct {
	Manager   ChainManager
	Versions  VersionStore
	Records   VaultRecords
	Lineages  HeldLineages
	Vaults    ChainVaults
	Auditor   AuditAppender
	Identity  AnnouncementIdentity
	Reporter  ConflictReporter
	Requester LineageRequester
	Now       func() time.Time
}

// NewVersions composes Versions. Every dependency is required: a change with
// nowhere to record its evidence, a conflict with no one to report it to or a
// lineage with no one to ask for it is refused at composition rather than at
// the first frame.
func NewVersions(p VersionsParams) (*Versions, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, "the transaction manager"},
		{p.Versions == nil, "the version store"},
		{p.Records == nil, "the vault records"},
		{p.Lineages == nil, "the held lineages"},
		{p.Vaults == nil, "the vault store"},
		{p.Auditor == nil, "the audit appender"},
		{p.Identity == nil, "the signer identity"},
		{p.Reporter == nil, "the conflict reporter"},
		{p.Requester == nil, "the lineage requester"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Versions{
		manager: p.Manager, versions: p.Versions, records: p.Records, lineages: p.Lineages, vaults: p.Vaults,
		auditor: p.Auditor, identity: p.Identity, reporter: p.Reporter, requester: p.Requester, now: p.Now,
	}, nil
}

// errJoinRaced ends a unit that found no row for a vault and then could not
// insert one: another unit created it in between. The unit rolls back, and
// the frame is taken again in a unit of its own, which locks that row first.
var errJoinRaced = errors.New("another unit created the vault's row first")

// Invited takes a later version of a vault a hub proposes: the second layout
// at sequence 1 and above. It decides nothing on the node's behalf; it stores
// what the node's managers are to decide, and answers what they or the node
// decided already.
//
// In one unit, after the vault lock (a vault with no row locks nothing until
// it inserts one) and on the memory read under it:
//
//   - a version with an invitation is answered with the latest decision
//     stored for it (vault.Invitation.Latest, nil while undecided), the bytes
//     as they were stored, and judged no further;
//   - a version the node knows only by the hash of its own acceptance gets
//     its depth recorded, and the acceptance goes when that depth is final;
//   - a version stored without an invitation (a lineage entry, a version
//     made final from a lineage) is not offered again;
//   - anything else is judged by vault.Consider on the memory, for a node not
//     yet in the vault on the lineage held for the vault when it ends at the
//     version's predecessor, else on the lineage the node stored for that
//     predecessor. A considered version is stored pending with an undecided
//     invitation, an expired one expired-only, after the bound made room;
//     a node joining the vault gets its row and the lineage's entries. A
//     version with no room, or deferred, refused or needing a lineage, stores
//     nothing; for the last the vault's lineage is asked for after the unit.
//
// No audit event is written: only decisions are audited, and nothing here is
// one. The outcome says what happened, for the caller's log.
func (s *Versions) Invited(ctx context.Context, manifest artifacts.VaultManifest) (vault.Handled, error) {
	vaultID := ids.VaultID(manifest.VaultID)

	handled, err := s.invitedOnce(ctx, vaultID, manifest)
	if errors.Is(err, errJoinRaced) {
		handled, err = s.invitedOnce(ctx, vaultID, manifest)
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking a proposed vault version")
	}

	return handled, nil
}

// Lineage takes a vault's lineage a hub sends. It verifies the lineage first
// (artifacts.VerifyLineage: continuity, every later version accepted by each
// of its participants, the successor conditions, fresh holders) and that it
// is the lineage of the vault the frame names; anything else is dropped
// before the vault is touched. The decision times inside the acceptances are
// kept as signed and never compared with a clock.
//
// Then, in one unit after the vault lock:
//
//   - a vault the node holds as a member (accepted, joined): the lineage is
//     placed against the node's chain (applyMemberLineage), and the
//     conflicts it recorded are reported after the commit;
//   - a vault with no row, or one the node is joining without a live
//     acceptance of its own there: the lineage is held for the proposal it
//     leads to (one per vault, the bound on held lineages evicting the
//     oldest). In a joining vault it is also bound at once to the newest
//     stored undecided proposal that follows its last version, taking the
//     vault's first version from it when that differs. Its first version
//     must be of the first layout, and must be the vault's own once its
//     managers decided anything there;
//   - anything else: dropped.
func (s *Versions) Lineage(
	ctx context.Context, vaultID ids.VaultID, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	if !verifiedLineage(entries) {
		return vault.DroppedFor(vault.DropReasonUnverified), nil
	}

	if ids.VaultID(entries[0].Manifest.VaultID) != vaultID {
		return vault.DroppedFor(vault.DropReasonOtherVault), nil
	}

	var handled vault.Handled

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit chainUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		var reports []vault.Conflict

		handled, reports, err = unit.lineage(ctx, memory, entries)

		return afterCommit{reports: reports, requestLineage: false}, err
	})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking a vault lineage")
	}

	return handled, nil
}

// OwnDecisions takes back the node's own earlier decisions in a vault, as a
// hub returns them after the node was restored from a backup. In a vault not
// marked as restored -- or one with no row -- the frame is ignored, and
// nothing beyond the vault row is read.
//
// Each decision counts only when it decodes to exactly its own bytes, names
// this node as its signer and verifies under this node's identity key; any
// other is ignored. The list may be incomplete and come in any order, so the
// outcome does not depend on the order: a rejection of a version clears the
// node's acceptance of it known only by hash and keeps any acceptance of it
// in the same list from being kept. An acceptance is kept by hash unless the
// version is the vault's first version, a version of the node's chain,
// withdrawn for the node, stored at a depth the chain reaches, or one whose
// invitation holds the managers' acceptance already. Nothing is audited.
func (s *Versions) OwnDecisions(
	ctx context.Context, vaultID ids.VaultID, decisions []artifact.Signed,
) (vault.Handled, error) {
	handled := vault.HandledAs(vault.HandlingIgnored)

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit chainUnit, row *vault.Vault) (afterCommit, error) {
		none := afterCommit{reports: nil, requestLineage: false}

		if row == nil || !row.RestoredFromBackup {
			return none, nil
		}

		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return none, werr.Wrapf(err, "reading the vault under its lock")
		}

		handled, err = unit.takeBack(ctx, memory, decisions)

		return none, err
	})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking back the node's own vault decisions")
	}

	return handled, nil
}

func (s *Versions) invitedOnce(
	ctx context.Context, vaultID ids.VaultID, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	var handled vault.Handled

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit chainUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		handled, err = unit.invited(ctx, memory, manifest)
		if err != nil {
			return afterCommit{}, err
		}

		return afterCommit{reports: nil, requestLineage: handled.Handling == vault.HandlingLineageRequested}, nil
	})

	return handled, err
}

// ── a proposed version ───────────────────────────────────────────────────

func (u chainUnit) invited(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	hash := manifest.Hash()

	if invitation, ok := invitationFor(memory, hash); ok {
		answered := vault.HandledAs(vault.HandlingAnsweredStored)
		answered.Answer = invitation.Latest()

		return answered, nil
	}

	if known, ok := hashOnlyFor(memory, hash); ok {
		return u.placeHashOnly(ctx, memory, known, manifest)
	}

	if storedTimes(memory, hash) > 0 {
		return vault.DroppedFor(vault.DropReasonVersionStored), nil
	}

	return u.consider(ctx, memory, manifest)
}

// consider judges a version the node holds nothing of yet, and stores it
// when the verdict shows it to the managers.
func (u chainUnit) consider(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	verdict, lineage, err := u.judge(ctx, memory, manifest)
	if err != nil {
		return vault.Handled{}, err
	}

	newcomer := memory.Vault == nil || memory.Vault.State == vault.StateJoining

	switch {
	case verdict.Outcome == vault.OutcomeConsidered && newcomer:
		return u.storeNewcomer(ctx, memory, manifest, lineage)
	case verdict.Outcome == vault.OutcomeConsidered:
		return u.storeVersion(ctx, memory, manifest, vault.VersionStatusPending)
	case verdict.Outcome == vault.OutcomeExpiredOnly && memory.Vault == nil:
		return vault.DroppedFor(vault.DropReasonNoVault), nil
	case verdict.Outcome == vault.OutcomeExpiredOnly:
		return u.storeVersion(ctx, memory, manifest, vault.VersionStatusExpiredOnly)
	default:
		return judged(verdict), nil
	}
}

// judge runs vault.Consider on the memory, for a node not yet in the vault
// on the lineage it takes the proposal on, and returns that lineage.
func (u chainUnit) judge(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Verdict, []artifacts.LineageEntry, error) {
	var none vault.Verdict

	self, err := u.self(ctx)
	if err != nil {
		return none, nil, err
	}

	var lineage []artifacts.LineageEntry

	if memory.Vault == nil || memory.Vault.State == vault.StateJoining {
		lineage, err = u.lineageFor(ctx, memory, manifest)
		if err != nil {
			return none, nil, err
		}
	}

	verdict := vault.Consider(vault.ConsiderInput{
		Memory: memory, Proposed: manifest, Lineage: lineage, Self: self, Now: u.now(),
	})

	return verdict, lineage, nil
}

// placeHashOnly records the depth of a version the node knows only by the
// hash of its own acceptance, once its manifest is seen and valid, and lets
// the acceptance go when the node's chain reaches that depth already: no
// version of a final depth can still bind the node.
func (u chainUnit) placeHashOnly(
	ctx context.Context, memory vault.Memory, known vault.HashOnly, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	if !laterVersionOf(memory.Vault, manifest) {
		return vault.Handled{
			Handling: vault.HandlingRefused, Reason: vault.ReasonManifestInvalid, Drop: "", Answer: nil,
			Changes: nil, Replaced: false,
		}, nil
	}

	hash := manifest.Hash()

	if !known.Sequence.Valid {
		_, err := u.records.SetHashOnlySequence(ctx, hash, manifest.Sequence)
		if err != nil {
			return vault.Handled{}, werr.Wrapf(err, "recording the depth of a version known only by hash")
		}
	}

	if manifest.Sequence <= memory.Vault.FinalSequence {
		_, err := u.records.DeleteHashOnly(ctx, memory.Vault.VaultID, hash)
		if err != nil {
			return vault.Handled{}, werr.Wrapf(err, "clearing an acceptance known only by hash at a final depth")
		}
	}

	return vault.HandledAs(vault.HandlingHashOnlyUpdated), nil
}

// lineageFor is the lineage a node not yet in the vault judges a proposal
// on: the lineage held for the vault when it ends at the proposal's
// predecessor, else the lineage it stored for that predecessor, else none.
// Either is verified again by vault.Consider.
func (u chainUnit) lineageFor(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) ([]artifacts.LineageEntry, error) {
	held, found, err := u.lineages.HeldLineage(ctx, ids.VaultID(manifest.VaultID))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the lineage held for the vault")
	}

	if found && len(held) > 0 && held[len(held)-1].Manifest.Hash() == manifest.PreviousVaultHash {
		return held, nil
	}

	return storedPath(memory, manifest, u.now()), nil
}

// storedPath is the lineage the node stored for the proposal's predecessor:
// the walk vault.Memory.NewcomerLineage makes for a stored proposal, made for
// this one as if it were stored. The caller established that it is not.
func storedPath(memory vault.Memory, manifest artifacts.VaultManifest, now time.Time) []artifacts.LineageEntry {
	if memory.Vault == nil {
		return nil
	}

	probe := memory
	probe.Versions = append(slices.Clone(memory.Versions), laterRow(manifest, vault.VersionStatusPending, now))

	lineage, ok := probe.NewcomerLineage(manifest.Hash())
	if !ok {
		return nil
	}

	return lineage
}

// storeVersion stores a version of a vault the node has a row of, in the
// status the evaluator gave it, with its invitation: undecided, or already
// expired. The bound on undecided versions per previous version makes room
// first; with no room nothing is kept. In a vault the node is joining the
// versions it keeps are bounded across previous versions too: an expired
// proposal on one previous version gives up the undecided proposals on every
// other, and the lineage entries no stored proposal reaches any more go.
func (u chainUnit) storeVersion(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, status vault.VersionStatus,
) (vault.Handled, error) {
	joining := memory.Vault.State == vault.StateJoining

	err := u.dropOtherPredecessors(ctx, memory, manifest)
	if err != nil {
		return vault.Handled{}, err
	}

	room, err := u.versions.MakeRoomOnPredecessor(ctx, memory.Vault.VaultID, manifest.PreviousVaultHash)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "making room for the version")
	}

	if !room {
		return vault.HandledAs(vault.HandlingNoRoom), errDiscard
	}

	err = u.insertProposal(ctx, manifest, status, u.now())
	if err != nil {
		return vault.Handled{}, err
	}

	if joining {
		err = u.prune(ctx, memory.Vault.VaultID)
		if err != nil {
			return vault.Handled{}, err
		}
	}

	return storedAs(status), nil
}

// dropOtherPredecessors gives up, in a vault the node is joining, the
// undecided proposals on every previous version but manifest's.
func (u chainUnit) dropOtherPredecessors(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) error {
	if memory.Vault.State != vault.StateJoining {
		return nil
	}

	return u.dropUndecided(ctx, memory, manifest, func(version vault.Version) bool {
		return version.PreviousVaultHash != manifest.PreviousVaultHash
	})
}

// storedAs is the outcome of storing a version in a status.
func storedAs(status vault.VersionStatus) vault.Handled {
	if status == vault.VersionStatusExpiredOnly {
		return vault.HandledAs(vault.HandlingStoredExpiredOnly)
	}

	return vault.HandledAs(vault.HandlingStoredPending)
}

// storeNewcomer stores a proposal a node not yet in the vault considered, on
// the lineage it was judged on. A vault with no row gets one, joining, that
// holds the lineage's first version, once the bound on joining vaults made
// room; a joining vault gives up its undecided earlier proposals (they are
// deleted: no withdrawal cause is true of them) and takes the lineage's first
// version when it holds another. The lineage's later entries are stored for
// the proposal -- an entry stored already is reused and now leads to it --
// the proposal is stored pending with its invitation, the entries no stored
// proposal reaches go, and the lineage held for the vault is let go. Nothing
// is audited and no participant becomes known: the managers decided nothing.
//
// The held lineage is let go first, before the bound on joining vaults is
// locked, so no row is waited for once that lock is held.
func (u chainUnit) storeNewcomer(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, lineage []artifacts.LineageEntry,
) (vault.Handled, error) {
	vaultID := ids.VaultID(manifest.VaultID)
	changedAt := u.now()

	_, err := u.lineages.DropHeldLineage(ctx, vaultID)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "letting go of the lineage held for the vault")
	}

	if memory.Vault == nil {
		err = u.joinRow(ctx, lineage[0].Manifest, changedAt)
	} else {
		err = u.retakeJoining(ctx, memory, manifest, lineage[0].Manifest, changedAt)
	}

	if errors.Is(err, errNoRoom) {
		return vault.HandledAs(vault.HandlingNoRoom), errDiscard
	}

	if err != nil {
		return vault.Handled{}, err
	}

	err = u.versions.UpsertProvisional(ctx, vaultID, lineage[1:], manifest.Hash(), changedAt)
	if errors.Is(err, vault.ErrLineageEntryStored) {
		return vault.DroppedFor(vault.DropReasonEntryStored), errDiscard
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "storing the lineage entries of the proposal")
	}

	err = u.insertProposal(ctx, manifest, vault.VersionStatusPending, changedAt)
	if err != nil {
		return vault.Handled{}, err
	}

	err = u.prune(ctx, vaultID)
	if err != nil {
		return vault.Handled{}, err
	}

	return vault.HandledAs(vault.HandlingStoredPending), nil
}

// errNoRoom reports that the bound on joining vaults left no room for one
// more.
var errNoRoom = errors.New("no room for another joining vault")

// joinRow creates the joining row of a vault the node has no row of, once
// the bound on joining vaults made room.
func (u chainUnit) joinRow(ctx context.Context, root artifacts.VaultManifest, changedAt time.Time) error {
	room, err := u.vaults.MakeRoomForJoining(ctx)
	if err != nil {
		return werr.Wrapf(err, "making room for a joining vault")
	}

	if !room {
		return werr.Wrapf(errNoRoom, "creating the joining vault")
	}

	inserted, err := u.vaults.InsertJoining(ctx, vault.NewJoining(root, changedAt))
	if err != nil {
		return werr.Wrapf(err, "creating the joining vault")
	}

	if !inserted {
		return werr.Wrapf(errJoinRaced, "creating the joining vault")
	}

	return nil
}

// retakeJoining readies a joining vault for a new proposal: its undecided
// earlier proposals go, and its first version becomes the lineage's when it
// differs, which the evaluator allows only while the managers decided
// nothing in the vault.
func (u chainUnit) retakeJoining(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, root artifacts.VaultManifest,
	changedAt time.Time,
) error {
	err := u.dropUndecided(ctx, memory, manifest, func(vault.Version) bool { return true })
	if err != nil {
		return err
	}

	return u.takeRoot(ctx, memory.Vault, root, changedAt)
}

// takeRoot gives a joining vault the lineage's first version when it holds
// another.
func (u chainUnit) takeRoot(
	ctx context.Context, row *vault.Vault, root artifacts.VaultManifest, changedAt time.Time,
) error {
	if root.Hash() == row.VaultHash {
		return nil
	}

	replaced, err := u.vaults.ReplaceJoiningRoot(ctx, row.VaultID, root, changedAt)
	if err != nil {
		return werr.Wrapf(err, "replacing the joining vault's first version")
	}

	return movedOne(replaced, "replacing the joining vault's first version")
}

// dropUndecided deletes, with its invitation, every stored proposal of a
// joining vault other than manifest that which selects and that carries no
// decision of either kind; a decided one is kept by the statement itself.
func (u chainUnit) dropUndecided(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, which func(vault.Version) bool,
) error {
	hash := manifest.Hash()

	for _, version := range memory.Versions {
		if version.VaultHash == hash || version.Status == vault.VersionStatusProvisional ||
			version.Status == vault.VersionStatusFinal || !which(version) {
			continue
		}

		_, err := u.versions.DropProposal(ctx, memory.Vault.VaultID, version.VaultHash)
		if err != nil {
			return werr.Wrapf(err, "giving up an undecided earlier proposal")
		}
	}

	return nil
}

// prune deletes the lineage entries of a joining vault no stored proposal
// reaches any more.
func (u chainUnit) prune(ctx context.Context, vaultID ids.VaultID) error {
	_, err := u.versions.PruneProvisional(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "pruning the lineage entries no proposal reaches")
	}

	return nil
}

// insertProposal stores a version and its invitation, undecided; an
// expired-only version's invitation is marked expired at once.
func (u chainUnit) insertProposal(
	ctx context.Context, manifest artifacts.VaultManifest, status vault.VersionStatus, receivedAt time.Time,
) error {
	version := laterRow(manifest, status, receivedAt)

	err := u.versions.InsertVersion(ctx, version)
	if err != nil {
		return werr.Wrapf(err, "storing the proposed version")
	}

	expiredAt := null.Null[time.Time]{}
	if status == vault.VersionStatusExpiredOnly {
		expiredAt = null.From(receivedAt)
	}

	err = u.versions.InsertInvitation(ctx, vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		Manager: nil, NodeRejection: nil, Revocation: nil, ExpiredAt: expiredAt, ExpiryNotice: nil,
		ExpiresAt: version.ExpiresAt, ReceivedAt: receivedAt, CreatedAt: receivedAt, UpdatedAt: receivedAt,
	})
	if err != nil {
		return werr.Wrapf(err, "storing the invitation to the proposed version")
	}

	return nil
}

// ── a lineage ────────────────────────────────────────────────────────────

func (u chainUnit) lineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, []vault.Conflict, error) {
	row := memory.Vault

	switch {
	case row == nil:
		handled, err := u.newcomerLineage(ctx, memory, entries)

		return handled, nil, err
	case row.State == vault.StateAccepted || row.State == vault.StateJoined:
		return u.memberLineage(ctx, memory, entries)
	case row.State == vault.StateJoining:
		handled, err := u.newcomerLineage(ctx, memory, entries)

		return handled, nil, err
	default:
		return vault.DroppedFor(vault.DropReasonNotJoinable), nil, nil
	}
}

// newcomerLineage holds a lineage for a vault the node has no row of or is
// joining, after binding it to a stored proposal it leads to.
func (u chainUnit) newcomerLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	root := entries[0].Manifest

	switch {
	case root.Version != artifacts.VaultManifestVersion1:
		return vault.DroppedFor(vault.DropReasonRootLayout), nil
	case memory.Vault == nil:
		return u.holdLineage(ctx, entries)
	case len(memory.LiveAcceptances()) > 0:
		return vault.DroppedFor(vault.DropReasonLiveAcceptance), nil
	case root.Hash() != memory.Vault.VaultHash && memory.HasManagerDecision():
		return vault.DroppedFor(vault.DropReasonRootMismatch), nil
	}

	given, err := u.bindLineage(ctx, memory, entries)
	if err != nil {
		return given, err
	}

	return u.holdLineage(ctx, entries)
}

// memberLineage places a lineage against the chain of a vault the node holds.
func (u chainUnit) memberLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, []vault.Conflict, error) {
	outcome, err := u.applyMemberLineage(ctx, memory, entries)
	if errors.Is(err, ErrChainRefused) {
		return vault.DroppedFor(vault.DropReasonUnverified), nil, errDiscard
	}

	if err != nil {
		return vault.Handled{}, nil, err
	}

	applied := vault.HandledAs(vault.HandlingLineageApplied)
	applied.Replaced = outcome.Replaced

	for _, change := range outcome.Changes {
		applied.Changes = append(applied.Changes, change.Change)
	}

	return applied, outcome.Reports, nil
}

// bindLineage stores a verified lineage for the newest undecided proposal of
// a joining vault that follows its last version, taking the vault's first
// version from the lineage when it differs. With nothing to bind to it does
// nothing; the outcome it returns matters only with an error, when the
// binding is given up.
func (u chainUnit) bindLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	held := vault.HandledAs(vault.HandlingLineageHeld)

	proposal, ok := newestUndecidedOn(memory, entries[len(entries)-1].Manifest.Hash())
	if !ok {
		return held, nil
	}

	changedAt := u.now()

	err := u.takeRoot(ctx, memory.Vault, entries[0].Manifest, changedAt)
	if err != nil {
		return held, err
	}

	err = u.versions.UpsertProvisional(ctx, memory.Vault.VaultID, entries[1:], proposal.VaultHash, changedAt)
	if errors.Is(err, vault.ErrLineageEntryStored) {
		return vault.DroppedFor(vault.DropReasonEntryStored), errDiscard
	}

	if err != nil {
		return held, werr.Wrapf(err, "storing the lineage entries of a stored proposal")
	}

	return held, u.prune(ctx, memory.Vault.VaultID)
}

// holdLineage holds a verified lineage for the vault. While another unit is
// changing the lineage held for the vault nothing is held and nothing this
// unit wrote is kept; the hub's next delivery tries again.
func (u chainUnit) holdLineage(ctx context.Context, entries []artifacts.LineageEntry) (vault.Handled, error) {
	err := u.lineages.HoldLineage(ctx, ids.VaultID(entries[0].Manifest.VaultID), entries, u.now())
	if errors.Is(err, vault.ErrHeldLineageBusy) {
		return vault.DroppedFor(vault.DropReasonHeldLineageBusy), errDiscard
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "holding the vault lineage")
	}

	return vault.HandledAs(vault.HandlingLineageHeld), nil
}

// ── the node's own decisions ─────────────────────────────────────────────

func (u chainUnit) takeBack(
	ctx context.Context, memory vault.Memory, decisions []artifact.Signed,
) (vault.Handled, error) {
	self, err := u.identity.Metadata(ctx)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "reading this signer's identity")
	}

	accepted, rejected := ownVerdicts(decisions, self)
	vaultID := memory.Vault.VaultID

	for _, hash := range slices.Sorted(maps.Keys(rejected)) {
		_, err = u.records.DeleteHashOnly(ctx, vaultID, hash)
		if err != nil {
			return vault.Handled{}, werr.Wrapf(err, "clearing an acceptance the node rejected")
		}
	}

	for _, hash := range slices.Sorted(maps.Keys(accepted)) {
		if rejected[hash] || !keepsHashOnly(memory, hash) {
			continue
		}

		err = u.keepHashOnly(ctx, memory, hash, accepted[hash])
		if err != nil {
			return vault.Handled{}, err
		}
	}

	return vault.HandledAs(vault.HandlingDecisionsApplied), nil
}

// keepHashOnly keeps the node's own acceptance of a version by hash, with
// the version's depth when the node stores it.
func (u chainUnit) keepHashOnly(
	ctx context.Context, memory vault.Memory, hash string, acceptance artifact.Signed,
) error {
	sequence := null.Null[uint64]{}
	if stored, ok := storedVersion(memory, hash); ok {
		sequence = null.From(stored.Sequence)
	}

	err := u.records.InsertHashOnly(ctx, memory.Vault.VaultID, vault.HashOnly{VaultHash: hash, Sequence: sequence},
		acceptance.Encode(), u.now())
	if err != nil {
		return werr.Wrapf(err, "keeping the node's own acceptance by hash")
	}

	return nil
}

// ownVerdicts sorts the decisions that are this node's own by what they
// decided, by version hash: the acceptances, each kept once as it came, and
// the rejections.
func ownVerdicts(
	decisions []artifact.Signed, self domainsigner.Identity,
) (map[string]artifact.Signed, map[string]bool) {
	accepted := map[string]artifact.Signed{}
	rejected := map[string]bool{}

	for _, decision := range decisions {
		acceptance, ok := ownDecision(decision, self)
		if !ok {
			continue
		}

		if acceptance.Decision == artifacts.DecisionRejected {
			rejected[acceptance.VaultHash] = true
		} else {
			accepted[acceptance.VaultHash] = decision
		}
	}

	return accepted, rejected
}

// ownDecision decodes one decision a hub returned as this node's own and
// reports whether it is: bytes that decode to exactly themselves, a valid
// decision (an acceptance or a rejection), this node as its signer and a
// signature its identity key verifies.
func ownDecision(signed artifact.Signed, self domainsigner.Identity) (*artifacts.VaultAcceptance, bool) {
	acceptance, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	if err != nil || !bytes.Equal(acceptance.Canonical(), signed.Canonical) {
		return nil, false
	}

	acceptance.IdentitySignature = bytes.Clone(signed.IdentitySignature)

	if acceptance.SignerID != self.SignerID.UUID() || acceptance.Validate() != nil ||
		acceptance.Verify(self.IdentityPublicKey) != nil {
		return nil, false
	}

	return acceptance, true
}

// keepsHashOnly reports whether the node keeps its own acceptance of a
// version by hash: not the vault's first version, not a version of its
// chain, not withdrawn for it, not stored at a depth its chain reaches, and
// not one whose invitation holds the managers' acceptance already.
func keepsHashOnly(memory vault.Memory, hash string) bool {
	if hash == memory.Vault.VaultHash || memory.WithdrawnForNode(hash) {
		return false
	}

	if slices.ContainsFunc(memory.Chain, func(link vault.Version) bool { return link.VaultHash == hash }) {
		return false
	}

	if stored, ok := storedVersion(memory, hash); ok && stored.Sequence <= memory.Vault.FinalSequence {
		return false
	}

	invitation, ok := invitationFor(memory, hash)

	return !ok || invitation.State != vault.InvitationStateAccepted
}

// ── reading the memory ───────────────────────────────────────────────────

// invitationFor is the invitation stored for a later version of the vault.
func invitationFor(memory vault.Memory, hash string) (vault.Invitation, bool) {
	index := slices.IndexFunc(memory.Invitations, func(invitation vault.Invitation) bool {
		return invitation.VaultHash == hash
	})
	if index < 0 {
		var none vault.Invitation

		return none, false
	}

	return memory.Invitations[index], true
}

// hashOnlyFor is the node's own acceptance of a version it knows only by
// hash.
func hashOnlyFor(memory vault.Memory, hash string) (vault.HashOnly, bool) {
	index := slices.IndexFunc(memory.HashOnly, func(known vault.HashOnly) bool { return known.VaultHash == hash })
	if index < 0 {
		var none vault.HashOnly

		return none, false
	}

	return memory.HashOnly[index], true
}

// newestUndecidedOn is the newest stored proposal of the vault that follows
// previous and carries no decision of either kind.
func newestUndecidedOn(memory vault.Memory, previous string) (vault.Version, bool) {
	var (
		newest vault.Version
		found  bool
	)

	for _, version := range memory.Versions {
		if version.PreviousVaultHash != previous || !undecidedProposal(memory, version) {
			continue
		}

		if !found || version.ReceivedAt.After(newest.ReceivedAt) {
			newest, found = version, true
		}
	}

	return newest, found
}

// undecidedProposal reports whether a stored version can still be decided
// and carries no decision of either kind.
func undecidedProposal(memory vault.Memory, version vault.Version) bool {
	if !undecidedStatus(version.Status) {
		return false
	}

	invitation, ok := invitationFor(memory, version.VaultHash)

	return !ok || (invitation.Manager == nil && invitation.NodeRejection == nil && invitation.Revocation == nil)
}

// verifiedLineage reports whether a lineage verifies on its own.
func verifiedLineage(entries []artifacts.LineageEntry) bool {
	return artifacts.VerifyLineage(entries) == nil
}

// laterVersionOf reports whether manifest is a valid later version of the
// vault the row holds, within the deepest sequence the node stores.
func laterVersionOf(row *vault.Vault, manifest artifacts.VaultManifest) bool {
	return row != nil && manifest.Version == artifacts.VaultManifestVersion2 && manifest.Sequence >= 1 &&
		manifest.Sequence <= vault.MaxSequence && ids.VaultID(manifest.VaultID) == row.VaultID &&
		manifest.Validate() == nil
}

// laterRow is a later version as the node stores one it received.
func laterRow(manifest artifacts.VaultManifest, status vault.VersionStatus, receivedAt time.Time) vault.Version {
	return vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status, BoundTo: "",
		Entry: nil, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: receivedAt, StatusAt: receivedAt,
	}
}

// judged is the outcome of a verdict that stores nothing: a deferral, a
// request for the lineage, or a refusal -- a verdict this package does not
// know included -- with the rule that decided.
func judged(verdict vault.Verdict) vault.Handled {
	handled := vault.HandledAs(vault.HandlingRefused)

	switch verdict.Outcome {
	case vault.OutcomeDeferred:
		handled.Handling = vault.HandlingDeferred
	case vault.OutcomeNeedLineage:
		handled.Handling = vault.HandlingLineageRequested
	case vault.OutcomeConsidered, vault.OutcomeExpiredOnly, vault.OutcomeRefused:
		handled.Handling = vault.HandlingRefused
	default:
		// An outcome this package does not know stores nothing: refused.
	}

	handled.Reason = verdict.Reason

	return handled
}

// self is this node as the evaluator needs it.
func (u chainUnit) self(ctx context.Context) (vault.Self, error) {
	metadata, err := u.identity.Metadata(ctx)
	if err != nil {
		return vault.Self{}, werr.Wrapf(err, "reading this signer's identity")
	}

	return vault.Self{
		SignerID: metadata.SignerID, IdentityFingerprint: metadata.IdentityFingerprint,
		EncryptionFingerprint: metadata.EncryptionFingerprint,
	}, nil
}
