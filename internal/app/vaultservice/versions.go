package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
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
	rejecter  *OwnRejections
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
	HashesOfOtherVaults(ctx context.Context, vaultID ids.VaultID, hashes []string) ([]string, error)
	SetVersionStatus(
		ctx context.Context,
		vaultID ids.VaultID,
		vaultHash string,
		status vault.VersionStatus,
		cause null.Null[vault.WithdrawalCause],
		entry *artifacts.LineageEntry,
		changedAt time.Time,
	) (int64, error)
}

// VaultRecords is what the node remembers about a vault beyond its versions:
// known and removed participants, conflicts, the managers' removal records,
// acceptances known only by hash, and the notices that a version expired
// before all its participants accepted it.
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
	SetHashOnlySequence(ctx context.Context, vaultID ids.VaultID, vaultHash string, sequence uint64) (int64, error)
	RecordExpiryNotice(ctx context.Context, vaultID ids.VaultID, vaultHash string, n vault.ExpiryNotice) (int64, error)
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
// the node's chain reaches, the node's seat, the acceptances of the first
// version a verified lineage brings, and the row of a vault the node joins
// through a later version.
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
		ctx context.Context, vaultID ids.VaultID, root artifacts.LineageEntry, changedAt time.Time,
	) (int64, error)
	SetRootEntry(ctx context.Context, vaultID ids.VaultID, entry artifacts.LineageEntry, changedAt time.Time) error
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
	Rejecter  *OwnRejections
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
		{p.Rejecter == nil, "the node's own rejections"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Versions{
		manager: p.Manager, versions: p.Versions, records: p.Records, lineages: p.Lineages, vaults: p.Vaults,
		auditor: p.Auditor, identity: p.Identity, reporter: p.Reporter, requester: p.Requester,
		rejecter: p.Rejecter, now: p.Now,
	}, nil
}
