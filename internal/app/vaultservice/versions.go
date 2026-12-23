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

// Versions is the signer process's record of how each vault's chain of
// versions changes for this node: a version becoming final, a version
// withdrawn, two versions of one depth that both claim to be final, and a
// lineage a hub sent. It is the only writer of the participants removed from a
// vault and of this node giving up its seat, which the session checks read to
// refuse sessions.
//
// The changes are reached only through one unit (runChain), which owns their
// transaction: it locks the vault row, reads the node's memory of the vault
// after taking the lock and hands that memory to the change, commits, and
// reports the conflicts the change recorded only after the commit. A memory
// the unit hands over is therefore never older than the lock. Each change
// also compares the vault row of the memory it is given with the locked row
// and refuses one that differs, which catches a memory the change was handed
// from elsewhere when the vault row moved since; it cannot see a memory whose
// row is unchanged while other rows of the vault moved.
//
// Kind: worker-facing surface.
type Versions struct {
	manager  ChainManager
	versions VersionStore
	records  VaultRecords
	vaults   ChainVaults
	auditor  AuditAppender
	identity AnnouncementIdentity
	reporter ConflictReporter
	now      func() time.Time
}

// ChainManager opens the transaction of one unit of chain changes. The unit
// is always its own: DoOutermost refuses a context that already carries an
// open unit, before anything runs.
type ChainManager interface {
	DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error
}

// VersionStore is the storage of a vault's later versions as the chain
// changes use it.
type VersionStore interface {
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	InsertVersion(ctx context.Context, v vault.Version) error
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

// VaultRecords is what the node remembers about a vault beyond its versions,
// as the chain changes write it: known and removed participants, conflicts,
// the managers' removal records, acceptances known only by hash and the
// lineage held for the vault.
type VaultRecords interface {
	AddKnown(ctx context.Context, vaultID ids.VaultID, p []vault.KnownParticipant, changedAt time.Time) error
	AddRemoved(ctx context.Context, vaultID ids.VaultID, p []vault.RemovedParticipant, changedAt time.Time) error
	InsertConflict(ctx context.Context, vaultID ids.VaultID, c vault.Conflict) (bool, error)
	DeleteRemovalRecord(ctx context.Context, vaultID ids.VaultID, removingHash string) (int64, error)
	DeleteHashOnly(ctx context.Context, vaultID ids.VaultID, vaultHash string) (int64, error)
	DeleteHashOnlyAtDepth(ctx context.Context, vaultID ids.VaultID, sequence uint64, except string) (int64, error)
	DropHeldLineage(ctx context.Context, vaultID ids.VaultID) (int64, error)
}

// ChainVaults is the vaults table as the chain changes use it: the row lock,
// how far the node's chain reaches, and the node's seat.
type ChainVaults interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
	AdvanceFinal(ctx context.Context, vaultID ids.VaultID, sequence uint64, changedAt time.Time) (int64, error)
	JoinChain(ctx context.Context, vaultID ids.VaultID, sequence uint64, changedAt time.Time) (int64, error)
	SetMembership(
		ctx context.Context, vaultID ids.VaultID, membership vault.Membership, changedAt time.Time,
	) (int64, error)
}

// VersionsParams is NewVersions' argument.
type VersionsParams struct {
	Manager  ChainManager
	Versions VersionStore
	Records  VaultRecords
	Vaults   ChainVaults
	Auditor  AuditAppender
	Identity AnnouncementIdentity
	Reporter ConflictReporter
	Now      func() time.Time
}

// NewVersions composes the chain changes. Every dependency is required: a
// change with nowhere to record its evidence, or a conflict with no one to
// report it to, is refused at composition rather than at the first change.
func NewVersions(p VersionsParams) (*Versions, error) {
	switch {
	case p.Manager == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the transaction manager is required")
	case p.Versions == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the version store is required")
	case p.Records == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the vault records are required")
	case p.Vaults == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the vault store is required")
	case p.Auditor == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the audit appender is required")
	case p.Identity == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the signer identity is required")
	case p.Reporter == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the conflict reporter is required")
	case p.Now == nil:
		return nil, werr.Wrapf(errorz.BackendFailure, "the clock is required")
	}

	return &Versions{
		manager: p.Manager, versions: p.Versions, records: p.Records, vaults: p.Vaults,
		auditor: p.Auditor, identity: p.Identity, reporter: p.Reporter, now: p.Now,
	}, nil
}
