package accountservice

import (
	"context"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// AccountRepository is the accounts table as the lifecycle uses it: read, locked,
// admitted and projected.
type AccountRepository interface {
	// Create inserts the account with its first epoch. It reports whether a
	// row was inserted, and whether the insert was refused because the vault
	// already holds an unfinished account; a unit that saw the second must end.
	// Neither false means the id is taken, and the caller reads the row.
	Create(ctx context.Context, value *account.Account, epoch *account.Epoch) (created, vaultHeld bool, err error)
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	UpdateProjection(ctx context.Context, value *account.Account) (int64, error)
	// CountNonterminal is the signer-wide admission ceiling's read: the
	// accounts in provisioning or active, and every account the node holds no
	// row of but a transfer try, once. Failed accounts remain history but do
	// not consume a live-account slot.
	CountNonterminal(ctx context.Context) (int64, error)
	// HasTransferState reports whether the node holds a history row or a
	// transfer try of the account: the account exists elsewhere.
	HasTransferState(ctx context.Context, accountID ids.AccountID) (bool, error)
	// CountUnfinishedByVault is the one-key-generation-per-vault gate's read.
	// It is meaningful only under the admission's own lock, which is where
	// Admit calls it.
	CountUnfinishedByVault(ctx context.Context, vaultID ids.VaultID) (int64, error)
}

// CloseMaterials retires every pending share belonging to an account without
// opening or deleting sealed material.
type CloseMaterials interface {
	Abandon(ctx context.Context, accountID ids.AccountID, updatedAt time.Time) (int64, error)
}

// CloseEpochs terminates the account's open epoch with the Hub's reason.
type CloseEpochs interface {
	Close(ctx context.Context, accountID ids.AccountID, reason string, updatedAt time.Time) (int64, error)
}

// VersionReader resolves a vault hash to the vault version this signer
// holds: the first version from the vault row, a later one from the versions
// it stored. Beside that read the admission gate needs what decides whether
// the vault takes a new account at all: its current final version, the only
// one a new account's key is generated under, of either manifest layout and
// at any depth; whether this signer still holds a seat in it; and the
// participants it knows were removed from it.
type VersionReader interface {
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
	CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error)
	Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error)
	RemovedParticipants(ctx context.Context, vaultID ids.VaultID) ([]vault.RemovedParticipant, error)
}

// SettingsReader reads the manager-owned singleton. Admit consumes one field
// of it, the ceiling, and refuses rather than guesses when it cannot read.
//
// GetLockBySingleton is the read admission makes, and it is a separate method rather
// than a flag because it is a separate CAPABILITY: it takes the singleton's
// row lock, which is what serialises every admission against every other one,
// and it may only be called inside a transaction.
type SettingsReader interface {
	Get(ctx context.Context) (*domainsettings.Settings, bool, error)
	GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error)
}

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction, exactly as the manager decision path does: an audit append
// that fails rolls the whole transition back. The one exception is the
// ceiling's refusal, recorded in its own transaction, separate from the one
// an admission commits — because a refused admission must still leave its
// evidence behind.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
	AppendIfLatestDiffers(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// Lifecycle is the signer process's account lifecycle: the admission of the
// account manifests the Hub announces and the Hub's terminal statement about an
// account. It is called by workers in the same process and is never wired to
// the management transport.
//
// Kind: worker-facing surface.
type Lifecycle struct {
	manager     Manager
	accounts    AccountRepository
	vaults      VersionReader
	settings    SettingsReader
	auditor     AuditAppender
	materials   CloseMaterials
	epochs      CloseEpochs
	descriptors BackendDescriptors
	now         func() time.Time
}

// LifecycleParams is NewLifecycle's argument. It is a struct because nine
// positional parameters of port types is a call nobody can read, and a
// transposed pair of them would compile.
type LifecycleParams struct {
	Manager     Manager
	Accounts    AccountRepository
	Vaults      VersionReader
	Settings    SettingsReader
	Auditor     AuditAppender
	Materials   CloseMaterials
	Epochs      CloseEpochs
	Descriptors BackendDescriptors
	Now         func() time.Time
}

func NewLifecycle(params LifecycleParams) *Lifecycle {
	return &Lifecycle{
		manager:     params.Manager,
		accounts:    params.Accounts,
		vaults:      params.Vaults,
		settings:    params.Settings,
		auditor:     params.Auditor,
		materials:   params.Materials,
		epochs:      params.Epochs,
		descriptors: params.Descriptors,
		now:         params.Now,
	}
}
