package transferservice

import (
	"context"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Manager opens the units the service reads and writes in. DoOutermost is a
// read-write unit of its own; DoConsistentRead one read-only snapshot. Both
// refuse a context that already carries an open unit.
//
// Implemented by internal/infrastructure/postgres.Manager.
type Manager interface {
	DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

// VaultLocker takes a vault's row lock inside the open unit; false when the
// node holds no row of the vault.
//
// Implemented by internal/infrastructure/postgres.VaultRepo.
type VaultLocker interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
}

// Versions reads the node's own memory of a vault, and one version the node
// stores under a hash in any vault it holds; false when it stores none.
// LoadMemory reads several tables, so it runs inside a unit or a consistent
// read.
//
// Implemented by internal/infrastructure/postgres.VaultVersionRepo.
type Versions interface {
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
}

// AccountReader reads the account rows the node holds; false when it holds
// none of the account. CountNonterminal counts what the account limit is
// compared with.
//
// Implemented by internal/infrastructure/postgres.AccountRepo.
type AccountReader interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	CountNonterminal(ctx context.Context) (int64, error)
}

// Certificates reads the node's own certificates of an account it holds:
// the one of a key epoch, false when there is none, and the key epochs of
// all of them, every one carrying the node's acceptance.
//
// Implemented by internal/infrastructure/postgres.CertificateRepo.
type Certificates interface {
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Certificate, bool, error)
	AcceptedKeyEpochs(ctx context.Context, accountID ids.AccountID) ([]int64, error)
}

// Settings reads the node's settings, as they stand or under their row lock
// inside the open unit; false when the node has none. The account limit is
// judged on them, and admitted only under the lock.
//
// Implemented by internal/infrastructure/postgres.SettingsRepo.
type Settings interface {
	Get(ctx context.Context) (*domainsettings.Settings, bool, error)
	GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error)
}

// TryStore keeps the tries the node admitted, one per account and key
// epoch. LockTry and the writes run inside the caller's unit, after the vault
// lock. PutTry reports false when the account already has a try at the key
// epoch, and transfer.ErrAttemptReused for an attempt id stored for another
// account or epoch; after that error the unit runs no further statement.
// TryByAttempt reads the try stored under an attempt without a lock; false
// when there is none. DeleteAborted deletes the try stored under the attempt
// only when the account and the manifest hash are its own too, and reports
// whether it did.
//
// Implemented by internal/infrastructure/postgres.TransferRepo.
type TryStore interface {
	LockTry(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) (*transfer.Try, bool, error)
	TryByAttempt(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error)
	HasTries(ctx context.Context, accountID ids.AccountID) (bool, error)
	PutTry(ctx context.Context, t transfer.Try) (bool, error)
	DeleteTry(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) error
	DeleteAborted(
		ctx context.Context, attemptID ids.AttemptID, accountID ids.AccountID, manifestHash string,
	) (bool, error)
}

// Auditor appends an event to the node's audit chain once per fact: unless
// an event of the type with the payload hash is on the chain already. It runs
// inside a unit.
//
// Implemented by internal/app/auditservice.Chain.
type Auditor interface {
	AppendIfAbsent(
		ctx context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, occurredAt time.Time,
	) (*audit.Event, error)
}

// HistoryStore keeps the final certificates of accounts the node holds no
// state of, one per account and key epoch. Put runs inside the caller's
// unit, after the vault lock, and reports false when the account already has
// a row for the epoch, which stays as it was stored. Greatest reads the row
// with the greatest key epoch; false when the account has none.
//
// Implemented by internal/infrastructure/postgres.HistoryRepo.
type HistoryStore interface {
	Put(ctx context.Context, h transfer.History) (bool, error)
	Greatest(ctx context.Context, accountID ids.AccountID) (*transfer.History, bool, error)
}

// Signer reads the node's own public identity.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type Signer interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// AuditLookup finds the earliest event of a type the audit chain records
// once per fact, by its payload hash; false when the chain holds none.
//
// Implemented by internal/infrastructure/postgres.AuditEventRepo.
type AuditLookup interface {
	FindByTypeAndPayload(ctx context.Context, eventType audit.EventType, payloadHash string) (*audit.Event, bool, error)
}
