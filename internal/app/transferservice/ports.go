package transferservice

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

// Versions reads the node's own memory of a vault. LoadMemory reads several
// tables, so it runs inside a unit or a consistent read.
//
// Implemented by internal/infrastructure/postgres.VaultVersionRepo.
type Versions interface {
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
	Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error)
}

// AccountReader reads the account rows the node holds; false when it holds
// none of the account.
//
// Implemented by internal/infrastructure/postgres.AccountRepo.
type AccountReader interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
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
