package backupservice

import (
	"context"
	"time"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Library is the MPC library's share backup calls. Each call takes the
// process's library gate for one computation and gives it back before it
// returns, so a caller never holds a transaction or another gate across it.
//
// GenerateRecoveryKey returns a recovery key pair: the public key, opaque,
// and the private key, which belongs to the caller to seal and zero.
//
// Implemented by internal/infrastructure/cbmpc.Backend.
type Library interface {
	GenerateRecoveryKey(ctx context.Context) ([]byte, *secret.Buf, error)
	EncryptShare(ctx context.Context, req mpc.EncryptShareRequest, material mpc.Material) (mpc.EncryptedShare, error)
	VerifyShare(ctx context.Context, req mpc.VerifyShareRequest) error
	OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error)
}

// Custody seals the node's recovery private keys and opens its shares under
// the node's master key. The binding is authenticated with what it seals, so
// a sealed key opens only under the vault and issue it was sealed for.
//
// Implemented over internal/infrastructure/keyprotector.SignerCustodian's
// recovery and material custodians.
type Custody interface {
	SealRecoveryKey(
		ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
	) (secret.Sealed, error)
	OpenMaterial(ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed) (*secret.Buf, error)
}

// Signer signs the node's own backup artifacts with its identity key. The
// signer id in every artifact is the node's own, whatever the caller names.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type Signer interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignRecoveryKey(
		ctx context.Context,
		vaultID ids.VaultID,
		issue uint64,
		heldIssues []uint64,
		publicKey []byte,
		createdAtUnixMs int64,
	) (artifact.Signed, error)
	SignShareBackup(ctx context.Context, value artifacts.ShareBackup) (artifact.Signed, error)
	SignBackupAttestation(ctx context.Context, value artifacts.BackupAttestation) (artifact.Signed, error)
}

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
	RemovedParticipants(ctx context.Context, vaultID ids.VaultID) ([]vault.RemovedParticipant, error)
}

// KeyStore keeps the node's own recovery keys and the newest announcement it
// verified from each other holder of a vault. Every method that writes runs
// inside the caller's unit, after the vault lock. Insert stores nothing for a
// vault the node is still joining or holds no row of (backup.ErrVaultJoining),
// and reports false when the vault holds a key of the issue already.
//
// Implemented by internal/infrastructure/postgres.RecoveryKeyRepo.
type KeyStore interface {
	Insert(ctx context.Context, key backup.OwnKey) (bool, error)
	Newest(ctx context.Context, vaultID ids.VaultID) (backup.OwnKey, bool, error)
	HeldOwn(ctx context.Context, vaultID ids.VaultID) ([]uint64, error)
	VaultsWithoutKey(ctx context.Context, after ids.VaultID, limit int32) ([]ids.VaultID, error)
	VaultsWithKey(ctx context.Context) ([]ids.VaultID, error)
	Seen(ctx context.Context, vaultID ids.VaultID) ([]backup.SeenKey, error)
	PutSeen(ctx context.Context, seen backup.SeenKey, updatedAt time.Time) error
	MarkConflict(ctx context.Context, vaultID ids.VaultID, signerID ids.SignerID, at time.Time) (bool, error)
	HeldIssues(ctx context.Context, vaultID ids.VaultID, self ids.SignerID) (backup.HeldIssues, error)
}

// Auditor writes one link of the node's audit chain inside the caller's unit,
// so the evidence commits or rolls back with what it is evidence of.
//
// Implemented by internal/app/auditservice.Chain.
type Auditor interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// BackupStore keeps the backup rounds of the accounts the node takes part in
// backing up, their key sets, the copies it verified and the pins of each
// seat's own public share. Every method that writes runs inside the
// caller's unit, after the vault lock, and carries its rule in its statement:
// the greatest round id never moves back, a round is stored only under its
// account's vault (backup.ErrAccountInAnotherVault), nothing is recorded for
// a vault the node is still joining (backup.ErrVaultJoining). It lists the
// methods a round start uses.
//
// Implemented by internal/infrastructure/postgres.BackupRepo.
type BackupStore interface {
	Account(ctx context.Context, accountID ids.AccountID) (backup.AccountRounds, bool, error)
	PutAccount(ctx context.Context, a backup.AccountRounds, updatedAt time.Time) error
	Round(ctx context.Context, accountID ids.AccountID, roundID ids.RoundID) (backup.Round, bool, error)
	InsertRound(ctx context.Context, round backup.Round) error
	DeleteStarted(ctx context.Context, accountID ids.AccountID) (int64, error)
	CountUnconfirmed(ctx context.Context, accountID ids.AccountID, vaultHash, certificateHash string) (int64, error)
}

// CopyStore keeps the copies of a round the node verified and the pin of
// each seat's own public share: the second role of the backup repository,
// what the verification of a round's copies calls. Every method that writes
// runs inside the caller's unit, after the vault lock, and carries its rule
// in its statement: a round moves to attested only from started
// (backup.ErrRoundNotInState otherwise, with no copy stored), a pin once
// written is never replaced, and a pin's mismatch is recorded once.
//
// Implemented by internal/infrastructure/postgres.BackupRepo.
type CopyStore interface {
	Pins(ctx context.Context, accountID ids.AccountID) ([]backup.Pin, error)
	InsertPin(ctx context.Context, pin backup.Pin) (bool, error)
	MarkPinMismatch(ctx context.Context, accountID ids.AccountID, seat string, at time.Time) (bool, error)
	RecordAttestation(
		ctx context.Context,
		accountID ids.AccountID,
		roundID ids.RoundID,
		attestation backup.Signed,
		copies []backup.Copy,
		attestedAt time.Time,
	) error
}

// ResultStore keeps what a round's result changes: the third role of the
// backup repository, what the confirmation of a round calls. Every method
// that writes runs inside the caller's unit, after the vault lock, and
// carries its rule in its statement: a round moves to confirmed only from
// attested (backup.ErrRoundNotInState otherwise, with nothing changed), and
// older copies go only once the named round is confirmed and holds a copy
// of their seat itself.
//
// Implemented by internal/infrastructure/postgres.BackupRepo.
type ResultStore interface {
	Copies(ctx context.Context, accountID ids.AccountID, roundID ids.RoundID) ([]backup.Copy, error)
	Confirm(
		ctx context.Context,
		accountID ids.AccountID,
		roundID ids.RoundID,
		result []backup.SignedAttestation,
		at time.Time,
	) error
	DeleteOlderCopies(ctx context.Context, accountID ids.AccountID, roundID ids.RoundID, seats []string) (int64, error)
	DeleteEmptyRounds(ctx context.Context, accountID ids.AccountID, keep ids.RoundID) (int64, error)
}

// InventoryStore reads what an inventory lists: the fourth role of the
// backup repository. CopiesForInventory reads, in one statement, the copies
// the node holds of an account under a vault, by seat and then round, at
// most pairing.MaxInventoryEntries+1 of them; an account whose backup record
// names another vault, or that has none, has none.
//
// Implemented by internal/infrastructure/postgres.BackupRepo.
type InventoryStore interface {
	CopiesForInventory(
		ctx context.Context,
		vaultID ids.VaultID,
		accountID ids.AccountID,
	) ([]pairing.InventoryEntry, error)
}

// AccountReader reads the accounts the node holds: the account row, the
// sealed share of one key epoch and the certificate of one key epoch, each
// false when there is none.
//
// Implemented over internal/infrastructure/postgres.AccountRepo,
// MaterialRepo and CertificateRepo.
type AccountReader interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	Material(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Material, bool, error)
	Certificate(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Certificate, bool, error)
}

// Switcher takes a final certificate of an account above key epoch 0 as the
// account's state on the node when the node's rule takes it: in one unit of
// its own, which it opens and commits itself and so refuses to run inside
// an open one, it switches the account, keeps the certificate as history,
// or stores nothing, and reports which.
//
// Implemented by internal/app/transferservice.Switches.
type Switcher interface {
	Take(ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame) (transfer.Switched, error)
}
