package transferservice

import (
	"context"
	"time"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Manager opens the units the admission reads and writes in. DoOutermost is
// a read-write unit of its own, so the caller acts on what committed;
// DoConsistentRead is one read-only snapshot. Both refuse a context that
// already carries an open unit.
//
// Implemented by internal/infrastructure/postgres.Manager.
type Manager interface {
	DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

// VaultLocker takes a vault's row lock inside the open unit, the first lock
// of the admission's unit; false when the node holds no row of the vault.
//
// Implemented by internal/infrastructure/postgres.VaultRepo.
type VaultLocker interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
}

// Versions reads the version the node stores under a hash, in any vault it
// holds, and the node's whole memory of one vault. LoadMemory reads several
// tables, so it runs inside a unit.
//
// Implemented by internal/infrastructure/postgres.VaultVersionRepo.
type Versions interface {
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
}

// Settings reads the node's settings, where the account limit is;
// GetLockBySingleton locks the row for the rest of the caller's unit, after
// the vault row. False when the manager never named the node.
//
// Implemented by internal/infrastructure/postgres.SettingsRepo.
type Settings interface {
	Get(ctx context.Context) (*domainsettings.Settings, bool, error)
	GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error)
}

// Accounts reads and writes the account rows of the admission.
// GetLockByAccountID locks the row FOR NO KEY UPDATE for the rest of the
// caller's unit, after the vault and settings rows; false when there is
// none. CountNonterminal counts what the account limit is compared with.
// InsertMoving inserts the provisioning row of an account the node becomes a
// holder of, false when a row exists; MoveProvisioning moves such a row onto
// a new run from the key epoch the caller judged under its lock, and reports
// how many rows it moved.
//
// Implemented by internal/infrastructure/postgres.AccountRepo.
type Accounts interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	CountNonterminal(ctx context.Context) (int64, error)
	InsertMoving(ctx context.Context, value *account.Account) (bool, error)
	MoveProvisioning(ctx context.Context, value *account.Account, expectedKeyEpoch int64) (int64, error)
}

// Epochs prepares the epoch row a run runs at: inserted, or set back to
// preparing; false when the stored row is active or retired. The store of a
// run's outcome locks the row and writes its new state.
//
// Implemented by internal/infrastructure/postgres.EpochRepo.
type Epochs interface {
	Prepare(ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time) (bool, error)
	GetLockByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Epoch, bool, error)
	UpdateState(ctx context.Context, value *account.Epoch) (int64, error)
}

// Shares reads the node's share of an account at a key epoch, false when it
// holds none, and erases the account's pending share, the one a run
// produced and the node has not accepted, reporting how many it erased.
// GetLock reads and locks the share at a key epoch for the rest of the
// caller's unit, and ListLock every share of the account; SetState moves the
// share at a key epoch to a state and reports how many rows it moved; Insert
// stores a share, false when its key epoch holds one.
//
// Implemented by internal/infrastructure/postgres.KeyShareRepo.
type Shares interface {
	Get(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Material, bool, error)
	GetLock(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Material, bool, error)
	DeletePending(ctx context.Context, accountID ids.AccountID) (int64, error)
	ListLock(ctx context.Context, accountID ids.AccountID) ([]*account.Material, error)
	SetState(
		ctx context.Context, accountID ids.AccountID, keyEpoch int64, state account.MaterialState, at time.Time,
	) (int64, error)
	Insert(ctx context.Context, value *account.Material) (bool, error)
}

// Certificates reads the node's certificate rows of an account: the one at a
// key epoch, the one of a certificate hash, the final at its greatest key
// epoch, and the greatest key epoch it signed an acceptance of. Each answers
// false when there is none. PutAcceptance stores the node's acceptance as a
// new row, and PutFinal a final's file and the node's statement, as a new
// row or on the row of the same certificate that holds no file yet, each
// inside the unit that holds the vault row, and each reports whether it
// did.
//
// Implemented by internal/infrastructure/postgres.CertificateRepo.
type Certificates interface {
	Get(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.CertificateRow, bool, error)
	ByHash(ctx context.Context, hash string) (*account.CertificateRow, bool, error)
	LatestFinal(ctx context.Context, accountID ids.AccountID) (*account.CertificateRow, bool, error)
	GreatestAccepted(ctx context.Context, accountID ids.AccountID) (uint64, bool, error)
	PutAcceptance(ctx context.Context, row *account.CertificateRow) (bool, error)
	PutFinal(ctx context.Context, row *account.CertificateRow) (bool, error)
}

// Counts reads the account's window counts at an instant and takes one more
// change run, self-test or acceptance under the count row's lock: false when
// the count is at limit within its window.
//
// Implemented by internal/infrastructure/postgres.CountRepo.
type Counts interface {
	Get(ctx context.Context, accountID ids.AccountID, now time.Time) (account.Counts, error)
	TakeRun(ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time) (bool, error)
	TakeSelfTest(ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time) (bool, error)
	TakeAcceptance(ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time) (bool, error)
}

// Runs reads and writes the node's run rows. GetByAttemptID reads the run
// under an attempt id, of any account and kind; EndLiveChange ends the
// account's live change run as replaced and names it, false when there is
// none; Insert stores a new run, false when a row holds its attempt id or the
// account holds a live change run. GetLockByAttemptID locks a run for the
// rest of the caller's unit and UpdateOutcome writes its new state.
// SelectOthersForKind lists the account's runs of one kind at one key
// epoch, but the one under exclude, oldest first.
//
// Implemented by internal/infrastructure/postgres.CeremonyAttemptRepo.
type Runs interface {
	GetByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	SelectOthersForKind(
		ctx context.Context, accountID ids.AccountID, keyEpoch int64, kind account.AttemptKind, exclude ids.AttemptID,
	) ([]*account.Attempt, error)
	GetLockByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	UpdateOutcome(ctx context.Context, value *account.Attempt) (int64, error)
	EndLiveChange(ctx context.Context, accountID ids.AccountID, now time.Time) (ids.AttemptID, bool, error)
	Insert(ctx context.Context, value *account.Attempt) (bool, error)
}

// Identity is the node's own public identity: its signer id and the identity
// key the node's own proofs verify under.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// Signer signs under the node's identity key its acceptance of a
// certificate, one signature over the canonical acceptance body, and its
// statement that it stored a final certificate, which it builds itself
// under the node's own signer id.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type Signer interface {
	SignCertificateAcceptance(ctx context.Context, value domainsigner.CertificateAcceptanceCanonical) ([]byte, error)
	SignCertificateStored(ctx context.Context, value artifacts.CertificateStored) (artifact.Signed, error)
}

// Descriptors are the suites this build runs, one descriptor each.
//
// Implemented by the crypto backend the signer process links.
type Descriptors interface {
	Descriptors() []mpc.Descriptor
}

// Auditor appends one event to the node's audit chain in the caller's unit,
// the last thing the unit writes. AppendIfAbsent appends an event of one of
// audit.RecordedOnceTypes only when none of its type with its payload hash is
// on the chain.
//
// Implemented by internal/app/auditservice.Chain.
type Auditor interface {
	Append(
		ctx context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, occurredAt time.Time,
	) (*audit.Event, error)
	AppendIfAbsent(
		ctx context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, occurredAt time.Time,
	) (*audit.Event, error)
}
