package transferservice

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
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

// AccountSwitcher reads and writes the account row the switch moves.
// GetLockByAccountID locks the row FOR NO KEY UPDATE for the rest of the
// caller's unit, after the vault row lock and, when the caller may insert the
// row, the settings row lock; false when there is none, and nothing is
// locked.
// InsertActive inserts a seat's new holder's row active, and reports false
// when a row of the account exists. Switch rewrites the row to the state the
// account holds from the key epoch and state the caller judged under its
// lock, and reports how many rows it rewrote. The writes run inside the
// caller's unit.
//
// Implemented by internal/infrastructure/postgres.AccountRepo.
type AccountSwitcher interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	InsertActive(ctx context.Context, value *account.Account) (bool, error)
	Switch(
		ctx context.Context, value *account.Account, expectedKeyEpoch int64, expectedState account.State,
	) (int64, error)
}

// EpochWriter reads and writes the account's epoch rows the switch retires,
// closes and inserts, inside the caller's unit and without a row lock: each
// write is an update that changes no key. Insert reports false when the
// epoch exists; Close fails every open epoch of the account under reason.
//
// Implemented by internal/infrastructure/postgres.EpochRepo.
type EpochWriter interface {
	GetByAccountIDAndKeyEpoch(
		ctx context.Context, accountID ids.AccountID, keyEpoch int64,
	) (*account.Epoch, bool, error)
	Insert(ctx context.Context, value *account.Epoch) (bool, error)
	UpdateState(ctx context.Context, value *account.Epoch) (int64, error)
	Close(ctx context.Context, accountID ids.AccountID, reason string, updatedAt time.Time) (int64, error)
}

// MaterialWriter is Materials with the writes of the switch, inside the
// caller's unit and without a row lock: Insert reports false when the key
// epoch holds a share already, UpdateState retires one and Abandon
// abandons the account's pending shares.
//
// Implemented by internal/infrastructure/postgres.MaterialRepo.
type MaterialWriter interface {
	Materials
	Insert(ctx context.Context, value *account.Material) (bool, error)
	UpdateState(ctx context.Context, value *account.Material) (int64, error)
	Abandon(ctx context.Context, accountID ids.AccountID, updatedAt time.Time) (int64, error)
}

// CertificateWriter is Certificates with the insert of the switch, inside
// the caller's unit; false when the key epoch holds a certificate row.
//
// Implemented by internal/infrastructure/postgres.CertificateRepo.
type CertificateWriter interface {
	Certificates
	Insert(ctx context.Context, value *account.Certificate) (bool, error)
}

// TransactionCloser closes, inside the switch's unit, the account's
// transactions bound to a key epoch other than the one it moves to:
// FailOfOtherEpochs the undecided and approved ones, and
// FailSigningOfOtherEpochs the signing ones whose attempt ended without
// success. Each reports how many it closed.
//
// Implemented by internal/infrastructure/postgres.TransactionRepo.
type TransactionCloser interface {
	FailOfOtherEpochs(
		ctx context.Context, accountID ids.AccountID, keyEpoch int64, code string, now time.Time,
	) (int64, error)
	FailSigningOfOtherEpochs(
		ctx context.Context, accountID ids.AccountID, keyEpoch int64, code string, now time.Time,
	) (int64, error)
}

// HistoryRecorder keeps a final certificate as the history of an account in
// a unit of its own, and answers what that came to.
//
// Implemented by Histories.
type HistoryRecorder interface {
	Record(ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame) (transfer.Recorded, error)
}

// Materials reads the node's sealed share of an account at a key epoch;
// false when it holds none.
//
// Implemented by internal/infrastructure/postgres.MaterialRepo.
type Materials interface {
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Material, bool, error)
}

// Certificates reads the node's own certificate of an account it holds at a
// key epoch; false when there is none.
//
// Implemented by internal/infrastructure/postgres.CertificateRepo.
type Certificates interface {
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Certificate, bool, error)
}

// Acceptances keeps the node's acceptance of an account at its mark, with or
// without an account row. Get reads it and GetLock locks its row for the
// rest of the caller's unit, after the vault lock, the account's try row
// lock and its restored share's row lock; each is false when the node
// accepted none, and GetLock then locks nothing. Raise stores an acceptance
// as the account's mark inside the caller's unit and reports false when the
// stored mark is at or above its key epoch, when the stored row names
// another vault, or when the node holds no row of the vault. Counted reads
// how many acceptances of the account above key epoch 0 its count holds at
// now, none past the count's end. TakeCount counts one inside the caller's
// unit, after the lock of the acceptance row when one exists and before
// that row is raised, and reports false when the count is at limit; a
// count it starts, or starts again past its end, ends at expiresAt.
//
// Implemented by internal/infrastructure/postgres.AcceptanceRepo.
type Acceptances interface {
	Get(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error)
	GetLock(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error)
	Raise(ctx context.Context, a account.Acceptance) (bool, error)
	Counted(ctx context.Context, accountID ids.AccountID, now time.Time) (int32, error)
	TakeCount(ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time) (bool, error)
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

// TryStore keeps the tries the node admitted, one per account whatever its
// key epoch, and its answers to requests for one seat of a try. AccountTry
// reads the account's try without a lock; false when there is none.
// LockAccountTry and the writes run inside the caller's unit, after the
// vault lock. PutTry reports false when the account already has a try at the
// key epoch, and transfer.ErrAttemptReused for an attempt id stored for
// another account; after that error the unit runs no further statement. A
// try of an account that holds one at another key epoch is a storage
// failure: the caller deletes the account's stored try first (DeleteTry),
// whatever its attempt. TryByAttempt
// reads the try stored under an attempt without a lock; false when there is
// none. DeleteAborted deletes the try stored under the attempt only when the
// account and the manifest hash are its own too, and reports whether it did.
// AttestKey stores the key attestation of the try admitted under the attempt,
// after the try row lock, and reports false when the try has one already or
// was admitted under another attempt.
// PutAnswer stores an answer after the try row lock and reports false when
// the try has an answer for the seat already, which stays as it was stored;
// transfer.ErrTryGone when no stored try holds the answer's attempt, after
// which the unit runs no further statement. Answer reads the answer for a
// seat of the account's try at a key epoch; false when there is none.
//
// Implemented by internal/infrastructure/postgres.TransferRepo.
type TryStore interface {
	AccountTry(ctx context.Context, accountID ids.AccountID) (*transfer.Try, bool, error)
	LockAccountTry(ctx context.Context, accountID ids.AccountID) (*transfer.Try, bool, error)
	TryByAttempt(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error)
	PutTry(ctx context.Context, t transfer.Try) (bool, error)
	AttestKey(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch uint64,
		attemptID ids.AttemptID,
		attestation transfer.Signed,
		at time.Time,
	) (bool, error)
	DeleteTry(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) error
	DeleteAborted(
		ctx context.Context, attemptID ids.AttemptID, accountID ids.AccountID, manifestHash string,
	) (bool, error)
	PutAnswer(ctx context.Context, a transfer.Answer) (bool, error)
	Answer(ctx context.Context, accountID ids.AccountID, keyEpoch uint64, seat string) (*transfer.Answer, bool, error)
}

// RestoreStore keeps what the node restored as a seat's new holder: the
// restore attestation of a try, and the seat share it restored, one per
// account, which belongs to its try until an acceptance the node signed
// attests it. The writes and LockRestored run inside the caller's unit,
// after the vault lock and the account's try row lock. Attest stores the
// attestation of a try of role new admitted under the attempt and reports
// false when the try has one already. PutRestored stores the account's
// restored share in place of the one it holds;
// transfer.ErrShareAttested when the share it holds is attested, and
// transfer.ErrTryGone when no stored try holds the share's attempt, after
// which the unit runs no further statement. Restored reads the account's
// restored share and LockRestored locks its row as well; false when there is
// none. Detach detaches the share of the try with the attempt from it and
// reports false when the account holds no share of that attempt. Consume
// deletes the account's attested share under the sealed hash, the one the
// switch sealed again as the account's key material, and reports false when
// the account holds none under it.
//
// Implemented by internal/infrastructure/postgres.TransferRepo.
type RestoreStore interface {
	Attest(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch uint64,
		attemptID ids.AttemptID,
		attestation transfer.Signed,
		at time.Time,
	) (bool, error)
	PutRestored(ctx context.Context, share transfer.RestoredShare) error
	Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error)
	LockRestored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error)
	Detach(ctx context.Context, accountID ids.AccountID, attemptID ids.AttemptID) (bool, error)
	Consume(ctx context.Context, accountID ids.AccountID, sealedHash string) (bool, error)
}

// OwnShares caches the node's own public share of an account at the key
// epoch of its material, read once. Put runs inside the caller's unit, which
// takes no other lock, and stores nothing when a value is cached already,
// which stays as it is; Get reads the cached value, false when there is
// none.
//
// Implemented by internal/infrastructure/postgres.OwnShareRepo.
type OwnShares interface {
	Get(ctx context.Context, accountID ids.AccountID, keyEpoch int64) ([]byte, bool, error)
	Put(ctx context.Context, accountID ids.AccountID, keyEpoch int64, share []byte, at time.Time) error
}

// CopyStore reads the backup copies the node holds, each of which it
// verified before it stored it. CopyForRestore reads the copy of a seat of an
// account by its backup hash, with the round it was stored under; false when
// there is none. It runs inside a unit or a consistent read. HasCopyOfSeat
// reports whether the node holds any copy of the seat of the account.
// SeatShares reads every own public share the node stores for a seat of the
// account, in its copies and its pins, once each, by seat.
//
// Implemented by internal/infrastructure/postgres.BackupRepo.
type CopyStore interface {
	CopyForRestore(
		ctx context.Context, accountID ids.AccountID, seat, backupHash string,
	) (*transfer.StoredCopy, bool, error)
	HasCopyOfSeat(ctx context.Context, accountID ids.AccountID, seat string) (bool, error)
	SeatShares(ctx context.Context, accountID ids.AccountID) (map[string][][]byte, error)
}

// KeyStore reads the node's own recovery key of a vault by its issue, with
// the private key sealed; false when the node holds none of that issue.
//
// Implemented by internal/infrastructure/postgres.RecoveryKeyRepo.
type KeyStore interface {
	OwnByIssue(ctx context.Context, vaultID ids.VaultID, issue uint64) (*backup.OwnKey, bool, error)
}

// Library is the MPC library's restore calls: the check of a share backup's
// ciphertext, the decryption of this issuer's part of one, the rebuild of a
// seat's share from the issuers' parts, and the public part of a share the
// node holds. Every buffer it is given is borrowed and stays the caller's to
// zero; the buffers it returns belong to the caller, who zeroes them.
// DecryptRestorePart checks nothing about the ciphertext: the caller passes
// only a copy it verified with VerifyShare before it stored it, under the
// same label.
//
// Implemented by internal/infrastructure/cbmpc.Backend.
type Library interface {
	VerifyShare(ctx context.Context, req mpc.VerifyShareRequest) error
	DecryptRestorePart(ctx context.Context, req mpc.DecryptPartRequest, recoveryKey *secret.Buf) (*secret.Buf, error)
	RestoreShare(ctx context.Context, req mpc.RestoreShareRequest, partials []*secret.Buf) (mpc.Material, error)
	OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error)
}

// Custody is the signer custodian's restore capability: it opens the node's
// recovery private key of a vault, seals its decryption part to a seat's new
// holder and signs it, signs a refusal, opens the parts sealed to the node,
// signs the node's restore attestation, seals a restored share, opens a
// share the node holds under its own binding and signs the node's key
// attestation of a try. The buffers it returns belong to the caller, who
// zeroes them; it retains and zeroes nothing it is given. A refusal of a
// value the caller should have judged first is errorz.BackendFailure, whose
// text the caller never logs; a part that does not open is
// transfer.ErrPartUnopened, with no detail.
//
// Implemented by internal/infrastructure/keyprotector.RestoreCustodian.
type Custody interface {
	OpenRecoveryKey(
		ctx context.Context, binding domainsigner.RecoveryKeyBinding, sealed secret.Sealed,
	) (*secret.Buf, error)
	SealRestorePart(
		ctx context.Context, part artifacts.ShareRestorePart, seal transfer.RestoreSeal, partial *secret.Buf,
	) (artifact.Signed, error)
	SignRestoreRefusal(ctx context.Context, part artifacts.ShareRestorePart) (artifact.Signed, error)
	OpenRestoreParts(
		ctx context.Context, parts []artifacts.RestoreLeafPart, issuers map[uuid.UUID]identity.PublicKey,
	) ([]*secret.Buf, error)
	SignShareRestoreAttestation(ctx context.Context, value artifacts.ShareRestoreAttestation) (artifact.Signed, error)
	SealMaterial(
		ctx context.Context,
		binding domainsigner.MaterialBinding,
		plaintext *secret.Buf,
	) (secret.Sealed, error)
	OpenMaterial(ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed) (*secret.Buf, error)
	SignKeyAttestation(ctx context.Context, value artifacts.KeyAttestation) (artifact.Signed, error)
}

// Directory resolves signers' public keys through the hub the frame came
// from. Nothing it answers is trusted: a key is used only once its
// fingerprint is the one the node's own vault version records.
//
// Implemented by the session's link to its hub.
type Directory interface {
	ResolveSigners(ctx context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error)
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

// HistoryStore keeps the final certificates of accounts, held or not, that
// the node verified on its chain, one per account and key epoch. Put runs
// inside the caller's unit, after the vault lock, and reports false when the
// account already has a row for the epoch, which stays as it was stored.
// ByHash reads the row of a certificate hash; false when the account has
// none. States reads the key epoch, version and certificate hash of each of
// the account's rows, by key epoch ascending.
//
// Implemented by internal/infrastructure/postgres.HistoryRepo.
type HistoryStore interface {
	Put(ctx context.Context, h transfer.History) (bool, error)
	ByHash(ctx context.Context, accountID ids.AccountID, certificateHash string) (*transfer.History, bool, error)
	States(ctx context.Context, accountID ids.AccountID) ([]transfer.HistoryState, error)
}

// Signer reads the node's own public identity and signs the node's
// acceptance of a certificate with it, over the acceptance's canonical
// bytes. It signs nothing else.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type Signer interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignCertificateAcceptance(ctx context.Context, value domainsigner.CertificateAcceptanceCanonical) ([]byte, error)
}

// AuditLookup finds the earliest event of a type the audit chain records
// once per fact, by its payload hash; false when the chain holds none.
//
// Implemented by internal/infrastructure/postgres.AuditEventRepo.
type AuditLookup interface {
	FindByTypeAndPayload(ctx context.Context, eventType audit.EventType, payloadHash string) (*audit.Event, bool, error)
}

// SelfTestStore keeps the self-tests of transfer tries the node adopted, one
// per try and quorum and at most one live per try, and the count of
// self-tests per account, which outlives the tries it counted.
//
// SelfTest reads a self-test as it was adopted, Attempt its lifecycle as an
// attempt of kind activation, ByQuorum the try's self-test for a sorted
// quorum, and Live the try's pending or running one; each is false when
// there is none. Started is how many self-tests the count of the account
// holds at now, none once its window ended.
//
// Put, TakeCount and ExpireOverdue run inside the caller's unit, after the
// vault row and the try row locks, the count first. Put reports false for
// an attempt id stored already, which stays as it is; transfer.ErrTryGone,
// transfer.ErrQuorumUsed and transfer.ErrSelfTestBusy each store nothing,
// and the unit runs no further statement after them. TakeCount counts one
// self-test of the account, whatever the key epoch of its try, and reports
// false when the count is at limit; a count that does not exist, or whose
// end has passed, starts with expiresAt as its end and the key epoch of the
// account's try, and a count that exists keeps both. ExpireOverdue ends a live
// self-test whose stored deadline is not after at, and reports whether it
// did.
//
// Implemented by internal/infrastructure/postgres.SelfTestRepo.
type SelfTestStore interface {
	SelfTest(ctx context.Context, attemptID ids.AttemptID) (*transfer.SelfTest, bool, error)
	Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	ByQuorum(
		ctx context.Context, accountID ids.AccountID, keyEpoch uint64, quorum []ids.SignerID,
	) (*transfer.SelfTest, bool, error)
	Live(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) (*transfer.SelfTest, bool, error)
	Started(ctx context.Context, accountID ids.AccountID, now time.Time) (int32, error)
	Put(ctx context.Context, s transfer.SelfTest) (bool, error)
	TakeCount(ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time) (bool, error)
	ExpireOverdue(ctx context.Context, attemptID ids.AttemptID, at time.Time) (bool, error)
}

// SelfTestLifecycle moves a self-test of a try through its life. LockAttempt
// locks the self-test's row alone for the rest of the caller's unit; false
// when there is none. Begin, Succeed and Fail are one statement each on that
// row, each reporting whether it moved the row: Begin from pending to
// running, a running one left as it is and reported begun; Succeed from
// running; Fail from pending or running, into failed, expired or
// native_state_lost, with no detail when detail is empty.
//
// Implemented by internal/infrastructure/postgres.SelfTestRepo.
type SelfTestLifecycle interface {
	LockAttempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	Begin(ctx context.Context, attemptID ids.AttemptID, at time.Time) (bool, error)
	Succeed(
		ctx context.Context,
		attemptID ids.AttemptID,
		response []byte,
		responseHash string,
		at time.Time,
	) (bool, error)
	Fail(
		ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code, detail string, at time.Time,
	) (bool, error)
}

// CeremonyLookup reads the node's ceremony attempt under an attempt id;
// false when there is none. A self-test never takes an id a ceremony holds.
//
// Implemented by internal/infrastructure/postgres.CeremonyAttemptRepo.
type CeremonyLookup interface {
	GetByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
}

// LiveAttempts is what this process runs right now: whether an attempt is
// registered with a live run, and the deadline its run's lease is held to;
// false when it holds none. A row the process runs is never expired from
// its stored deadline alone.
//
// Implemented by the worker's registry of live attempts.
type LiveAttempts interface {
	Registered(attemptID ids.AttemptID) bool
	LiveDeadline(attemptID ids.AttemptID) (time.Time, bool)
}
