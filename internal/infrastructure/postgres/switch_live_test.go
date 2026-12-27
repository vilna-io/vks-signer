package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// switchStore writes the rows of an account's switch through the
// repositories as the signer process, under one accepted vault. The
// transactions and their attempts are set up by the owner, since a
// manager's decision is not the signer process's to write.
type switchStore struct {
	*versionStore

	accounts     *postgres.AccountRepo
	epochs       *postgres.EpochRepo
	materials    *postgres.MaterialRepo
	certificates *postgres.CertificateRepo
	transactions *postgres.TransactionRepo
	ownerUnit    *postgres.Manager
	attempts     *postgres.CeremonyAttemptRepo
	setup        *postgres.TransactionRepo
	parent       *vault.Vault
}

func newSwitchStore(t *testing.T) *switchStore {
	t.Helper()

	store := newVersionStore(t)
	owner := postgres.NewHandle(store.owner)

	return &switchStore{
		versionStore: store,
		accounts:     postgres.NewAccountRepo(store.worker), epochs: postgres.NewEpochRepo(store.worker),
		materials: postgres.NewMaterialRepo(store.worker), certificates: postgres.NewCertificateRepo(store.worker),
		transactions: postgres.NewTransactionRepo(store.worker),
		ownerUnit:    postgres.NewManager(owner), attempts: postgres.NewCeremonyAttemptRepo(owner),
		setup: postgres.NewTransactionRepo(owner), parent: store.acceptedVault(t),
	}
}

// unit runs fn in one signer-process unit.
func (s *switchStore) unit(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.workerUnit.Do(t.Context(), fn))
}

// provisioning creates an account of the store's vault at key epoch 0 with
// its first epoch.
func (s *switchStore) provisioning(t *testing.T) *account.Account {
	t.Helper()

	value, epoch := repositoryTestAccount(s.parent)
	s.unit(t, func(ctx context.Context) error {
		created, _, err := s.accounts.Create(ctx, value, epoch)
		require.True(t, created)

		return err
	})

	return value
}

// certificateAt is the account's certificate row at the key epoch, distinct
// from every other one.
func certificateAt(accountID ids.AccountID, keyEpoch int64) *account.Certificate {
	label := fmt.Sprintf("%s at %d", accountID, keyEpoch)
	now := repositoryTestTime()

	return &account.Certificate{
		AccountID: accountID, KeyEpoch: keyEpoch,
		CertificateBytes: []byte("certificate of " + label), CertificateHash: hashOf("certificate of " + label),
		AcceptanceBytes: []byte("acceptance of " + label), AcceptanceHash: hashOf("acceptance of " + label),
		CreatedAt: now, UpdatedAt: now,
	}
}

// active creates an account of the store's vault active at key epoch 0
// under its certificate.
func (s *switchStore) active(t *testing.T) *account.Account {
	t.Helper()

	value := s.provisioning(t)
	certificate := certificateAt(value.AccountID, 0)
	require.NoError(t, value.Activate(0, certificate.CertificateHash, "0xfirst", []byte{0x04, 0x01},
		repositoryTestTime()))

	s.unit(t, func(ctx context.Context) error {
		inserted, err := s.certificates.Insert(ctx, certificate)
		require.True(t, inserted)

		if err != nil {
			return err
		}

		affected, err := s.accounts.UpdateProjection(ctx, value)
		require.Equal(t, int64(1), affected)

		return err
	})

	return value
}

// projection is the account's state at the key epoch, under its certificate
// row at that epoch.
func projection(value *account.Account, keyEpoch uint64) account.Projection {
	manifest := value.Manifest
	manifest.KeyEpoch = keyEpoch

	return account.Projection{
		VaultID: value.VaultID, Manifest: manifest, PublicKey: []byte{0x04, 0x02, byte(keyEpoch)},
		Address:         fmt.Sprintf("0xstate%d", keyEpoch),
		CertificateHash: certificateAt(value.AccountID, int64(keyEpoch)).CertificateHash,
	}
}

// stateAt inserts the account's epoch and certificate rows at the key epoch
// in the caller's unit.
func (s *switchStore) stateAt(ctx context.Context, t *testing.T, accountID ids.AccountID, keyEpoch int64) error {
	t.Helper()

	now := repositoryTestTime()
	inserted, err := s.epochs.Insert(ctx, &account.Epoch{
		AccountID: accountID, KeyEpoch: keyEpoch, State: account.EpochStateActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return err
	}

	require.True(t, inserted)

	inserted, err = s.certificates.Insert(ctx, certificateAt(accountID, keyEpoch))
	require.True(t, inserted)

	return err
}

// switchTo moves the account to its state at the key epoch from the state
// and key epoch it holds, with the rows of that state, in one unit, and
// reports the rows the switch rewrote.
func (s *switchStore) switchTo(t *testing.T, value *account.Account, keyEpoch uint64) int64 {
	t.Helper()

	expectedEpoch, expectedState := value.KeyEpoch, value.State
	require.NoError(t, value.Switch(projection(value, keyEpoch), repositoryTestTime().Add(time.Hour)))

	var affected int64

	s.unit(t, func(ctx context.Context) error {
		err := s.stateAt(ctx, t, value.AccountID, int64(keyEpoch))
		if err != nil {
			return err
		}

		affected, err = s.accounts.Switch(ctx, value, expectedEpoch, expectedState)

		return err
	})

	return affected
}

func (s *switchStore) storedAccount(t *testing.T, accountID ids.AccountID) *account.Account {
	t.Helper()

	stored, found, err := s.accounts.GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// A new holder's account row is inserted active before its certificate row
// exists, which the deferred reference to the certificate admits until the
// unit commits; without the certificate row the commit is refused.
func TestANewHolderRowIsInsertedActiveBeforeItsCertificate(t *testing.T) {
	t.Parallel()

	store := newSwitchStore(t)

	newHolder := func(t *testing.T, withCertificate bool) (*account.Account, error) {
		t.Helper()

		manifest := repositoryTestAccountManifest(store.parent)
		manifest.KeyEpoch = 2
		value, err := account.NewAccount(store.parent.VaultID, manifest, repositoryTestTime())
		require.NoError(t, err)
		require.NoError(t, value.Switch(projection(value, 2), repositoryTestTime()))

		err = store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
			inserted, insertErr := store.accounts.InsertActive(ctx, value)
			if insertErr != nil {
				return insertErr
			}

			require.True(t, inserted)

			now := repositoryTestTime()
			_, insertErr = store.epochs.Insert(ctx, &account.Epoch{
				AccountID: value.AccountID,
				KeyEpoch:  2,
				State:     account.EpochStateActive,
				CreatedAt: now,
				UpdatedAt: now,
			})
			if insertErr != nil {
				return insertErr
			}

			material := repositoryTestMaterial(value, 2, []byte("sealed again"), '5')
			material.State = account.MaterialStateActive
			_, insertErr = store.materials.Insert(ctx, material)
			if insertErr != nil || !withCertificate {
				return insertErr
			}

			_, insertErr = store.certificates.Insert(ctx, certificateAt(value.AccountID, 2))

			return insertErr
		})

		return value, err
	}

	value, err := newHolder(t, true)
	require.NoError(t, err)
	require.Equal(t, value, store.storedAccount(t, value.AccountID))

	var repeated bool
	store.unit(t, func(ctx context.Context) error {
		var insertErr error
		repeated, insertErr = store.accounts.InsertActive(ctx, value)

		return insertErr
	})
	require.False(t, repeated, "a second insert of the account stored a row")

	orphan, err := newHolder(t, false)
	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "%v", err)
	require.Equal(t, "accounts_active_certificate_fkey", postgresError.ConstraintName)

	_, found, err := store.accounts.GetByAccountID(t.Context(), orphan.AccountID)
	require.NoError(t, err)
	require.False(t, found, "a row without its certificate was committed")
}

// The switch rewrites the row from the state and key epoch it expects: a
// second switch from the same expectation finds nothing, and a failed row
// becomes active without its failure code.
func TestTheSwitchRewritesOnlyTheRowItExpects(t *testing.T) {
	t.Parallel()

	store := newSwitchStore(t)

	held := store.active(t)
	stale := held.Clone()
	require.Equal(t, int64(1), store.switchTo(t, held, 1))
	require.Equal(t, held, store.storedAccount(t, held.AccountID))
	require.Equal(t, int64(1), held.KeyEpoch)

	var affected int64

	store.unit(t, func(ctx context.Context) error {
		var err error
		affected, err = store.accounts.Switch(ctx, stale, 0, account.StateActive)

		return err
	})
	require.Zero(t, affected, "a switch from a state the row left rewrote it")
	require.Equal(t, held, store.storedAccount(t, held.AccountID))

	failed := store.provisioning(t)
	require.NoError(t, failed.Close("account.closed", repositoryTestTime()))
	store.unit(t, func(ctx context.Context) error {
		closed, err := store.accounts.UpdateProjection(ctx, failed)
		require.Equal(t, int64(1), closed)

		return err
	})

	require.Equal(t, int64(1), store.switchTo(t, failed, 1))

	stored := store.storedAccount(t, failed.AccountID)
	require.Equal(t, failed, stored)
	require.Equal(t, account.StateActive, stored.State)
	require.False(t, stored.FailureCode.Valid, "the switch kept the failure code")
}

// signingAttempt adopts a signing attempt of the account at the key epoch and
// moves it to the state.
func (s *switchStore) signingAttempt(
	ctx context.Context, t *testing.T, accountID ids.AccountID, keyEpoch int64, state account.AttemptState,
) (ids.AttemptID, error) {
	t.Helper()

	now := repositoryTestTime()
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	attempt := &account.Attempt{
		AttemptID: attemptID, AccountID: accountID, KeyEpoch: keyEpoch,
		Kind: account.AttemptKindSigning, State: account.AttemptStatePending,
		RequestBytes: []byte("request " + attemptID.String()), RequestHash: hashOf("request " + attemptID.String()),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}

	inserted, err := s.attempts.Insert(ctx, attempt)
	if err != nil {
		return attemptID, err
	}

	require.True(t, inserted)

	switch state {
	case account.AttemptStatePending:
		return attemptID, nil
	case account.AttemptStateRunning:
		err = attempt.Run(now)
	case account.AttemptStateSucceeded:
		err = attempt.Succeed([]byte("response"), hashOf("response "+attemptID.String()), now)
	case account.AttemptStateFailed:
		err = attempt.Fail("INVALID_ENVELOPE", now)
	case account.AttemptStateExpired:
		err = attempt.Expire(now)
	case account.AttemptStateNativeStateLost:
		err = attempt.LoseNativeState(now)
	default:
		require.FailNow(t, "no way to reach the attempt state", "%s", state)
	}

	require.NoError(t, err)

	affected, err := s.attempts.UpdateOutcome(ctx, attempt)
	require.Equal(t, int64(1), affected)

	return attemptID, err
}

// transaction stores a transaction of the account at the key epoch and moves
// it to the state; a transaction past approved signs under an attempt in the
// attempt state.
func (s *switchStore) transaction(
	t *testing.T, accountID ids.AccountID, keyEpoch int64,
	state transactiondomain.State, attemptState account.AttemptState,
) *transactiondomain.Transaction {
	t.Helper()

	intentID := uuid.Must(uuid.NewV7())
	row := repositoryTestTransaction(intentID, accountID, []byte("intent "+intentID.String()))
	row.IntentHash = hashOf("intent " + intentID.String())
	row.KeyEpoch = keyEpoch

	require.NoError(t, s.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := s.setup.Insert(ctx, row)
		if err != nil || state == transactiondomain.StatePendingDecision {
			return err
		}

		require.True(t, inserted)

		row.State = transactiondomain.StateApproved
		row.Decision = &transactiondomain.StoredDecision{
			Decision: transactiondomain.DecisionApproved,
			Source:   transactiondomain.DecisionSourceManager,
			ArtifactBytes: []byte(
				"approval " + intentID.String(),
			),
			ArtifactHash: hashOf("approval " + intentID.String()),
			DecidedAt:    repositoryTestTime(),
		}

		affected, err := s.setup.UpdateDecision(ctx, row)
		require.Equal(t, int64(1), affected)

		if err != nil || state == transactiondomain.StateApproved {
			return err
		}

		attemptID, err := s.signingAttempt(ctx, t, accountID, keyEpoch, attemptState)
		if err != nil {
			return err
		}

		row.State = transactiondomain.StateSigning
		row.SigningAttemptID = attemptID

		affected, err = s.setup.UpdateSigningAttempt(ctx, row, ids.AttemptID{})
		require.Equal(t, int64(1), affected)

		if err != nil {
			return err
		}

		if state == transactiondomain.StateParticipationCompleted {
			row.State = state
			affected, err = s.setup.UpdateParticipation(ctx, row, attemptID)
			require.Equal(t, int64(1), affected)
		}

		if state == transactiondomain.StateSigned {
			row.State = state
			row.Result = &transactiondomain.StoredResult{
				RawTransaction: []byte("raw"), TransactionHash: "0x" + intentID.String(),
				PayloadBytes: []byte("payload"), PayloadHash: hashOf("payload " + intentID.String()),
				Form: chain.FormTransaction,
			}
			affected, err = s.setup.UpdateResult(ctx, row, attemptID)
			require.Equal(t, int64(1), affected)
		}

		return err
	}))

	stored, found, err := s.transactions.GetByIntentID(t.Context(), row.IntentID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, state, stored.State)

	return stored
}

// stateOf reads the transaction's state, failure code and attempt.
func (s *switchStore) stateOf(t *testing.T, value *transactiondomain.Transaction) *transactiondomain.Transaction {
	t.Helper()

	stored, found, err := s.transactions.GetByIntentID(t.Context(), value.IntentID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// requireClosed holds that the transaction failed under the closure's code
// and kept its decision and attempt.
func (s *switchStore) requireClosed(t *testing.T, value *transactiondomain.Transaction) {
	t.Helper()

	stored := s.stateOf(t, value)
	require.Equal(t, transactiondomain.StateFailed, stored.State, "intent %s", value.IntentID)
	require.Equal(t, null.From(transactiondomain.ReasonKeyEpochChanged), stored.FailureCode)
	require.Equal(t, value.Decision, stored.Decision, "the closure changed the decision")
	require.Equal(t, value.SigningAttemptID, stored.SigningAttemptID, "the closure changed the attempt")
}

// The closure fails the undecided and approved transactions bound to another
// key epoch of the account, and leaves signing, completed and signed ones,
// and those of the key epoch the account moves to, as they are.
func TestTransactionsOfOtherEpochsAreClosed(t *testing.T) {
	t.Parallel()

	store := newSwitchStore(t)
	value := store.active(t)
	store.unit(t, func(ctx context.Context) error { return store.stateAt(ctx, t, value.AccountID, 1) })

	pending := store.transaction(t, value.AccountID, 0, transactiondomain.StatePendingDecision, "")
	approved := store.transaction(t, value.AccountID, 0, transactiondomain.StateApproved, "")
	kept := []*transactiondomain.Transaction{
		store.transaction(t, value.AccountID, 0, transactiondomain.StateSigning, account.AttemptStateFailed),
		store.transaction(t, value.AccountID, 0, transactiondomain.StateParticipationCompleted,
			account.AttemptStateRunning),
		store.transaction(t, value.AccountID, 0, transactiondomain.StateSigned, account.AttemptStateSucceeded),
		store.transaction(t, value.AccountID, 1, transactiondomain.StatePendingDecision, ""),
	}

	var closed int64

	store.unit(t, func(ctx context.Context) error {
		var err error
		closed, err = store.transactions.FailOfOtherEpochs(ctx, value.AccountID, 1,
			transactiondomain.ReasonKeyEpochChanged, repositoryTestTime().Add(time.Hour))

		return err
	})
	require.Equal(t, int64(2), closed)

	store.requireClosed(t, pending)
	store.requireClosed(t, approved)

	for _, row := range kept {
		require.Equal(t, row, store.stateOf(t, row), "intent %s in %s changed", row.IntentID, row.State)
	}
}

// The closure of signing transactions fails those of another key epoch whose
// attempt ended without success and keeps their attempt; a live or succeeded
// attempt keeps its transaction signing. The restart's closure does the same
// for every account against the key epoch of its row, and leaves the
// transactions of an account's current key epoch alone.
func TestSigningRowsOfOtherEpochsWithAnEndedAttemptAreClosed(t *testing.T) {
	t.Parallel()

	store := newSwitchStore(t)
	moved := store.active(t)
	other := store.active(t)

	signing := func(accountID ids.AccountID, attemptState account.AttemptState) *transactiondomain.Transaction {
		return store.transaction(t, accountID, 0, transactiondomain.StateSigning, attemptState)
	}

	ended := []*transactiondomain.Transaction{
		signing(moved.AccountID, account.AttemptStateFailed),
		signing(moved.AccountID, account.AttemptStateExpired),
		signing(moved.AccountID, account.AttemptStateNativeStateLost),
	}
	kept := []*transactiondomain.Transaction{
		signing(moved.AccountID, account.AttemptStateRunning),
		signing(moved.AccountID, account.AttemptStateSucceeded),
		signing(other.AccountID, account.AttemptStateFailed),
	}
	require.Equal(t, int64(1), store.switchTo(t, moved, 1))

	errRollBack := errors.New("the closure is rolled back")
	now := repositoryTestTime().Add(time.Hour)

	err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		closed, closeErr := store.transactions.FailSigningOfOtherEpochs(ctx, moved.AccountID, 1,
			transactiondomain.ReasonKeyEpochChanged, now)
		require.NoError(t, closeErr)
		require.Equal(t, int64(3), closed)

		return errRollBack
	})
	require.ErrorIs(t, err, errRollBack)

	for _, row := range append(ended, kept...) {
		require.Equal(t, row, store.stateOf(t, row), "a rolled back closure stayed")
	}

	var closed int64

	store.unit(t, func(ctx context.Context) error {
		var closeErr error
		closed, closeErr = store.transactions.FailSigningOfOtherEpochs(ctx, moved.AccountID, 1,
			transactiondomain.ReasonKeyEpochChanged, now)

		return closeErr
	})
	require.Equal(t, int64(3), closed)

	for _, row := range ended {
		store.requireClosed(t, row)
	}

	for _, row := range kept {
		require.Equal(t, row, store.stateOf(t, row), "intent %s changed", row.IntentID)
	}

	again := signing(moved.AccountID, account.AttemptStateExpired)

	store.unit(t, func(ctx context.Context) error {
		var closeErr error
		closed, closeErr = store.transactions.FailSigningLeftBehind(ctx, transactiondomain.ReasonKeyEpochChanged, now)

		return closeErr
	})
	require.Equal(t, int64(1), closed, "the restart's closure took more than the row left behind")
	store.requireClosed(t, again)

	for _, row := range kept {
		require.Equal(t, row, store.stateOf(t, row), "intent %s changed", row.IntentID)
	}
}

// The switch deletes the one attested share it sealed again, by its sealed
// hash: a share attached to its try, and an attested share under another
// sealed hash, stay.
func TestTheSwitchConsumesOnlyTheShareItSealedAgain(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)

	shareOf := func(t *testing.T, label string, marker byte, detach bool) (transfer.Try, string) {
		t.Helper()

		value := store.try(newAccountID(), 1, label, transfer.RoleNew)
		require.True(t, store.putTry(t, value))
		store.attest(t, value)

		share := store.restoredShare(value, marker)
		require.NoError(t, store.putRestored(t, share))

		if detach {
			require.True(t, store.detach(t, value.AccountID, value.AttemptID))
		}

		return value, artifact.Hash(share.Sealed.Encode())
	}

	consume := func(t *testing.T, accountID ids.AccountID, sealedHash string) bool {
		t.Helper()

		var consumed bool

		require.NoError(t, store.do(t, func(ctx context.Context) error {
			var err error
			consumed, err = store.tries.Consume(ctx, accountID, sealedHash)

			return err
		}))

		return consumed
	}

	attached, attachedHash := shareOf(t, "attached", 0x21, false)
	require.False(t, consume(t, attached.AccountID, attachedHash), "a share attached to its try was consumed")

	_, found := store.restored(t, attached.AccountID)
	require.True(t, found)

	detached, detachedHash := shareOf(t, "detached", 0x22, true)
	require.False(t, consume(t, detached.AccountID, attachedHash), "a share under another sealed hash was consumed")

	_, found = store.restored(t, detached.AccountID)
	require.True(t, found)

	require.True(t, consume(t, detached.AccountID, detachedHash))

	_, found = store.restored(t, detached.AccountID)
	require.False(t, found, "the consumed share stayed")
}

// The switch holds the account row FOR NO KEY UPDATE: the key share an audit
// insert under the account takes is free while it holds the row, and the
// account service's FOR UPDATE and the FOR SHARE of the unit that ends a
// signing attempt wait for it.
func TestTheSwitchsAccountLockLeavesKeyShareFree(t *testing.T) {
	t.Parallel()

	store := newSwitchStore(t)
	value := store.active(t)

	signerID := uuid.Must(uuid.NewV7())
	repositoryTestSignerIdentity(t, store.owner, signerID, repositoryTestTime())

	release, holder := heldUnit(t, store.worker, func(ctx context.Context) error {
		locked, found, err := store.accounts.GetNoKeyLock(ctx, value.AccountID)
		require.True(t, found)
		require.Equal(t, value, locked)

		return err
	})

	auditor := store.secondWorker(t)
	audited := unitResult(t, auditor, func(ctx context.Context) error {
		events := postgres.NewAuditEventRepo(auditor)

		err := events.LockChain(ctx)
		if err != nil {
			return err
		}

		now := repositoryTestTime()

		return events.Insert(ctx, &audit.Event{
			ActorKind: audit.ActorKindSystem, EventID: ids.EventID(uuid.Must(uuid.NewV7())),
			SignerID: ids.SignerID(signerID), VaultID: null.From(value.VaultID), AccountID: null.From(value.AccountID),
			EventType: audit.EventTypeAccountCreated, CanonicalBytes: []byte("event"), CanonicalHash: hashOf("event"),
			IdentitySignature: []byte("signature"), CreatedAt: now, UpdatedAt: now,
		})
	})

	select {
	case err := <-audited:
		require.NoError(t, err, "the audit insert under the account failed")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the audit insert under the account waited for the switch's lock")
	}

	locker := store.secondWorker(t)
	locked := unitResult(t, locker, func(ctx context.Context) error {
		_, _, err := postgres.NewAccountRepo(locker).GetLockByAccountID(ctx, value.AccountID)

		return err
	})

	sharer := connectAsRole(t, store.testDB.adminDSN, store.testDB.name, signerRole)
	shared := make(chan error, 1)

	go func() {
		shared <- pgx.BeginFunc(context.WithoutCancel(t.Context()), sharer, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `SELECT 1 FROM accounts WHERE account_id = $1 FOR SHARE`, value.AccountID.UUID())

			return err
		})
	}()

	pgtest.AwaitRowLockWaiters(t, store.testDB.shared, 2, 5*time.Second,
		"FOR UPDATE and FOR SHARE of the account row must wait for the switch's lock")

	release()
	require.NoError(t, <-holder)
	require.NoError(t, <-locked)
	require.NoError(t, <-shared)
}
