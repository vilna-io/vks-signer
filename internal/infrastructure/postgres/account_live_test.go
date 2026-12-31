package postgres_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// accountStore writes the rows of an account's switch through the
// repositories as the signer process, under one accepted vault. The
// transactions and their attempts are set up by the owner, since a
// manager's decision is not the signer process's to write.
type accountStore struct {
	*versionStore

	accounts     *postgres.AccountRepo
	epochs       *postgres.EpochRepo
	certificates *postgres.CertificateRepo
	transactions *postgres.TransactionRepo
	ownerUnit    *postgres.Manager
	attempts     *postgres.CeremonyAttemptRepo
	setup        *postgres.TransactionRepo
	parent       *vault.Vault
}

func newAccountStore(t *testing.T, testDB *testDatabase) *accountStore {
	t.Helper()

	store := newVersionStore(t, testDB)
	owner := postgres.NewHandle(store.owner)

	return &accountStore{
		versionStore: store,
		accounts:     postgres.NewAccountRepo(store.worker), epochs: postgres.NewEpochRepo(store.worker),
		certificates: postgres.NewCertificateRepo(store.worker),
		transactions: postgres.NewTransactionRepo(store.worker),
		ownerUnit:    postgres.NewManager(owner), attempts: postgres.NewCeremonyAttemptRepo(owner),
		setup: postgres.NewTransactionRepo(owner), parent: store.acceptedVault(t),
	}
}

// unit runs fn in one signer-process unit.
func (s *accountStore) unit(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.workerUnit.Do(t.Context(), fn))
}

// provisioning creates an account of the store's vault at key epoch 0 with
// its first epoch.
func (s *accountStore) provisioning(t *testing.T) *account.Account {
	t.Helper()

	value, epoch := repositoryTestAccount(s.parent)
	s.unit(t, func(ctx context.Context) error {
		created, _, err := s.accounts.Create(ctx, value, epoch)
		require.True(t, created)

		return err
	})

	return value
}

// certificateAt is the account's certificate row at the key epoch, with the
// node's acceptance on it, distinct from every other one.
func certificateAt(value *account.Account, keyEpoch int64) *account.CertificateRow {
	label := fmt.Sprintf("%s at %d", value.AccountID, keyEpoch)

	return &account.CertificateRow{
		AccountID: value.AccountID, KeyEpoch: keyEpoch, VaultID: value.VaultID,
		VaultHash: value.Manifest.VaultHash, CertificateHash: hashOf("certificate of " + label),
		Acceptance: &account.SignedBytes{
			Bytes: []byte("acceptance of " + label), Hash: hashOf("acceptance of " + label),
		},
		AcceptedAt: repositoryTestTime(),
	}
}

// active creates an account of the store's vault active at key epoch 0
// under its certificate.
func (s *accountStore) active(t *testing.T) *account.Account {
	t.Helper()

	value := s.provisioning(t)
	certificate := certificateAt(value, 0)
	require.NoError(t, value.Activate(0, certificate.CertificateHash, "0xfirst", []byte{0x04, 0x01},
		repositoryTestTime()))

	s.unit(t, func(ctx context.Context) error {
		inserted, err := s.certificates.PutAcceptance(ctx, certificate)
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
		CertificateHash: certificateAt(value, int64(keyEpoch)).CertificateHash,
	}
}

// stateAt inserts the account's epoch and certificate rows at the key epoch
// in the caller's unit.
func (s *accountStore) stateAt(ctx context.Context, t *testing.T, value *account.Account, keyEpoch int64) error {
	t.Helper()

	now := repositoryTestTime()
	inserted, err := s.epochs.Insert(ctx, &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: keyEpoch, State: account.EpochStateActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return err
	}

	require.True(t, inserted)

	inserted, err = s.certificates.PutAcceptance(ctx, certificateAt(value, keyEpoch))
	require.True(t, inserted)

	return err
}

// switchTo moves the account to its state at the next key epoch from the
// state and key epoch it holds, with the rows of that state, in one unit,
// and reports the rows the switch rewrote.
func (s *accountStore) switchTo(t *testing.T, value *account.Account) int64 {
	t.Helper()

	keyEpoch := uint64(value.KeyEpoch) + 1

	expectedEpoch, expectedState := value.KeyEpoch, value.State
	require.NoError(t, value.Switch(projection(value, keyEpoch), repositoryTestTime().Add(time.Hour)))

	var affected int64

	s.unit(t, func(ctx context.Context) error {
		err := s.stateAt(ctx, t, value, int64(keyEpoch))
		if err != nil {
			return err
		}

		affected, err = s.accounts.Switch(ctx, value, expectedEpoch, expectedState)

		return err
	})

	return affected
}

func (s *accountStore) storedAccount(t *testing.T, accountID ids.AccountID) *account.Account {
	t.Helper()

	stored, found, err := s.accounts.GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// The switch rewrites the row from the state and key epoch it expects: a
// second switch from the same expectation finds nothing, and a failed row
// becomes active without its failure code.
func TestTheSwitchRewritesOnlyTheRowItExpects(t *testing.T) {
	t.Parallel()

	store := newAccountStore(t, newTestDatabaseOnShared(t))

	held := store.active(t)
	stale := held.Clone()
	require.Equal(t, int64(1), store.switchTo(t, held))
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

	require.Equal(t, int64(1), store.switchTo(t, failed))

	stored := store.storedAccount(t, failed.AccountID)
	require.Equal(t, failed, stored)
	require.Equal(t, account.StateActive, stored.State)
	require.False(t, stored.FailureCode.Valid, "the switch kept the failure code")
}

// The account row lock still excludes what it must: while one unit holds
// it, a second taker of the account row lock and the FOR SHARE of the unit
// that ends a signing attempt both wait for it.
func TestTheAccountRowLockExcludesASecondHolderAndTheSigningEndsShareLock(t *testing.T) {
	t.Parallel()

	store := newAccountStore(t, newTestDatabase(t))
	value := store.active(t)

	release, holder := heldUnit(t, store.worker, func(ctx context.Context) error {
		locked, found, err := store.accounts.GetLockByAccountID(ctx, value.AccountID)
		require.True(t, found)
		require.Equal(t, value, locked)

		return err
	})

	locker := store.secondWorker(t)
	locked := unitResult(t, locker, func(ctx context.Context) error {
		_, _, err := postgres.NewAccountRepo(locker).GetLockByAccountID(ctx, value.AccountID)

		return err
	})

	sharer := connectAsRole(t, store.testDB, signerRole)
	shared := make(chan error, 1)

	go func() {
		shared <- pgx.BeginFunc(context.WithoutCancel(t.Context()), sharer, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `SELECT 1 FROM accounts WHERE account_id = $1 FOR SHARE`, value.AccountID.UUID())

			return err
		})
	}()

	pgtest.AwaitRowLockWaiters(t, store.testDB.clone, 2, 5*time.Second,
		"the account row lock and FOR SHARE of the account row must wait for the held account row lock")

	release()
	require.NoError(t, <-holder)
	require.NoError(t, <-locked)
	require.NoError(t, <-shared)
}
