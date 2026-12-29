package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// acceptanceAt is the node's acceptance of the account at the key epoch
// under the vault, its signed bytes standing in as bytes the repository does
// not read.
func acceptanceAt(
	vaultID ids.VaultID, accountID ids.AccountID, keyEpoch uint64, acceptedAt time.Time,
) account.Acceptance {
	label := fmt.Sprintf("%s at %d", accountID, keyEpoch)
	signed := []byte("acceptance of " + label)

	return account.Acceptance{
		AccountID: accountID, VaultID: vaultID, KeyEpoch: keyEpoch,
		CertificateHash: hashOf("certificate of " + label), Bytes: signed, Hash: artifact.Hash(signed),
		AcceptedAt: acceptedAt,
	}
}

// raise raises the acceptance in one signer-process unit after the vault
// lock, as every writer of the row does.
func raise(t *testing.T, store *versionStore, repo *postgres.AcceptanceRepo, a account.Acceptance) bool {
	t.Helper()

	var raised bool

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := store.vaults.GetLockByVaultID(ctx, a.VaultID)
		if err != nil {
			return err
		}

		raised, err = repo.Raise(ctx, a)

		return err
	}))

	return raised
}

func storedAcceptance(t *testing.T, repo *postgres.AcceptanceRepo, accountID ids.AccountID) *account.Acceptance {
	t.Helper()

	stored, found, err := repo.Get(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// The mark only rises: an acceptance at the mark or below it changes
// nothing, and neither does one under another vault, even above the mark.
func TestTheMarkRisesOnlyUpward(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	other := store.acceptedVault(t)
	repo := postgres.NewAcceptanceRepo(store.worker)
	accountID := newAccountID()

	first := acceptanceAt(accepted.VaultID, accountID, 0, store.now)
	require.True(t, raise(t, store, repo, first))

	again := acceptanceAt(accepted.VaultID, accountID, 0, store.now.Add(time.Minute))
	again.CertificateHash = hashOf("another certificate at the mark")
	require.False(t, raise(t, store, repo, again), "an acceptance at the mark was stored")
	require.Equal(t, first, *storedAcceptance(t, repo, accountID))

	higher := acceptanceAt(accepted.VaultID, accountID, 2, store.now.Add(2*time.Minute))
	require.True(t, raise(t, store, repo, higher))
	require.Equal(t, higher, *storedAcceptance(t, repo, accountID))

	require.False(t, raise(t, store, repo, acceptanceAt(accepted.VaultID, accountID, 1, store.now.Add(3*time.Minute))),
		"an acceptance below the mark was stored")
	require.Equal(t, higher, *storedAcceptance(t, repo, accountID))

	require.False(t, raise(t, store, repo, acceptanceAt(other.VaultID, accountID, 3, store.now.Add(4*time.Minute))),
		"the row moved to another vault")
	require.Equal(t, higher, *storedAcceptance(t, repo, accountID))
}

// A row is read and locked by its account alone, and the lock holds a second
// unit's lock of the row until the first commits. The API process reads no
// row.
func TestAnAcceptanceRowIsReadAndLockedByItsAccount(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	accepted := store.acceptedVault(t)
	repo := postgres.NewAcceptanceRepo(store.worker)
	accountID := newAccountID()

	stored := acceptanceAt(accepted.VaultID, accountID, 0, store.now)
	require.True(t, raise(t, store, repo, stored))
	require.Equal(t, stored, *storedAcceptance(t, repo, accountID))

	_, found, err := repo.Get(t.Context(), newAccountID())
	require.NoError(t, err)
	require.False(t, found, "another account found the row")

	lock := func(handle postgres.Handle, read **account.Acceptance) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			locked, lockFound, lockErr := postgres.NewAcceptanceRepo(handle).GetLock(ctx, accountID)
			if lockErr != nil {
				return lockErr
			}

			if !lockFound {
				return errors.New("the locked row is not found")
			}

			*read = locked

			return nil
		}
	}

	var held, waited *account.Acceptance

	second := store.secondWorker(t)
	release, first := heldUnit(t, store.worker, lock(store.worker, &held))
	waiting := unitResult(t, second, lock(second, &waited))

	pgtest.AwaitRowLockWaiters(t, store.testDB.clone, 1, 5*time.Second,
		"the second lock must wait on the row the first holds")
	select {
	case err := <-waiting:
		require.FailNow(t, "the second lock did not wait for the first unit", "%v", err)
	default:
	}

	release()
	require.NoError(t, <-first)
	require.NoError(t, <-waiting)
	require.Equal(t, stored, *held)
	require.Equal(t, stored, *waited)

	locked := false

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, lockFound, lockErr := repo.GetLock(ctx, newAccountID())
		locked = lockFound

		return lockErr
	}))
	require.False(t, locked, "another account locked the row")

	_, _, err = postgres.NewAcceptanceRepo(store.api).Get(t.Context(), accountID)
	require.Error(t, err, "the API process reads no acceptance")
}

// A node accepts before it holds the account, so a row needs only its
// stored vault; a joining vault takes none, and neither does a vault the
// node does not store.
func TestAnAcceptanceRowNeedsNoAccountRow(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	joining := store.joiningVault(t, store.now)
	repo := postgres.NewAcceptanceRepo(store.worker)

	held := newAccountID()
	require.True(t, raise(t, store, repo, acceptanceAt(accepted.VaultID, held, 0, store.now)))
	require.Equal(t, 0, store.countRows(t, `SELECT count(*) FROM accounts WHERE account_id = $1`, held.UUID()))

	refused := newAccountID()
	require.False(t, raise(t, store, repo, acceptanceAt(joining.VaultID, refused, 0, store.now)),
		"a joining vault took an acceptance")

	_, found, err := repo.Get(t.Context(), refused)
	require.NoError(t, err)
	require.False(t, found)

	unstored := newAccountID()
	var raised bool
	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		var raiseErr error
		raised, raiseErr = repo.Raise(ctx, acceptanceAt(ids.VaultID(uuid.Must(uuid.NewV7())), unstored, 0, store.now))

		return raiseErr
	}))
	require.False(t, raised, "a vault the node does not store took an acceptance")

	_, found, err = repo.Get(t.Context(), unstored)
	require.NoError(t, err)
	require.False(t, found)
}

// insertAcceptanceRow inserts an acceptance row as the database's owner,
// past the repository, so that the table's own checks judge it.
func insertAcceptanceRow(
	t *testing.T, store *versionStore, vaultID ids.VaultID,
	keyEpoch int64, certificateHash string, acceptance []byte, acceptanceHash string,
) error {
	t.Helper()

	_, err := store.owner.Exec(t.Context(), `
		INSERT INTO account_acceptances (
			account_id, vault_id, key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		uuid.Must(uuid.NewV7()), vaultID.UUID(), keyEpoch, certificateHash, acceptance, acceptanceHash, store.now)

	return err
}

// The table refuses a row its checks do not admit, each by its own name and
// each case for one reason alone.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one connection.
func TestTheAcceptanceRowShapeIsEnforced(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	valid := hashOf("certificate")
	unprefixed := strings.Repeat("f", len(valid))
	short := valid[:len(valid)-1]
	acceptance := []byte("acceptance")

	for _, tc := range []struct {
		name           string
		constraint     string
		keyEpoch       int64
		hash           string
		bytes          []byte
		acceptanceHash string
	}{
		{"a negative key epoch", "account_acceptances_key_epoch_check", -1, valid, acceptance, artifact.Hash(acceptance)},
		{
			"a certificate hash without its prefix", "account_acceptances_certificate_hash_check",
			0, unprefixed, acceptance, artifact.Hash(acceptance),
		},
		{
			"a certificate hash of another length", "account_acceptances_certificate_hash_check",
			0, short, acceptance, artifact.Hash(acceptance),
		},
		{"no acceptance bytes", "account_acceptances_acceptance_bytes_check", 0, valid, []byte{}, artifact.Hash(nil)},
		{
			"acceptance bytes over the bound", "account_acceptances_acceptance_bytes_check", 0, valid,
			bytes.Repeat([]byte{0x61}, account.MaxAcceptanceBytes+1), valid,
		},
		{
			"an acceptance hash without its prefix", "account_acceptances_acceptance_hash_check",
			0, valid, acceptance, unprefixed,
		},
		{
			"an acceptance hash of another length", "account_acceptances_acceptance_hash_check",
			0, valid, acceptance, short,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := insertAcceptanceRow(t, store, accepted.VaultID, tc.keyEpoch, tc.hash, tc.bytes, tc.acceptanceHash)
			require.Equal(t, "23514", postgresCode(t, err))

			var postgresError *pgconn.PgError
			require.ErrorAs(t, err, &postgresError)
			require.Equal(t, tc.constraint, postgresError.ConstraintName)
		})
	}
}

// An acceptance of exactly the bound is stored.
func TestAnAcceptanceOfTheBoundIsStored(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	largest := bytes.Repeat([]byte{0x61}, account.MaxAcceptanceBytes)

	require.NoError(t, insertAcceptanceRow(t, store, accepted.VaultID, 0, hashOf("certificate"), largest,
		artifact.Hash(largest)))
}

// The signed acceptance with the longest values a certificate the core
// verifies can carry, encoded as the node stores it, fits the row.
func TestTheLargestAcceptanceFits(t *testing.T) {
	t.Parallel()

	longestHash := "sha256:" + string(bytes.Repeat([]byte{'f'}, 64))
	acceptance := artifacts.CertificateAcceptance{
		Version: artifacts.CertificateAcceptanceVersion, SignerID: uuid.Max, AccountID: uuid.Max,
		AccountManifestHash: longestHash, KeyEpoch: math.MaxUint64, CertificateHash: longestHash,
		CreatedAtUnixMs: math.MaxInt64,
	}

	stored := artifact.Signed{
		Canonical: acceptance.Canonical(), IdentitySignature: bytes.Repeat([]byte{0xff}, ed25519.SignatureSize),
	}.Encode()
	require.LessOrEqual(t, len(stored), account.MaxAcceptanceBytes)
}

// takeAcceptanceCount takes one acceptance from the account's count in one
// signer-process unit.
func takeAcceptanceCount(
	t *testing.T, store *versionStore, repo *postgres.AcceptanceRepo, accountID ids.AccountID, takenAt time.Time,
) bool {
	t.Helper()

	var taken bool

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		var err error

		taken, err = repo.TakeCount(ctx, accountID, account.MaxAcceptancesPerCount,
			account.AcceptanceCountEnd(takenAt), takenAt)

		return err
	}))

	return taken
}

// A count takes account.MaxAcceptancesPerCount acceptances and no more
// within its life, keeps the end its first take set, and past that end
// counts none and starts again at one with an end of its own. An account
// that took none reads none.
func TestAnAcceptanceCountHoldsItsCapForItsLife(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	repo := postgres.NewAcceptanceRepo(store.worker)
	accountID := newAccountID()

	counted, err := repo.Counted(t.Context(), accountID, store.now)
	require.NoError(t, err)
	require.Zero(t, counted)

	for i := range account.MaxAcceptancesPerCount {
		require.True(t, takeAcceptanceCount(t, store, repo, accountID, store.now.Add(time.Duration(i)*time.Hour)),
			"take %d was refused below the cap", i+1)
	}

	late := store.now.Add(account.AcceptanceCountLifetime - time.Second)
	require.False(t, takeAcceptanceCount(t, store, repo, accountID, late), "a take past the cap was counted")

	counted, err = repo.Counted(t.Context(), accountID, late)
	require.NoError(t, err)
	require.EqualValues(t, account.MaxAcceptancesPerCount, counted, "a later take moved the count's end")

	ended := store.now.Add(account.AcceptanceCountLifetime)

	counted, err = repo.Counted(t.Context(), accountID, ended)
	require.NoError(t, err)
	require.Zero(t, counted, "a count past its end still counts")

	require.True(t, takeAcceptanceCount(t, store, repo, accountID, ended), "a count past its end was not started again")

	counted, err = repo.Counted(t.Context(), accountID, ended.Add(account.AcceptanceCountLifetime-time.Second))
	require.NoError(t, err)
	require.EqualValues(t, 1, counted, "the count started again does not run a life of its own")
}
