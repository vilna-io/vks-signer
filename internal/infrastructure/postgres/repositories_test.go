package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

func TestHubPairingRepo_Get(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewHubPairingRepo(postgres.NewHandle(testDB.owner))

	found, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, present)
	require.Nil(t, found)

	now := repositoryTestTime()
	want := &pairing.HubPairing{
		HubID:               ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-000000000001")),
		IdentityPublicKey:   []byte{0x01, 0x02, 0x03},
		IdentityFingerprint: repositoryTestHash('1'),
		Endpoint:            "https://hub.example",
		SessionGeneration:   0,
		PairedAt:            now,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	found, _, err = repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, found)
}

// The singleton's own uniqueness is reported as "not inserted", not as a
// storage failure: a second API process losing the race has to read the same
// stable conflict an existing pairing produces.
func TestHubPairingRepo_InsertReportsTheSingletonRatherThanFailing(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewHubPairingRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	first := &pairing.HubPairing{
		HubID:               ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-000000000101")),
		IdentityPublicKey:   []byte{0x01, 0x02, 0x03},
		IdentityFingerprint: repositoryTestHash('1'),
		Endpoint:            "hub.example:9443",
		SessionGeneration:   0,
		PairedAt:            now,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	inserted, err := repo.Insert(t.Context(), first)
	require.NoError(t, err)
	require.True(t, inserted)

	second := *first
	second.HubID = ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-000000000102"))

	inserted, err = repo.Insert(t.Context(), &second)
	require.NoError(t, err, "a second pairing must not be a storage failure")
	require.False(t, inserted)

	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, first.HubID, found.HubID, "the first pairing must survive")
}

// The advisory lock is takeable inside a transaction and refused outside one:
// it serializes the singleton for the transaction that holds it, and a caller
// without a transaction has nothing to hold it for.
func TestHubPairingRepo_LockRequiresATransaction(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewHubPairingRepo(database)

	require.Panics(t, func() { _ = repo.LockHubPairing(t.Context()) }, "the lock must belong to a transaction")

	require.NoError(t, postgres.NewManager(database).Do(t.Context(), func(ctx context.Context) error {
		return repo.LockHubPairing(ctx)
	}))
}

// The chain lock belongs to a transaction, like the pairing's: an advisory
// lock taken outside one is released by the statement that took it, and would
// serialize nothing at all.
func TestAuditEventRepo_LockChainRequiresATransaction(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuditEventRepo(database)

	require.Panics(t, func() { _ = repo.LockChain(t.Context()) }, "the lock must belong to a transaction")

	require.NoError(t, postgres.NewManager(database).Do(t.Context(), func(ctx context.Context) error {
		return repo.LockChain(ctx)
	}))
}

func TestVaultRepo_InsertReportsEveryTakenKeyAsNotInserted(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	want := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000010"))

	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	inserted, err = repo.Insert(t.Context(), want.Clone())
	require.NoError(t, err)
	require.False(t, inserted)

	// The same manifest under a fresh id is the hash door, not the id door:
	// the announce path resolved this manifest to the row that already
	// holds it, which is the id the caller must use from now on.
	sameManifestDifferentID := fakevault.New(
		ids.VaultID(uuid.MustParse("01993c3c-0000-7000-8000-000000000012")),
		want.Manifest,
		want.ReceivedAt,
		want.ExpiresAt,
	)
	inserted, err = repo.Insert(t.Context(), sameManifestDifferentID)
	require.NoError(t, err)
	require.False(t, inserted)

	// A different manifest whose hash was hand-set onto the first vault's:
	// the hash door is unique, and the row behind it is not this manifest.
	hashConflict := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000013"))
	hashConflict.VaultHash = want.VaultHash
	inserted, err = repo.Insert(t.Context(), hashConflict)
	require.NoError(t, err)
	require.False(t, inserted)

	idConflict := repositoryTestVault(want.VaultID.UUID())
	inserted, err = repo.Insert(t.Context(), idConflict)
	require.NoError(t, err)
	require.False(t, inserted)

	found, _, err := repo.GetByVaultID(t.Context(), want.VaultID)
	require.NoError(t, err)
	require.Equal(t, want, found)
	foundByHash, _, err := repo.GetByVaultHash(t.Context(), want.VaultHash)
	require.NoError(t, err)
	require.Equal(t, want.VaultID, foundByHash.VaultID)
}

func TestVaultRepo_PreservesExactDecisionArtifactBytes(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewVaultRepo(database)
	manager := postgres.NewManager(database)
	want := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000020"))
	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	decidedAt := repositoryTestTime().Add(time.Minute)
	want.State = vault.StateAccepted
	want.Acceptance = &vault.StoredAcceptance{
		ArtifactBytes: []byte{0x00, 0xff, 0x00, 0x7f, 0x80},
		ArtifactHash:  repositoryTestHash('4'),
		DecidedAt:     decidedAt,
	}
	want.DecidedAt = null.From(decidedAt)
	want.UpdatedAt = decidedAt

	err = manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := repo.UpdateDecision(ctx, want)
		require.Equal(t, int64(1), affected)

		return updateErr
	})
	require.NoError(t, err)

	found, _, err := repo.GetByVaultID(t.Context(), want.VaultID)
	require.NoError(t, err)
	require.Equal(t, want, found)
	require.Equal(t, []byte{0x00, 0xff, 0x00, 0x7f, 0x80}, found.Acceptance.ArtifactBytes)
}

func TestVaultRepo_ExpireSweepRetiresUndecidedWindows(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	stale := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000028"))
	stale.ExpiresAt = now.Add(time.Hour)
	inserted, err := repo.Insert(t.Context(), stale)
	require.NoError(t, err)
	require.True(t, inserted)

	open := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000029"))
	open.ReceivedAt = now
	open.ExpiresAt = now.Add(3 * time.Hour)
	inserted, err = repo.Insert(t.Context(), open)
	require.NoError(t, err)
	require.True(t, inserted)

	sweptAt := now.Add(2 * time.Hour)
	affected, err := repo.ExpireSweep(t.Context(), sweptAt, 100)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	found, _, err := repo.GetByVaultID(t.Context(), stale.VaultID)
	require.NoError(t, err)
	require.Equal(t, vault.StateExpired, found.State)
	require.Equal(t, sweptAt, found.UpdatedAt)
	require.Nil(t, found.Acceptance, "expiry is not a decision and must not mint one")

	found, _, err = repo.GetByVaultID(t.Context(), open.VaultID)
	require.NoError(t, err)
	require.Equal(t, vault.StateInvited, found.State)
}

// A sweep retires one bounded batch, the longest overdue first, and says how
// many it took: the caller's loop reads a full batch as "there may be more".
func TestVaultRepo_ExpireSweepRetiresOneBoundedBatchOldestFirst(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	// Inserted newest first, so insertion order cannot be what the sweep follows.
	overdue := make([]*vault.Vault, 0, 3)

	for index, hours := range []int{3, 1, 2} {
		value := repositoryTestVault(uuid.MustParse(fmt.Sprintf("01993c3c-0000-7000-8000-0000000001%02d", index)))
		value.ReceivedAt = now
		value.ExpiresAt = now.Add(time.Duration(hours) * time.Hour)

		inserted, err := repo.Insert(t.Context(), value)
		require.NoError(t, err)
		require.True(t, inserted)

		overdue = append(overdue, value)
	}

	sweptAt := now.Add(4 * time.Hour)

	affected, err := repo.ExpireSweep(t.Context(), sweptAt, 2)
	require.NoError(t, err)
	require.Equal(t, int64(2), affected, "the batch was not bounded by its limit")

	states := func() []vault.State {
		out := make([]vault.State, 0, len(overdue))

		for _, value := range overdue {
			found, _, getErr := repo.GetByVaultID(t.Context(), value.VaultID)
			require.NoError(t, getErr)

			out = append(out, found.State)
		}

		return out
	}

	require.Equal(t, []vault.State{vault.StateInvited, vault.StateExpired, vault.StateExpired}, states(),
		"the batch did not take the longest overdue first")

	affected, err = repo.ExpireSweep(t.Context(), sweptAt, 2)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	affected, err = repo.ExpireSweep(t.Context(), sweptAt, 2)
	require.NoError(t, err)
	require.Zero(t, affected, "a drained sweep still reported work")
}

// Two sweeps running at once must not wait on each other's rows or take the
// same ones: a batch another transaction holds is left for it, and the second
// sweep takes the rest.
func TestVaultRepo_ExpireSweepSkipsRowsAnotherTransactionHolds(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewVaultRepo(database)
	now := repositoryTestTime()

	var held, free *vault.Vault

	for index, hours := range []int{1, 2} {
		value := repositoryTestVault(uuid.MustParse(fmt.Sprintf("01993c3c-0000-7000-8000-0000000002%02d", index)))
		value.ReceivedAt = now
		value.ExpiresAt = now.Add(time.Duration(hours) * time.Hour)

		inserted, err := repo.Insert(t.Context(), value)
		require.NoError(t, err)
		require.True(t, inserted)

		if index == 0 {
			held = value
		} else {
			free = value
		}
	}

	// A decision in flight holds its vault's row for its whole transaction.
	locker, err := testDB.owner.Begin(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() { _ = locker.Rollback(context.WithoutCancel(t.Context())) })

	_, err = locker.Exec(t.Context(), `SELECT 1 FROM vaults WHERE vault_id = $1 FOR UPDATE`, held.VaultID.UUID())
	require.NoError(t, err)

	other := connectAsRole(t, testDB, signerRole)
	sweeper := postgres.NewVaultRepo(postgres.NewHandle(other))

	affected, err := sweeper.ExpireSweep(t.Context(), now.Add(3*time.Hour), 10)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the sweep waited on, or took, the row a decision holds")

	found, _, err := repo.GetByVaultID(t.Context(), free.VaultID)
	require.NoError(t, err)
	require.Equal(t, vault.StateExpired, found.State)
}

func TestTransactionRepo_ExpireSweepRetiresOneBoundedBatchOldestFirst(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewTransactionRepo(database)
	now := repositoryTestTime()

	_, seeded := repositoryTestSeededAccount(t, database)

	overdue := make([]*transactiondomain.Transaction, 0, 3)

	for index, hours := range []int{3, 1, 2} {
		value := repositoryTestTransaction(
			uuid.MustParse(fmt.Sprintf("01993c3c-0000-7000-8000-0000000003%02d", index)),
			seeded.AccountID, []byte{0x00, byte(index + 1)})
		value.ReceivedAt = now
		value.ExpiresAt = now.Add(time.Duration(hours) * time.Hour)

		inserted, err := repo.Insert(t.Context(), value)
		require.NoError(t, err)
		require.True(t, inserted)

		overdue = append(overdue, value)
	}

	sweptAt := now.Add(4 * time.Hour)

	affected, err := repo.ExpireSweep(t.Context(), sweptAt, 2)
	require.NoError(t, err)
	require.Equal(t, int64(2), affected, "the batch was not bounded by its limit")

	states := make([]transactiondomain.State, 0, len(overdue))

	for _, value := range overdue {
		found, _, getErr := repo.GetByIntentID(t.Context(), value.IntentID)
		require.NoError(t, getErr)

		states = append(states, found.State)
	}

	require.Equal(t, []transactiondomain.State{
		transactiondomain.StatePendingDecision, transactiondomain.StateExpired, transactiondomain.StateExpired,
	}, states, "the batch did not take the longest overdue first")

	affected, err = repo.ExpireSweep(t.Context(), sweptAt, 2)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)
}

// Create is the one door through the account/first-epoch creation circle, and
// what it refuses is as much the contract as what it writes: the epoch must
// belong to the account it is born with, a replayed identical pair is an
// ordinary "not inserted", and a manifest reused under a known account id is
// a typed conflict rather than an overwrite.
func TestAccountRepo_CreateBornsAccountAndFirstEpochTogether(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAccountRepo(database)
	epochRepo := postgres.NewEpochRepo(database)
	manager := postgres.NewManager(database)

	parent := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000030"))
	inserted, err := postgres.NewVaultRepo(database).Insert(t.Context(), parent)
	require.NoError(t, err)
	require.True(t, inserted)

	value, epoch := repositoryTestAccount(parent)
	created := false
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var createErr error
		created, _, createErr = repo.Create(ctx, value, epoch)

		return createErr
	}))
	require.True(t, created)

	found, _, err := repo.GetByAccountID(t.Context(), value.AccountID)
	require.NoError(t, err)
	require.Equal(t, value, found)

	firstEpoch, _, err := epochRepo.GetByAccountIDAndKeyEpoch(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.Equal(t, epoch, firstEpoch)

	replayed := false
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var createErr error
		replayed, _, createErr = repo.Create(ctx, value.Clone(), epoch.Clone())

		return createErr
	}))
	require.False(t, replayed)

	mismatchedEpoch := epoch.Clone()
	mismatchedEpoch.KeyEpoch++
	_, _, err = repo.Create(t.Context(), value.Clone(), mismatchedEpoch)
	require.ErrorIs(
		t,
		err,
		errorz.BackendFailure,
		"an epoch that is not the account's own must be refused before any SQL",
	)

	changedManifest := repositoryTestAccountManifest(parent)
	changedManifest.AccountID = value.AccountID.UUID()
	changedManifest.ExpiresAtUnixMs++
	changed, err := account.NewAccount(parent.VaultID, changedManifest, repositoryTestTime())
	require.NoError(t, err)
	created = false
	err = manager.Do(t.Context(), func(ctx context.Context) error {
		var createErr error
		created, _, createErr = repo.Create(ctx, changed, epoch.Clone())

		return createErr
	})
	require.NoError(t, err, "an id held with other input is the caller's to read back, not an error here")
	require.False(t, created)

	stored, _, err := repo.GetByAccountID(t.Context(), value.AccountID)
	require.NoError(t, err)
	require.Equal(t, value, stored, "the insert that matched nothing changed the stored account")
}

// The vault's unique index refuses a second unfinished account. The answer is a
// value and not an error, and the index is named by the migration's own name: a
// renamed index would silently turn this answer into a storage failure.
func TestAccountRepo_CreateReportsTheVaultIndexByItsName(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAccountRepo(database)
	manager := postgres.NewManager(database)

	parent, _ := repositoryTestSeededAccount(t, database)

	second := repositoryTestAccountManifest(parent)
	second.AccountID = uuid.Must(uuid.NewV7())
	other, err := account.NewAccount(parent.VaultID, second, repositoryTestTime())
	require.NoError(t, err)

	errRollBack := errors.New("the unit ends once the vault index refused")
	created, vaultHeld := true, false

	err = manager.Do(t.Context(), func(ctx context.Context) error {
		var createErr error
		created, vaultHeld, createErr = repo.Create(ctx, other, &account.Epoch{
			AccountID: other.AccountID, KeyEpoch: other.KeyEpoch,
			State: account.EpochStatePreparing, CreatedAt: repositoryTestTime(), UpdatedAt: repositoryTestTime(),
		})
		require.NoError(t, createErr)

		return errRollBack
	})

	require.ErrorIs(t, err, errRollBack)
	require.False(t, created)
	require.True(t, vaultHeld, "the unfinished account of the vault was not reported")
	assertIndexExists(t, testDB.owner, "accounts_one_provisioning_per_vault_key")
}

// The projection is the signer process's half of the account row: the state
// vocabulary, the public key, the address and the active certificate pointer.
// Writing it must not need the API half's failure columns, and an unknown
// account must simply match nothing.
func TestAccountRepo_UpdateProjectionWritesTheActiveHalf(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAccountRepo(database)
	manager := postgres.NewManager(database)

	_, value := repositoryTestSeededAccount(t, database)
	certificate := repositoryTestCertificate(value, 0, '7')
	inserted, err := repositoryTestPutAcceptance(t, database, certificate)
	require.NoError(t, err)
	require.True(t, inserted)

	address := "0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6"
	value.State = account.StateActive
	value.PublicKey = []byte{0x04, 0x00, 0xff, 0x7f}
	value.Address = null.From(address)
	value.ActiveCertificateHash = null.From(certificate.CertificateHash)
	value.UpdatedAt = repositoryTestTime().Add(time.Minute)

	affected := int64(0)
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var updateErr error
		affected, updateErr = repo.UpdateProjection(ctx, value)

		return updateErr
	}))
	require.Equal(t, int64(1), affected)

	found, _, err := repo.GetByAccountID(t.Context(), value.AccountID)
	require.NoError(t, err)
	require.Equal(t, value, found)

	unknown := value.Clone()
	unknown.AccountID = ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000039"))
	affected = int64(1)
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var updateErr error
		affected, updateErr = repo.UpdateProjection(ctx, unknown)

		return updateErr
	}))
	require.Equal(t, int64(0), affected)
}

// SelectByVaultID, the at-risk reader, reads only the active accounts of one
// vault: an account the node is being moved into is provisioning above key
// epoch zero with the base's key and address, and is not at risk, like a key
// generation's provisioning account and a failed one. Every declared state
// must be decided here, so a state added later fails this test until someone
// says whether the read returns it.
func TestAMovingAccountIsNotAtRisk(t *testing.T) {
	t.Parallel()

	returned := map[account.State]bool{
		account.StateProvisioning: false,
		account.StateActive:       true,
		account.StateFailed:       false,
	}

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAccountRepo(database)
	manager := postgres.NewManager(database)

	parent := repositoryTestVault(uuid.Must(uuid.NewV7()))
	inserted, err := postgres.NewVaultRepo(database).Insert(t.Context(), parent)
	require.NoError(t, err)
	require.True(t, inserted)

	// A vault holds one provisioning account of a key generation at a time,
	// so that one is born last; every other state is reached from
	// provisioning first.
	states := account.StateValues()
	slices.SortStableFunc(states, func(a, b account.State) int {
		return compareBool(a == account.StateProvisioning, b == account.StateProvisioning)
	})

	want := make([]*account.Account, 0, len(states))
	for index, state := range states {
		include, decided := returned[state]
		require.True(t, decided, "decide whether SelectByVaultID returns an account in state %q", state)

		value, epoch := repositoryTestAccount(parent)
		require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
			_, _, createErr := repo.Create(ctx, value, epoch)

			return createErr
		}))

		switch state {
		case account.StateProvisioning:
		case account.StateActive:
			certificate := repositoryTestCertificate(value, 0, byte('a'+index))
			certified, certifyErr := repositoryTestPutAcceptance(t, database, certificate)
			require.NoError(t, certifyErr)
			require.True(t, certified)

			value.State = account.StateActive
			value.PublicKey = []byte{0x04, 0x00, 0xff, 0x7f}
			value.Address = null.From("0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6")
			value.ActiveCertificateHash = null.From(certificate.CertificateHash)
		case account.StateFailed:
			value.State = account.StateFailed
			value.FailureCode = null.From("key_generation_failed")
		default:
			require.Failf(t, "no way to reach the state", "state %q", state)
		}

		if state != account.StateProvisioning {
			require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
				affected, updateErr := repo.UpdateProjection(ctx, value)
				require.Equal(t, int64(1), affected)

				return updateErr
			}))
		}

		if include {
			want = append(want, value)
		}
	}

	manifest := repositoryTestAccountManifest(parent)
	manifest.KeyEpoch = 1
	moving, err := account.NewAccount(parent.VaultID, manifest, repositoryTestTime())
	require.NoError(t, err)

	moving.PublicKey = []byte{0x04, 0x01}
	moving.Address = null.From("0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6")

	errNotMovedIn := errors.New("the moving row was not inserted")
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		movedIn, insertErr := repo.InsertMoving(ctx, moving)
		if insertErr != nil || !movedIn {
			return errors.Join(insertErr, errNotMovedIn)
		}

		_, insertErr = postgres.NewEpochRepo(database).Insert(ctx, &account.Epoch{
			AccountID: moving.AccountID, KeyEpoch: 1, State: account.EpochStatePreparing,
			CreatedAt: repositoryTestTime(), UpdatedAt: repositoryTestTime(),
		})

		return insertErr
	}))

	slices.SortFunc(want, func(a, b *account.Account) int { return a.AccountID.Compare(b.AccountID) })

	// An account of another vault is never part of the answer.
	repositoryTestSeededAccount(t, database)

	got, err := repo.SelectByVaultID(t.Context(), parent.VaultID)
	require.NoError(t, err)
	require.Equal(t, want, got)

	none, err := repo.SelectByVaultID(t.Context(), ids.VaultID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.Empty(t, none)
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

// The artifact axes hang off (account, key epoch) and are append-only: a
// replay of the identical row and a different row under a taken axis are both
// "not inserted" -- which of the two it was is the caller's to read back, and
// the services' tests pin the refusal each family earns -- and the state
// columns move only through their own update statements.
func TestAccountArtifactRepositories_KeepEpochMaterialCertificateAndAttemptAxesImmutable(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(database)

	_, value := repositoryTestSeededAccount(t, database)
	epochRepo := postgres.NewEpochRepo(database)
	materialRepo := postgres.NewKeyShareRepo(database)
	certificateRepo := postgres.NewCertificateRepo(database)
	attemptRepo := postgres.NewCeremonyAttemptRepo(database)
	now := repositoryTestTime()

	laterEpoch := &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: value.KeyEpoch + 1,
		State: account.EpochStatePreparing, CreatedAt: now, UpdatedAt: now,
	}
	inserted, err := epochRepo.Insert(t.Context(), laterEpoch)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = epochRepo.Insert(t.Context(), laterEpoch.Clone())
	require.NoError(t, err)
	require.False(t, inserted)

	found, _, err := epochRepo.GetByAccountIDAndKeyEpoch(t.Context(), value.AccountID, laterEpoch.KeyEpoch)
	require.NoError(t, err)
	require.Equal(t, laterEpoch, found)

	epochs, err := epochRepo.ListByAccountID(t.Context(), value.AccountID)
	require.NoError(t, err)
	require.Len(t, epochs, 2)
	require.Equal(t, value.KeyEpoch, epochs[0].KeyEpoch)
	require.Equal(t, laterEpoch.KeyEpoch, epochs[1].KeyEpoch)

	failureCode := "DKG_QUORUM_LOST"
	failureDetail := "a required party went silent mid-round"
	epochs[0].State = account.EpochStateFailed
	epochs[0].FailureCode = null.From(failureCode)
	epochs[0].FailureDetail = null.From(failureDetail)
	epochs[0].UpdatedAt = now.Add(time.Minute)
	affected := int64(0)
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var updateErr error
		affected, updateErr = epochRepo.UpdateState(ctx, epochs[0])

		return updateErr
	}))
	require.Equal(t, int64(1), affected)
	found, _, err = epochRepo.GetByAccountIDAndKeyEpoch(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.Equal(t, epochs[0], found)

	material := repositoryTestMaterial(value, 0, []byte{0x00, 0x80, 0xff}, '3')
	inserted, err = materialRepo.Insert(t.Context(), material)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = materialRepo.Insert(t.Context(), material.Clone())
	require.NoError(t, err)
	require.False(t, inserted)

	changedMaterial := material.Clone()
	changedMaterial.SealedBytes = []byte{0x00, 0x80, 0xfe}
	changedMaterial.SealedHash = repositoryTestHash('4')
	inserted, err = materialRepo.Insert(t.Context(), changedMaterial)
	require.NoError(t, err)
	require.False(t, inserted)

	foundMaterial, _, err := materialRepo.Get(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.True(t, material.SameImmutableInput(foundMaterial), "the stored share is not the one inserted")
	require.Equal(t, material.State, foundMaterial.State)
	require.True(t, bytes.Equal([]byte{0x00, 0x80, 0xff}, foundMaterial.SealedBytes), "the first sealed bytes are gone")

	certificate := repositoryTestCertificate(value, 0, '5')
	inserted, err = repositoryTestPutAcceptance(t, database, certificate)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = repositoryTestPutAcceptance(t, database, certificate)
	require.NoError(t, err)
	require.False(t, inserted)

	inserted, err = repositoryTestPutAcceptance(t, database, repositoryTestCertificate(value, 0, '6'))
	require.NoError(t, err)
	require.False(t, inserted)

	foundCertificate, _, err := certificateRepo.Get(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.Equal(t, certificate, foundCertificate)

	attempt := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000031"), value, []byte{0x00, 0xff, 0x01})
	inserted, err = attemptRepo.Insert(t.Context(), attempt)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = attemptRepo.Insert(t.Context(), attempt.Clone())
	require.NoError(t, err)
	require.False(t, inserted)

	changedAttempt := attempt.Clone()
	changedAttempt.RequestBytes = []byte{0x00, 0xff, 0x02}
	changedAttempt.RequestHash = repositoryTestHash('8')
	inserted, err = attemptRepo.Insert(t.Context(), changedAttempt)
	require.NoError(t, err)
	require.False(t, inserted)

	startedAt := now.Add(2 * time.Minute)
	attempt.State = account.AttemptStateSucceeded
	attempt.ResponseBytes = []byte{0x00, 0x7f, 0x80}
	responseHash := repositoryTestHash('9')
	attempt.ResponseHash = null.From(responseHash)
	attempt.StartedAt = null.From(startedAt)
	endedAt := now.Add(3 * time.Minute)
	attempt.EndedAt = null.From(endedAt)
	attempt.UpdatedAt = endedAt
	affected = int64(0)
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var updateErr error
		affected, updateErr = attemptRepo.UpdateOutcome(ctx, attempt)

		return updateErr
	}))
	require.Equal(t, int64(1), affected)

	foundAttempt, _, err := attemptRepo.GetByAttemptID(t.Context(), attempt.AttemptID)
	require.NoError(t, err)
	require.Equal(t, attempt, foundAttempt)
	require.Equal(t, []byte{0x00, 0x7f, 0x80}, foundAttempt.ResponseBytes)

	neighbour := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000032"), value, []byte{0x00, 0xff, 0x03})
	inserted, err = attemptRepo.Insert(t.Context(), neighbour)
	require.NoError(t, err)
	require.True(t, inserted)
	others, err := attemptRepo.SelectOthersForKind(
		t.Context(), value.AccountID, value.KeyEpoch, account.AttemptKindSigning, attempt.AttemptID)
	require.NoError(t, err)
	require.Len(t, others, 1)
	require.Equal(t, neighbour.AttemptID, others[0].AttemptID)
}

func TestTransactionRepo_PreservesExactIntentArtifactAndResultBytes(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(database)
	now := repositoryTestTime()

	_, value := repositoryTestSeededAccount(t, database)
	attemptID := ids.AttemptID(uuid.MustParse("01993c3c-0000-7000-8000-000000000041"))
	attempt := repositoryTestAttempt(attemptID.UUID(), value, []byte{0x00, 0xff, 0x01})
	inserted, err := postgres.NewCeremonyAttemptRepo(database).Insert(t.Context(), attempt)
	require.NoError(t, err)
	require.True(t, inserted)

	repo := postgres.NewTransactionRepo(database)
	want := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000042"), value.AccountID, []byte{0x00, 0xff, 0x80, 0x01})
	inserted, err = repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)
	inserted, err = repo.Insert(t.Context(), want.Clone())
	require.NoError(t, err)
	require.False(t, inserted)

	conflict := want.Clone()
	conflict.IntentBytes = []byte{0x00, 0xff, 0x80, 0x02}
	conflict.IntentHash = repositoryTestHash('0')
	inserted, err = repo.Insert(t.Context(), conflict)
	require.NoError(t, err)
	require.False(t, inserted)

	want.State = transactiondomain.StateApproved
	want.Decision = &transactiondomain.StoredDecision{
		Decision:      transactiondomain.DecisionApproved,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte{0x00, 0x11, 0xff, 0x00},
		ArtifactHash:  repositoryTestHash('a'),
		DecidedAt:     now.Add(time.Minute),
	}
	want.UpdatedAt = want.Decision.DecidedAt
	err = manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := repo.UpdateDecision(ctx, want)
		require.Equal(t, int64(1), affected)

		return updateErr
	})
	require.NoError(t, err)

	want.State = transactiondomain.StateSigning
	want.SigningAttemptID = attemptID
	want.UpdatedAt = now.Add(2 * time.Minute)
	err = manager.Do(t.Context(), func(ctx context.Context) error {
		// The row points at no attempt yet, so the repoint is FROM the zero
		// identifier: the query matches on that, which is the remint rule in
		// the database.
		affected, updateErr := repo.UpdateSigningAttempt(ctx, want, ids.AttemptID{})
		require.Equal(t, int64(1), affected)

		return updateErr
	})
	require.NoError(t, err)

	want.State = transactiondomain.StateSigned
	want.Result = &transactiondomain.StoredResult{
		RawTransaction:  []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0x00},
		TransactionHash: "0xdeadbeef",
		PayloadBytes:    []byte{0x00, 0xff, 0x7f, 0x80, 0x00},
		PayloadHash:     repositoryTestHash('c'),
		Form:            chain.FormIngredient,
	}
	want.UpdatedAt = now.Add(3 * time.Minute)
	err = manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := repo.UpdateResult(ctx, want, want.SigningAttemptID)
		require.Equal(t, int64(1), affected)

		return updateErr
	})
	require.NoError(t, err)

	found, _, err := repo.GetByIntentID(t.Context(), want.IntentID)
	require.NoError(t, err)
	// The view is the one column of this row that is a DOCUMENT rather than
	// bytes: JSONB stores a parsed value, so what comes back is the same JSON
	// with its keys in the server's order and its whitespace normalised. The
	// document is compared as a document, and the byte-for-byte comparison
	// below is over the three BYTEA columns this test is named for.
	require.JSONEq(t, string(want.View.Body), string(found.View.Body))
	require.Equal(t, want.View.Digests, found.View.Digests)
	found.View.Body = want.View.Body

	require.Equal(t, want, found)
	require.Equal(t, []byte{0x00, 0xff, 0x80, 0x01}, found.IntentBytes)
	require.Equal(t, []byte{0x00, 0x11, 0xff, 0x00}, found.Decision.ArtifactBytes)
	require.Equal(t, []byte{0x00, 0xff, 0x7f, 0x80, 0x00}, found.Result.PayloadBytes)
	// Named rather than left to the whole-row comparison above: the fixture
	// stores the form a SPONSORED action produces, so a codec that dropped
	// the column would round-trip the empty string and read as "transaction"
	// to nothing but this line.
	require.Equal(t, chain.FormIngredient, found.Result.Form,
		"the form the family produced did not survive the result round trip")
}

// The view column is JSONB carrying a document the signer contract's own
// decoder has to read back, so the round trip is pinned on its own rather
// than folded into the whole-row comparison above.
//
// What round-trips is the DOCUMENT, not the byte string: JSONB stores a
// parsed value, so key order and whitespace come back the server's way. That
// is the trade the column is chosen for — the view is inspectable and
// queryable in psql, and it is neither a signed artifact nor a terminal
// result, the two things this product does store byte for byte. The digests
// inside it are string values, which JSONB does preserve exactly, so the one
// part a quorum must agree on survives untouched.
func TestTransactionRoundTripsTheView(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)

	_, value := repositoryTestSeededAccount(t, database)
	repo := postgres.NewTransactionRepo(database)
	want := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-0000000004a1"), value.AccountID, []byte{0x01, 0x02})

	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	found, present, err := repo.GetByIntentID(t.Context(), want.IntentID)
	require.NoError(t, err)
	require.True(t, present)

	require.Equal(t, want.View.Kind, found.View.Kind)
	require.Equal(t, want.View.Form, found.View.Form)
	require.Equal(t, want.View.Digests, found.View.Digests,
		"the digests did not survive as the exact messages the plan asked for")
	require.JSONEq(t, string(want.View.Body), string(found.View.Body),
		"the stored body is not the JSON document the family rendered")

	// The whole point of the column: what came back must decode as the
	// contract's own union member, not merely as some JSON object.
	var decoded oas.EVMTransactionView
	require.NoError(t, json.Unmarshal(found.View.Body, &decoded),
		"the stored body does not pass the signer contract's own decoder")
	require.Equal(t, oas.EVMTransactionViewFamilyEvm, decoded.Family)
}

// A transaction that holds no signing attempt is stored with a NULL
// signing_attempt_id and reads back with the zero attempt id: the zero value
// is the domain's spelling of "none" and NULL is the schema's.
func TestTransactionRoundTripsTheZeroAttemptIDAsNull(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)

	_, value := repositoryTestSeededAccount(t, database)
	repo := postgres.NewTransactionRepo(database)
	want := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-0000000004a2"), value.AccountID, []byte{0x01, 0x03})
	require.Equal(t, ids.AttemptID{}, want.SigningAttemptID)

	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	var stored bool
	require.NoError(t, testDB.owner.QueryRow(t.Context(),
		"SELECT signing_attempt_id IS NULL FROM transactions WHERE intent_id = $1", want.IntentID.UUID(),
	).Scan(&stored))
	require.True(t, stored, "the zero attempt id must be stored as NULL, not as the nil UUID")

	found, present, err := repo.GetByIntentID(t.Context(), want.IntentID)
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, ids.AttemptID{}, found.SigningAttemptID)
}

// A transaction refused at ingress is stored with NO view, and comes back
// with none: the announce path inserts the row before the family is asked
// so what goes in is the zero StoredView.
//
// The round trip is the point. The encoder writes an absent body as JSON null,
// and json.RawMessage reads that back as the four bytes "null" unless the
// decoder says otherwise — which would leave "no view" with two spellings and
// send the transport looking for a family in a document that has none. This
// pins the one spelling every reader above tests.
func TestARefusedTransactionRoundTripsWithNoView(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)

	_, value := repositoryTestSeededAccount(t, database)
	repo := postgres.NewTransactionRepo(database)

	want := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-0000000004b1"), value.AccountID, []byte{0x03, 0x04})
	want.View = transactiondomain.StoredView{}

	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	found, present, err := repo.GetByIntentID(t.Context(), want.IntentID)
	require.NoError(t, err)
	require.True(t, present)

	require.Equal(t, transactiondomain.StoredView{}, found.View,
		"a row stored with no view came back carrying one")
	require.Empty(t, found.View.Body, "the absent body came back as the JSON null literal")
	require.Empty(t, found.View.Digests)
	require.Empty(t, found.View.Kind)
	require.Empty(t, found.View.Form)
}

// repositoryTestView is the family view every transaction fixture in this
// file carries: an EVM transfer body in the shape the signer contract
// declares, two digests distinguishable from each other, and the form a
// self-paid transfer produces.
func repositoryTestView() transactiondomain.StoredView {
	return transactiondomain.StoredView{
		Kind:    evm.ActionTransfer.Kind(),
		Form:    chain.FormTransaction,
		Digests: [][]byte{{0x00, 0xff, 0x7f}, {0x01, 0x02, 0x03}},
		Body: []byte(`{"family":"evm","action":{"kind":"transfer","chain_id":"11155111",` +
			`"payment":{"mode":"self","nonce":"7","gas_limit":"21000",` +
			`"max_fee_per_gas":"30000000000","max_priority_fee_per_gas":"1000000000"},` +
			`"event":{"to":"0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6","value":"1000"},` +
			`"built":{"type":2,"to":"0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6","value":"1000",` +
			`"calldata":"0x","nonce":"7","gas_limit":"21000","max_fee_per_gas":"30000000000",` +
			`"max_priority_fee_per_gas":"1000000000","authorization_list":[]}}}`),
	}
}

// The result predicate, exercised where it lives.
//
// TransactionUpdateResult matches on `state = 'signing'` and on the attempt
// the result was produced under, which is what stops an attempt the hub
// already closed from marking the row signed after a replacement was adopted.
// Every path through the application service refuses earlier than this -- the
// attempt row is terminal by then -- so the predicate would otherwise be a
// clause no test can redden.
func TestTransactionRepo_StoresAResultOnlyForTheAttemptTheRowHolds(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(database)
	now := repositoryTestTime()

	_, value := repositoryTestSeededAccount(t, database)
	held := ids.AttemptID(uuid.MustParse("01993c3c-0000-7000-8000-000000000051"))
	replaced := ids.AttemptID(uuid.MustParse("01993c3c-0000-7000-8000-000000000052"))
	attemptRepo := postgres.NewCeremonyAttemptRepo(database)
	for index, attemptID := range []ids.AttemptID{held, replaced} {
		attempt := repositoryTestAttempt(attemptID.UUID(), value, []byte{byte(index + 1)})
		inserted, err := attemptRepo.Insert(t.Context(), attempt)
		require.NoError(t, err)
		require.True(t, inserted)
	}

	repo := postgres.NewTransactionRepo(database)
	row := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000053"), value.AccountID, []byte{0x00, 0xff, 0x80, 0x01})
	inserted, err := repo.Insert(t.Context(), row)
	require.NoError(t, err)
	require.True(t, inserted)

	result := &transactiondomain.StoredResult{
		RawTransaction:  []byte{0x00, 0xde, 0xad},
		TransactionHash: "0xdeadbeef",
		PayloadBytes:    []byte{0x00, 0xff, 0x7f},
		PayloadHash:     repositoryTestHash('c'),
		Form:            chain.FormTransaction,
	}

	// The row is awaiting its decision, not signing: no result is stored for
	// any attempt at all.
	row.Result = result
	row.UpdatedAt = now.Add(time.Minute)
	require.Equal(t, int64(0), updateResult(t, manager, repo, row, held),
		"a result was stored for a transaction that was not signing")

	// The manager approves, and the row is pointed at held.
	decided := row.Clone()
	decided.State = transactiondomain.StateApproved
	decided.Result = nil
	decided.Decision = &transactiondomain.StoredDecision{
		Decision:      transactiondomain.DecisionApproved,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte{0x00, 0x11, 0xff, 0x00},
		ArtifactHash:  repositoryTestHash('a'),
		DecidedAt:     now.Add(time.Minute),
	}
	decided.UpdatedAt = decided.Decision.DecidedAt
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := repo.UpdateDecision(ctx, decided)
		require.Equal(t, int64(1), affected)

		return updateErr
	}))

	pointed := decided.Clone()
	pointed.State = transactiondomain.StateSigning
	pointed.SigningAttemptID = held
	pointed.UpdatedAt = now.Add(2 * time.Minute)
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := repo.UpdateSigningAttempt(ctx, pointed, ids.AttemptID{})
		require.Equal(t, int64(1), affected)

		return updateErr
	}))

	// The replaced attempt finishes late and hands in its result: refused.
	row = pointed.Clone()
	row.Result = result
	row.UpdatedAt = now.Add(3 * time.Minute)
	require.Equal(t, int64(0), updateResult(t, manager, repo, row, replaced),
		"a result was stored for an attempt the transaction no longer points at")

	stored, _, err := repo.GetByIntentID(t.Context(), row.IntentID)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StateSigning, stored.State)
	require.Nil(t, stored.Result, "a refused result was written anyway")

	// The attempt the row holds succeeds.
	require.Equal(t, int64(1), updateResult(t, manager, repo, row, held),
		"the attempt the transaction points at could not store its own result")

	stored, _, err = repo.GetByIntentID(t.Context(), row.IntentID)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StateSigned, stored.State)
	require.Equal(t, result.PayloadBytes, stored.Result.PayloadBytes)

	// And the row is signed now, still pointing at held: the state half of the
	// predicate is what refuses a SECOND result for that very attempt. It
	// needs its own case, because in every step above the attempt half
	// refuses first and masks it.
	overwrite := row.Clone()
	overwrite.Result = &transactiondomain.StoredResult{
		RawTransaction:  []byte{0x00, 0xbe, 0xef},
		TransactionHash: "0xfeedface",
		PayloadBytes:    []byte{0x00, 0x01, 0x02},
		PayloadHash:     repositoryTestHash('d'),
		Form:            chain.FormTransaction,
	}
	overwrite.UpdatedAt = now.Add(4 * time.Minute)
	require.Equal(t, int64(0), updateResult(t, manager, repo, overwrite, held),
		"a second result overwrote the one this transaction already stores")

	stored, _, err = repo.GetByIntentID(t.Context(), row.IntentID)
	require.NoError(t, err)
	require.Equal(t, result.PayloadBytes, stored.Result.PayloadBytes,
		"the stored payload is not the bytes the signature produced")
}

// updateResult runs one UpdateResult inside its own application transaction
// and reports the rows it matched.
func updateResult(
	t *testing.T,
	manager *postgres.Manager,
	repo *postgres.TransactionRepo,
	value *transactiondomain.Transaction,
	attempt ids.AttemptID,
) int64 {
	t.Helper()

	var affected int64

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		var updateErr error
		affected, updateErr = repo.UpdateResult(ctx, value, attempt)

		return updateErr
	}))

	return affected
}

func TestTransactionRepo_ExpireSweepRetiresUndecidedWindows(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewTransactionRepo(database)
	now := repositoryTestTime()

	_, value := repositoryTestSeededAccount(t, database)

	stale := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000060"), value.AccountID, []byte{0x00, 0x01})
	stale.ExpiresAt = now.Add(time.Hour)
	inserted, err := repo.Insert(t.Context(), stale)
	require.NoError(t, err)
	require.True(t, inserted)

	open := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000061"), value.AccountID, []byte{0x00, 0x02})
	open.ReceivedAt = now
	open.ExpiresAt = now.Add(3 * time.Hour)
	inserted, err = repo.Insert(t.Context(), open)
	require.NoError(t, err)
	require.True(t, inserted)

	sweptAt := now.Add(2 * time.Hour)
	affected, err := repo.ExpireSweep(t.Context(), sweptAt, 100)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	found, _, err := repo.GetByIntentID(t.Context(), stale.IntentID)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StateExpired, found.State)
	require.Equal(t, sweptAt, found.UpdatedAt)
	require.True(t, found.FailureCode.Valid, "the sweep's failure word is the database's own")
	require.Equal(t, "expired", found.FailureCode.Val)
	require.Nil(t, found.Decision, "expiry is not a decision and must not mint one")

	found, _, err = repo.GetByIntentID(t.Context(), open.IntentID)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StatePendingDecision, found.State)
}

func TestAuditEventRepo_IsAppendOnlyAndPreservesEmptyPayloadHash(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuditEventRepo(database)
	now := repositoryTestTime()
	rawSignerID := uuid.MustParse("01993c3c-0000-7000-8000-000000000070")
	signerID := ids.SignerID(rawSignerID)
	repositoryTestSignerIdentity(t, testDB.owner, rawSignerID, now)

	parent, value := repositoryTestSeededAccount(t, database)
	subjectVault := ids.VaultID(parent.VaultID.UUID())
	subjectAccount := ids.AccountID(value.AccountID.UUID())

	want := &audit.Event{
		ActorKind: audit.ActorKindSystem, Actor: nil,
		EventID:           ids.EventID(uuid.MustParse("01993c3c-0000-7000-8000-000000000071")),
		SignerID:          signerID,
		VaultID:           null.From(subjectVault),
		AccountID:         null.From(subjectAccount),
		Sequence:          0,
		EventType:         audit.EventTypeAccountCreated,
		EventPayloadHash:  "",
		CanonicalBytes:    []byte{0x00, 0xff, 0x00},
		CanonicalHash:     repositoryTestHash('d'),
		IdentitySignature: []byte{0x80, 0x00, 0x7f},
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	require.NoError(t, repo.Insert(t.Context(), want))

	latest, found, err := repo.GetLatestBySignerID(t.Context(), signerID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, want, latest)
	require.Empty(t, latest.EventPayloadHash)

	conflict := want.Clone()
	conflict.EventID = ids.EventID(uuid.MustParse("01993c3c-0000-7000-8000-000000000072"))
	conflict.CanonicalHash = repositoryTestHash('e')
	require.Error(t, repo.Insert(t.Context(), conflict), "the signer sequence is append-only")
}

func TestVaultRepo_PaginationIsDeterministicAcrossTiedSortKeys(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	receivedAt := repositoryTestTime()
	idsFixed := []uuid.UUID{
		uuid.MustParse("01993c3c-0000-7000-8000-000000000081"),
		uuid.MustParse("01993c3c-0000-7000-8000-000000000082"),
		uuid.MustParse("01993c3c-0000-7000-8000-000000000083"),
		uuid.MustParse("01993c3c-0000-7000-8000-000000000084"),
	}
	for index, vaultID := range idsFixed {
		item := repositoryTestVault(vaultID)
		item.ReceivedAt = receivedAt
		item.ExpiresAt = receivedAt.Add(time.Duration(8-index) * time.Hour)
		inserted, err := repo.Insert(t.Context(), item)
		require.NoError(t, err)
		require.True(t, inserted)
	}

	first, err := repo.SelectAll(t.Context(), collectionPager(
		t, vault.OrderByValues(), vault.OrderByReceivedAt, true, 2, 1,
	))
	require.NoError(t, err)
	second, err := repo.SelectAll(t.Context(), collectionPager(
		t, vault.OrderByValues(), vault.OrderByReceivedAt, true, 2, 2,
	))
	require.NoError(t, err)
	repeated, err := repo.SelectAll(t.Context(), collectionPager(
		t, vault.OrderByValues(), vault.OrderByReceivedAt, true, 2, 1,
	))
	require.NoError(t, err)

	// Every row ties on received_at, so the identifier tiebreak orders the
	// page -- in the page's own direction, which is what a stable partition
	// across two reads of the same page needs.
	require.Equal(t, []ids.VaultID{
		ids.VaultID(idsFixed[3]), ids.VaultID(idsFixed[2]),
	}, vaultIDs(first))
	require.Equal(t, []ids.VaultID{
		ids.VaultID(idsFixed[1]), ids.VaultID(idsFixed[0]),
	}, vaultIDs(second))
	require.Equal(t, vaultIDs(first), vaultIDs(repeated))
}

func TestManager_OwnsWriteAndConsistentReadBoundaries(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	manager := postgres.NewManager(database)
	repo := postgres.NewVaultRepo(database)
	errAbort := errors.New("abort unit of work")

	rolledBackID := uuid.MustParse("01993c3c-0000-7000-8000-000000000091")
	err := manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := repo.Insert(ctx, repositoryTestVault(rolledBackID))
		require.NoError(t, insertErr)

		return errAbort
	})
	require.ErrorIs(t, err, errAbort)
	_, present, err := repo.GetByVaultID(t.Context(), ids.VaultID(rolledBackID))
	require.NoError(t, err)
	require.False(t, present)

	err = manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		_, insertErr := repo.Insert(ctx, repositoryTestVault(
			uuid.MustParse("01993c3c-0000-7000-8000-000000000092")))

		return insertErr
	})
	require.Error(t, err, "consistent list-plus-count snapshots must be read-only")
	_, present, err = repo.GetByVaultID(t.Context(), ids.VaultID(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000092")))
	require.NoError(t, err)
	require.False(t, present)
}

// repositoryTestVault builds a vault around a real manifest: two participants,
// an owner-plus-one-of rule, a live window. The id names the manifest's own
// vault id, because the row's identity and the manifest's must agree for the
// immutable-input comparisons to mean anything.
func repositoryTestVault(vaultID uuid.UUID) *vault.Vault {
	now := repositoryTestTime()

	return fakevault.New(
		ids.VaultID(vaultID),
		repositoryTestVaultManifest(vaultID),
		now,
		now.Add(time.Hour),
	)
}

func repositoryTestVaultManifest(vaultID uuid.UUID) artifacts.VaultManifest {
	first := uuid.Must(uuid.NewV7())
	second := uuid.Must(uuid.NewV7())

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion,
		VaultID: vaultID,
		Change:  artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			{SignerID: first, Seat: artifacts.NewSeat(first), IdentityKeyFingerprint: repositoryTestFingerprint(first)},
			{
				SignerID:               second,
				Seat:                   artifacts.NewSeat(second),
				IdentityKeyFingerprint: repositoryTestFingerprint(second),
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{first},
			Optional:  []uuid.UUID{second},
			Threshold: 1,
		},
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}
}

func repositoryTestFingerprint(id uuid.UUID) identity.Fingerprint {
	hasher := sha256.New()
	_, _ = hasher.Write(id[:])

	return identity.Fingerprint("sha256:" + hex.EncodeToString(hasher.Sum(nil)))
}

// repositoryTestAccountManifest mints a fresh account manifest bound to the
// parent vault's hash. Each call is a distinct account: the manifest id is
// minted, never passed in, so two calls never collide on the axis.
func repositoryTestAccountManifest(parent *vault.Vault) artifacts.AccountManifest {
	return artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       uuid.Must(uuid.NewV7()),
		VaultHash:       parent.VaultHash,
		AddressFormat:   protocol.AddressFormatEVM,
		Suite:           protocol.SuiteCBMPCEcdsaMPACv1,
		KeyEpoch:        0,
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}
}

func repositoryTestAccount(parent *vault.Vault) (*account.Account, *account.Epoch) {
	now := repositoryTestTime()
	value, err := account.NewAccount(parent.VaultID, repositoryTestAccountManifest(parent), now)
	if err != nil {
		panic(err)
	}

	return value, &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: value.KeyEpoch,
		State: account.EpochStatePreparing, CreatedAt: now, UpdatedAt: now,
	}
}

// repositoryTestSeededAccount inserts a vault and its first account through
// the repositories themselves, so every test that needs a subject row reads
// back what the product writes, not a hand-rolled INSERT.
func repositoryTestSeededAccount(t *testing.T, database postgres.Handle) (*vault.Vault, *account.Account) {
	t.Helper()

	parent := repositoryTestVault(uuid.Must(uuid.NewV7()))
	inserted, err := postgres.NewVaultRepo(database).Insert(t.Context(), parent)
	require.NoError(t, err)
	require.True(t, inserted)

	value, epoch := repositoryTestAccount(parent)
	created := false
	require.NoError(t, postgres.NewManager(database).Do(t.Context(), func(ctx context.Context) error {
		var createErr error
		created, _, createErr = postgres.NewAccountRepo(database).Create(ctx, value, epoch)

		return createErr
	}))
	require.True(t, created)

	return parent, value
}

func repositoryTestCertificate(value *account.Account, keyEpoch int64, fill byte) *account.CertificateRow {
	return &account.CertificateRow{
		AccountID:       value.AccountID,
		KeyEpoch:        keyEpoch,
		VaultID:         value.VaultID,
		VaultHash:       value.Manifest.VaultHash,
		CertificateHash: hashOf(fmt.Sprintf("%s %d %c", value.AccountID, keyEpoch, fill)),
		Acceptance:      &account.SignedBytes{Bytes: []byte{fill, 0xff, 0x00}, Hash: repositoryTestHash(fill + 1)},
		AcceptedAt:      repositoryTestTime(),
	}
}

// repositoryTestPutAcceptance stores the row through the certificate
// repository in a unit of its own, as its writers do.
func repositoryTestPutAcceptance(
	t *testing.T, database postgres.Handle, row *account.CertificateRow,
) (bool, error) {
	t.Helper()

	var inserted bool

	err := postgres.NewManager(database).Do(t.Context(), func(ctx context.Context) error {
		var putErr error
		inserted, putErr = postgres.NewCertificateRepo(database).PutAcceptance(ctx, row)

		return putErr
	})

	return inserted, err
}

func repositoryTestMaterial(
	value *account.Account,
	keyEpoch int64,
	sealedBytes []byte,
	fill byte,
) *account.Material {
	now := repositoryTestTime()

	return &account.Material{
		AccountID: value.AccountID, KeyEpoch: keyEpoch, State: account.MaterialStatePending,
		SealedBytes: sealedBytes, SealedHash: repositoryTestHash(fill),
		PublicKey: []byte{0x04, 0x02, 0x80}, Suite: value.Suite, OwnPublicShare: []byte{0x02, 0x01},
		CreatedAt: now, UpdatedAt: now,
	}
}

func repositoryTestAttempt(attemptID uuid.UUID, value *account.Account, requestBytes []byte) *account.Attempt {
	now := repositoryTestTime()

	return &account.Attempt{
		AttemptID: ids.AttemptID(attemptID), AccountID: value.AccountID, KeyEpoch: value.KeyEpoch,
		Kind: account.AttemptKindSigning, State: account.AttemptStatePending,
		RequestBytes: requestBytes, RequestHash: repositoryTestHash('2'),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}
}

func repositoryTestTransaction(
	intentID uuid.UUID,
	accountID ids.AccountID,
	intentBytes []byte,
) *transactiondomain.Transaction {
	now := repositoryTestTime()

	return &transactiondomain.Transaction{
		IntentID: ids.IntentID(intentID), AccountID: accountID, KeyEpoch: 0,
		Kind: evm.ActionTransfer.Kind(), ChainGID: "eip155:11155111",
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: intentBytes, IntentHash: repositoryTestHash('1'),
		View:       repositoryTestView(),
		ReceivedAt: now, ExpiresAt: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
}

func repositoryTestSignerIdentity(t *testing.T, conn *pgx.Conn, signerID uuid.UUID, now time.Time) {
	t.Helper()

	_, err := conn.Exec(t.Context(), `
		INSERT INTO signer_identity (
			singleton, signer_id, identity_public_key, identity_fingerprint,
			encryption_public_key, encryption_fingerprint, sealed_identity_key,
			sealed_encryption_key, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $8)`,
		signerID, []byte("identity public key"),
		repositoryTestHash('f'), []byte("encryption public key"), repositoryTestHash('0'),
		[]byte("sealed identity key"), []byte("sealed encryption key"), now)
	require.NoError(t, err)
}

func repositoryTestHash(digit byte) string {
	return "sha256:" + strings.Repeat(string(digit), 64)
}

func repositoryTestTime() time.Time {
	return time.Date(2026, time.September, 1, 20, 0, 0, 123456000, time.UTC)
}
