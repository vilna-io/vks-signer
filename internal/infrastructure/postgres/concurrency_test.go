package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

type concurrentInsert func(context.Context, *postgres.Database) (bool, error)

type immutableRaceFixture struct {
	table          string
	sameLeft       concurrentInsert
	sameRight      concurrentInsert
	differentLeft  concurrentInsert
	differentRight concurrentInsert
}

// Every immutable create is raced here by two transactions that both observed
// no persisted row: whichever wins the unique-index insert inserts, and the
// loser must either converge on the winner's row ("not inserted", no error)
// or refuse with a typed conflict -- never a raw storage failure and never a
// silent overwrite. The account epoch axis has no immutable input beyond its
// own identity (its state columns move by UPDATE, not INSERT), so it has no
// row here: its birth race is the account's, inside Create.
func TestImmutableCreates_ConcurrentTransactionsConvergeOrReject(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		prepare func(*testing.T, *postgres.Database) immutableRaceFixture
	}{
		{name: "vault", prepare: prepareVaultRace},
		{name: "account", prepare: prepareAccountRace},
		{name: "transaction", prepare: prepareTransactionRace},
		{name: "attempt", prepare: prepareAttemptRace},
		{name: "certificate", prepare: prepareCertificateRace},
		{name: "material", prepare: prepareMaterialRace},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testDB := newRepositoryTestDatabase(t)
			fixture := testCase.prepare(t, postgres.NewDatabase(testDB.owner))
			barrier := pgtest.InstallInsertBarrier(t, testDB.shared, fixture.table)

			sameResults := runConcurrentInsert(t, testDB, barrier, fixture.sameLeft, fixture.sameRight)
			require.NoError(t, sameResults[0].err)
			require.NoError(t, sameResults[1].err)
			require.ElementsMatch(t, []bool{true, false}, []bool{
				sameResults[0].inserted,
				sameResults[1].inserted,
			})

			differentResults := runConcurrentInsert(
				t, testDB, barrier, fixture.differentLeft, fixture.differentRight,
			)
			assertOneReplayConflict(t, differentResults)
		})
	}
}

// The one-live-attempt lease over an account epoch is the SECOND thing an
// ON CONFLICT DO NOTHING insert can silently lose, and losing it is temporary:
// the slot is held by an attempt that has not finished, so the fresh
// identifier becomes insertable the moment it does. The repository must say so
// with account.ErrAttemptStillLive, because the worker chooses the wire code
// by exactly that sentinel — a permanent refusal here makes the Hub close the
// replacement it minted, and the account stays uncovered for good.
//
// Driven directly rather than through the two-transaction barrier above: the
// race and the sequential form reach the same index and the same branch, and
// the sequential one names the condition without a timing window.
func TestAFreshIdentifierThatLostTheLiveSlotIsRefusedAsTemporary(t *testing.T) {
	t.Parallel()

	testDB := newRepositoryTestDatabase(t)
	database := postgres.NewDatabase(testDB.owner)
	_, seeded := repositoryTestSeededAccount(t, database)
	attempts := postgres.NewCeremonyAttemptRepo(database)

	// The lease covers DKG and activation only: signing is serialized by the
	// transaction row instead (the index's own comment).
	held := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000351"), seeded, []byte{0x40})
	held.Kind = account.AttemptKindDKG
	inserted, err := attempts.Insert(t.Context(), held)
	require.NoError(t, err)
	require.True(t, inserted)

	fresh := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000352"), seeded, []byte{0x41})
	fresh.Kind = account.AttemptKindDKG
	fresh.RequestHash = repositoryTestHash('8')

	inserted, err = attempts.Insert(t.Context(), fresh)

	require.False(t, inserted)
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable)
	require.ErrorIs(t, err, account.ErrAttemptStillLive,
		"a slot held by an unfinished attempt was reported as a permanent refusal")
	require.NotErrorIs(t, err, account.ErrAttemptConflict,
		"losing the live slot was reported as identifier reuse")
}

type concurrentInsertResult struct {
	inserted bool
	err      error
}

func runConcurrentInsert(
	t *testing.T,
	testDB *testDatabase,
	barrier int64,
	left concurrentInsert,
	right concurrentInsert,
) [2]concurrentInsertResult {
	t.Helper()

	release := pgtest.HoldInsertBarrier(t, testDB.shared, barrier)

	leftDB := newConcurrentDatabase(t, testDB)
	rightDB := newConcurrentDatabase(t, testDB)
	results := make(chan concurrentInsertResult, 2)
	start := func(database *postgres.Database, insert concurrentInsert) {
		go func() {
			var inserted bool
			err := postgres.NewManager(database).Do(t.Context(), func(ctx context.Context) error {
				var insertErr error
				inserted, insertErr = insert(ctx, database)

				return insertErr
			})
			results <- concurrentInsertResult{inserted: inserted, err: err}
		}()
	}
	start(leftDB, left)
	start(rightDB, right)

	pgtest.AwaitBlockedWriters(t, testDB.shared, 2, 5*time.Second,
		"both inserts must reach the deterministic pre-insert barrier")

	release()

	return [2]concurrentInsertResult{<-results, <-results}
}

func newConcurrentDatabase(t *testing.T, testDB *testDatabase) *postgres.Database {
	t.Helper()

	conn, err := pgx.Connect(t.Context(), testDB.databaseDSN)
	require.NoError(t, err)
	require.NoError(t, postgres.AfterConnect()(t.Context(), conn))
	cleanupContext := context.WithoutCancel(t.Context())
	t.Cleanup(func() { require.NoError(t, conn.Close(cleanupContext)) })

	return postgres.NewDatabase(conn)
}

func assertOneReplayConflict(t *testing.T, results [2]concurrentInsertResult) {
	t.Helper()

	var inserted int
	var replayed int
	for _, result := range results {
		if result.err == nil {
			require.True(t, result.inserted)
			inserted++

			continue
		}

		require.True(t, isTypedConflict(result.err),
			"concurrent conflict must remain a typed public error: %v", result.err)
		require.False(t, result.inserted)
		replayed++
	}
	require.Equal(t, 1, inserted)
	require.Equal(t, 1, replayed)
}

// isTypedConflict accepts every insert adapter's raise form uniformly: the
// vault/account/transaction immutable-input refusals and the material and
// certificate axis conflicts all resolve to a Conflict-kind errorz sentinel.
func isTypedConflict(err error) bool {
	resolved := errorz.Resolve(err)

	return resolved != nil && resolved.Kind == errorz.Conflict
}

// repositoryTestSeededVault inserts one vault as a subject for the fixtures
// below, and returns it.
func repositoryTestSeededVault(t *testing.T, database *postgres.Database) *vault.Vault {
	t.Helper()

	parent := repositoryTestVault(uuid.Must(uuid.NewV7()))
	inserted, err := postgres.NewVaultRepo(database).Insert(t.Context(), parent)
	require.NoError(t, err)
	require.True(t, inserted)

	return parent
}

func prepareVaultRace(_ *testing.T, _ *postgres.Database) immutableRaceFixture {
	same := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000301"))
	// Two fresh manifests under one id: the winner's hash claims the id, and
	// the loser's differs under it.
	differentLeft := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000303"))
	differentRight := repositoryTestVault(uuid.MustParse("01993c3c-0000-7000-8000-000000000303"))

	return immutableRaceFixture{
		table: "vaults", sameLeft: vaultInsert(same), sameRight: vaultInsert(same),
		differentLeft: vaultInsert(differentLeft), differentRight: vaultInsert(differentRight),
	}
}

func prepareAccountRace(t *testing.T, database *postgres.Database) immutableRaceFixture {
	t.Helper()

	parent := repositoryTestSeededVault(t, database)
	same, epoch := repositoryTestAccount(parent)

	// The different pair claims a FRESH account id, because the same pair
	// above has already claimed the one it raced on by the time this pair
	// runs on the same database — and a FRESH vault, because that same pair
	// left an unfinished account on the first one, which
	// accounts_one_provisioning_per_vault_key would refuse both racers over.
	// The race this test is about is the account id's.
	second := repositoryTestSeededVault(t, database)
	differentID := uuid.Must(uuid.NewV7())
	leftManifest := repositoryTestAccountManifest(second)
	leftManifest.AccountID = differentID
	differentLeft, err := account.NewAccount(second.VaultID, leftManifest, repositoryTestTime())
	require.NoError(t, err)
	rightManifest := repositoryTestAccountManifest(second)
	rightManifest.AccountID = differentID
	rightManifest.Protocol.BackendVersion = "cb-mpc/2"
	differentRight, err := account.NewAccount(second.VaultID, rightManifest, repositoryTestTime())
	require.NoError(t, err)
	// Each Create carries the epoch born with ITS account: the mismatched-epoch
	// guard refuses a borrowed epoch before any SQL runs.
	differentLeftEpoch, differentRightEpoch := epoch.Clone(), epoch.Clone()
	differentLeftEpoch.AccountID = differentLeft.AccountID
	differentRightEpoch.AccountID = differentRight.AccountID

	return immutableRaceFixture{
		table: "accounts", sameLeft: accountCreate(same, epoch), sameRight: accountCreate(same, epoch),
		differentLeft:  accountCreate(differentLeft, differentLeftEpoch),
		differentRight: accountCreate(differentRight, differentRightEpoch),
	}
}

func prepareTransactionRace(t *testing.T, database *postgres.Database) immutableRaceFixture {
	t.Helper()

	_, value := repositoryTestSeededAccount(t, database)
	same := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000311"), value.AccountID, []byte{0x10})
	differentLeft := repositoryTestTransaction(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000312"), value.AccountID, []byte{0x11})
	differentRight := differentLeft.Clone()
	differentRight.IntentBytes = []byte{0x12}
	differentRight.IntentHash = repositoryTestHash('2')

	return immutableRaceFixture{
		table: "transactions", sameLeft: transactionInsert(same), sameRight: transactionInsert(same),
		differentLeft: transactionInsert(differentLeft), differentRight: transactionInsert(differentRight),
	}
}

func prepareAttemptRace(t *testing.T, database *postgres.Database) immutableRaceFixture {
	t.Helper()

	_, value := repositoryTestSeededAccount(t, database)
	same := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000341"), value, []byte{0x30})
	differentLeft := repositoryTestAttempt(
		uuid.MustParse("01993c3c-0000-7000-8000-000000000342"), value, []byte{0x31})
	differentRight := differentLeft.Clone()
	differentRight.RequestBytes = []byte{0x32}
	differentRight.RequestHash = repositoryTestHash('9')

	return immutableRaceFixture{
		table: "ceremony_attempts", sameLeft: attemptInsert(same), sameRight: attemptInsert(same),
		differentLeft: attemptInsert(differentLeft), differentRight: attemptInsert(differentRight),
	}
}

// repositoryTestLaterEpoch inserts the epoch row a second-axis fixture hangs
// from: the certificates and materials of the different-pairs below sit on
// key epoch 1, whose account_epochs row must exist before either FK accepts
// them.
func repositoryTestLaterEpoch(t *testing.T, database *postgres.Database, value *account.Account) {
	t.Helper()

	now := repositoryTestTime()
	inserted, err := postgres.NewEpochRepo(database).Insert(t.Context(), &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: value.KeyEpoch + 1,
		State: account.EpochStatePreparing, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	require.True(t, inserted)
}

func prepareCertificateRace(t *testing.T, database *postgres.Database) immutableRaceFixture {
	t.Helper()

	_, value := repositoryTestSeededAccount(t, database)
	repositoryTestLaterEpoch(t, database, value)
	same := repositoryTestCertificate(value, 0, 'b')
	differentLeft := repositoryTestCertificate(value, 1, 'c')
	differentRight := differentLeft.Clone()
	differentRight.CertificateBytes = []byte{0x42}
	differentRight.CertificateHash = repositoryTestHash('d')

	return immutableRaceFixture{
		table: "account_certificates", sameLeft: certificateInsert(same), sameRight: certificateInsert(same),
		differentLeft: certificateInsert(differentLeft), differentRight: certificateInsert(differentRight),
	}
}

func prepareMaterialRace(t *testing.T, database *postgres.Database) immutableRaceFixture {
	t.Helper()

	_, value := repositoryTestSeededAccount(t, database)
	repositoryTestLaterEpoch(t, database, value)
	same := repositoryTestMaterial(value, 0, []byte{0x50}, 'f')
	differentLeft := repositoryTestMaterial(value, 1, []byte{0x51}, '0')
	differentRight := differentLeft.Clone()
	differentRight.SealedBytes = []byte{0x52}
	differentRight.SealedHash = repositoryTestHash('1')

	return immutableRaceFixture{
		table: "key_material", sameLeft: materialInsert(same), sameRight: materialInsert(same),
		differentLeft: materialInsert(differentLeft), differentRight: materialInsert(differentRight),
	}
}

func vaultInsert(value *vault.Vault) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewVaultRepo(database).Insert(ctx, value.Clone())
	}
}

func accountCreate(value *account.Account, epoch *account.Epoch) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewAccountRepo(database).Create(ctx, value.Clone(), epoch.Clone())
	}
}

func transactionInsert(value *transactiondomain.Transaction) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewTransactionRepo(database).Insert(ctx, value.Clone())
	}
}

func attemptInsert(value *account.Attempt) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewCeremonyAttemptRepo(database).Insert(ctx, value.Clone())
	}
}

func certificateInsert(value *account.Certificate) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewCertificateRepo(database).Insert(ctx, value.Clone())
	}
}

func materialInsert(value *account.Material) concurrentInsert {
	return func(ctx context.Context, database *postgres.Database) (bool, error) {
		return postgres.NewMaterialRepo(database).Insert(ctx, value.Clone())
	}
}
