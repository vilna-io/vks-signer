package postgres_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// selfTestStore is the transfer store with the self-test repository of
// each runtime role.
type selfTestStore struct {
	*transferStore

	selfTests    *postgres.SelfTestRepo
	apiSelfTests *postgres.SelfTestRepo
}

func newSelfTestStore(t *testing.T, testDB *testDatabase) *selfTestStore {
	t.Helper()

	store := newTransferStore(t, testDB)

	return &selfTestStore{
		transferStore: store,
		selfTests:     postgres.NewSelfTestRepo(store.worker),
		apiSelfTests:  postgres.NewSelfTestRepo(store.api),
	}
}

// newQuorum is a sorted quorum of two fresh signers.
func newQuorum() []ids.SignerID {
	return slices.SortedFunc(slices.Values([]ids.SignerID{
		ids.SignerID(uuid.Must(uuid.NewV7())), ids.SignerID(uuid.Must(uuid.NewV7())),
	}), ids.SignerID.Compare)
}

// selfTest is a self-test of the try for the quorum, its request standing
// in as bytes the repository does not read.
func (s *selfTestStore) selfTest(try transfer.Try, quorum []ids.SignerID) transfer.SelfTest {
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	return transfer.SelfTest{
		AttemptID: attemptID, AccountID: try.AccountID, KeyEpoch: try.KeyEpoch, TryAttemptID: try.AttemptID,
		Quorum: quorum, RequestBytes: []byte("request " + attemptID.String()),
		RequestHash: hashOf("request " + attemptID.String()), ExpiresAt: s.now.Add(2 * time.Minute),
		ParentExpiresAt: s.now.Add(transfer.MaxSelfTestLifetime), CreatedAt: s.now,
	}
}

// put stores the self-test in one signer-process unit.
func (s *selfTestStore) put(t *testing.T, value transfer.SelfTest) (bool, error) {
	t.Helper()

	var stored bool

	err := s.do(t, func(ctx context.Context) error {
		var putErr error
		stored, putErr = s.selfTests.Put(ctx, value)

		return putErr
	})

	return stored, err
}

// tryWithSelfTest stores a fresh try and one self-test of it.
func (s *selfTestStore) tryWithSelfTest(t *testing.T, label string) (transfer.Try, transfer.SelfTest) {
	t.Helper()

	try := s.try(newAccountID(), 1, label, transfer.RoleKept)
	require.True(t, s.putTry(t, try))

	value := s.selfTest(try, newQuorum())
	stored, err := s.put(t, value)
	require.NoError(t, err)
	require.True(t, stored)

	return try, value
}

func (s *selfTestStore) attempt(t *testing.T, attemptID ids.AttemptID) *account.Attempt {
	t.Helper()

	stored, found, err := s.selfTests.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

func (s *selfTestStore) begin(t *testing.T, attemptID ids.AttemptID, at time.Time) bool {
	t.Helper()

	begun, err := s.selfTests.Begin(t.Context(), attemptID, at)
	require.NoError(t, err)

	return begun
}

// takeCount takes one count of the account in one signer-process unit for
// the account's try at the key epoch, as the self-test's unit does under
// the try row lock: a try of the account at another key epoch is replaced
// first, as an admission replaces it.
func (s *selfTestStore) takeCount(
	t *testing.T, accountID ids.AccountID, keyEpoch uint64, limit int32, expiresAt, now time.Time,
) bool {
	t.Helper()

	var taken bool

	require.NoError(t, s.do(t, func(ctx context.Context) error {
		stored, found, err := s.tries.LockAccountTry(ctx, accountID)
		if err != nil {
			return err
		}

		if !found || stored.KeyEpoch != keyEpoch {
			if found {
				err = s.tries.DeleteTry(ctx, accountID, stored.KeyEpoch)
				if err != nil {
					return err
				}
			}

			_, err = s.tries.PutTry(ctx, s.try(accountID, keyEpoch, "counted", transfer.RoleKept))
			if err != nil {
				return err
			}
		}

		taken, err = s.selfTests.TakeCount(ctx, accountID, limit, expiresAt, now)

		return err
	}))

	return taken
}

// storedCount is an account's count row as the owner reads it.
type storedCount struct {
	started   int
	expiresAt time.Time
	keyEpoch  uint64
}

// storedCount reads the count of the account as the owner sees it, with the
// key epoch it records; false when there is none.
func (s *selfTestStore) storedCount(t *testing.T, accountID ids.AccountID) (storedCount, bool) {
	t.Helper()

	var (
		count    storedCount
		keyEpoch int64
	)

	err := s.owner.QueryRow(t.Context(),
		`SELECT started, expires_at, key_epoch FROM transfer_self_test_counts WHERE account_id = $1`,
		accountID.UUID()).Scan(&count.started, &count.expiresAt, &keyEpoch)
	if err != nil {
		require.ErrorContains(t, err, "no rows")

		return storedCount{}, false
	}

	count.expiresAt = count.expiresAt.UTC()
	count.keyEpoch = uint64(keyEpoch)

	return count, true
}

// A self-test reads back as it was adopted, as the attempt the worker's
// lifecycle code serves, and as its try.
func TestASelfTestReadsBackAsAdopted(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	try, value := store.tryWithSelfTest(t, "adopted")

	stored, found, err := store.selfTests.SelfTest(t.Context(), value.AttemptID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, value, *stored)

	byQuorum, found, err := store.selfTests.ByQuorum(t.Context(), try.AccountID, try.KeyEpoch, value.Quorum)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, value, *byQuorum)

	_, found, err = store.selfTests.ByQuorum(t.Context(), try.AccountID, try.KeyEpoch, newQuorum())
	require.NoError(t, err)
	require.False(t, found)

	attempt := store.attempt(t, value.AttemptID)
	require.Equal(t, account.AttemptKindActivation, attempt.Kind)
	require.Equal(t, account.AttemptStatePending, attempt.State)
	require.Equal(t, value.RequestHash, attempt.RequestHash)
	require.Equal(t, value.ExpiresAt, attempt.ExpiresAt)

	owner, found, err := store.selfTests.TryOf(t.Context(), value.AttemptID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, try, *owner)

	_, found, err = store.selfTests.TryOf(t.Context(), ids.AttemptID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.False(t, found)
}

// A try's self-tests go with it; the count of its account and key epoch
// stays, so a replaced try does not reset what the node ran.
func TestASelfTestGoesWithItsTry(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	try, value := store.tryWithSelfTest(t, "deleted")
	require.True(t, store.takeCount(t, try.AccountID, try.KeyEpoch, 3, try.ExpiresAt, store.now))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		return store.tries.DeleteTry(ctx, try.AccountID, try.KeyEpoch)
	}))

	_, found, err := store.selfTests.SelfTest(t.Context(), value.AttemptID)
	require.NoError(t, err)
	require.False(t, found, "a self-test outlived its try")

	counted, found := store.storedCount(t, try.AccountID)
	require.True(t, found, "the count went with the try")
	require.Equal(t, 1, counted.started)
}

// A try holds one self-test per quorum and one live at a time: a second
// live one is ErrSelfTestBusy, another attempt for a quorum the try ran is
// ErrQuorumUsed, in whatever order its signers are named, and once the first
// has ended another quorum's row stores.
// A repeat of the stored self-test stores nothing.
func TestATryHoldsOneSelfTestPerQuorumAndOneLive(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	try, first := store.tryWithSelfTest(t, "quorums")

	stored, err := store.put(t, first)
	require.NoError(t, err)
	require.False(t, stored, "a repeat stored a second row")

	other := store.selfTest(try, newQuorum())
	_, err = store.put(t, other)
	require.ErrorIs(t, err, transfer.ErrSelfTestBusy)

	require.True(t, store.begin(t, first.AttemptID, store.now))

	succeeded, err := store.selfTests.Succeed(t.Context(), first.AttemptID, []byte("response"),
		hashOf("response"), store.now)
	require.NoError(t, err)
	require.True(t, succeeded)

	_, err = store.put(t, store.selfTest(try, first.Quorum))
	require.ErrorIs(t, err, transfer.ErrQuorumUsed)

	reversed := slices.Clone(first.Quorum)
	slices.Reverse(reversed)
	_, err = store.put(t, store.selfTest(try, reversed))
	require.ErrorIs(t, err, transfer.ErrQuorumUsed, "the same signers in another order were another quorum")

	live, err := store.selfTests.HasLive(t.Context(), try.AccountID, try.KeyEpoch)
	require.NoError(t, err)
	require.False(t, live)

	_, found, err := store.selfTests.Live(t.Context(), try.AccountID, try.KeyEpoch)
	require.NoError(t, err)
	require.False(t, found, "a self-test that ended was read as live")

	stored, err = store.put(t, other)
	require.NoError(t, err)
	require.True(t, stored)

	live, err = store.selfTests.HasLive(t.Context(), try.AccountID, try.KeyEpoch)
	require.NoError(t, err)
	require.True(t, live)

	running, found, err := store.selfTests.Live(t.Context(), try.AccountID, try.KeyEpoch)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, other.AttemptID, running.AttemptID, "the live self-test read is not the live one")
}

// A self-test that names the attempt of a try since replaced is
// ErrTryGone and stores nothing.
func TestASelfTestOfAReplacedTryIsRefused(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()
	replaced := store.try(accountID, 1, "replaced", transfer.RoleKept)
	require.True(t, store.putTry(t, replaced))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		err := store.tries.DeleteTry(ctx, accountID, 1)
		if err != nil {
			return err
		}

		inserted, err := store.tries.PutTry(ctx, store.try(accountID, 1, "replacing", transfer.RoleKept))
		require.True(t, inserted)

		return err
	}))

	value := store.selfTest(replaced, newQuorum())
	_, err := store.put(t, value)
	require.ErrorIs(t, err, transfer.ErrTryGone)

	_, found, err := store.selfTests.SelfTest(t.Context(), value.AttemptID)
	require.NoError(t, err)
	require.False(t, found)
}

// The count of an account stops at its cap and reports so.
func TestTheCountStopsAtItsCap(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()
	expiresAt := store.now.Add(time.Hour)

	for range 3 {
		require.True(t, store.takeCount(t, accountID, 1, 3, expiresAt, store.now))
	}

	require.False(t, store.takeCount(t, accountID, 1, 3, expiresAt, store.now), "a take past the cap was counted")

	counted, found := store.storedCount(t, accountID)
	require.True(t, found)
	require.Equal(t, 3, counted.started)
}

// One count serves every try of an account: the tries at 3 and then 5
// count in one row, which keeps the end and the key epoch of the take that
// started it, and at the cap a take is refused whatever the try's key epoch.
// A count that starts again records the key epoch of the try that takes it.
func TestTheSelfTestCountIsPerAccount(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()
	window := store.now.Add(time.Hour)

	require.True(t, store.takeCount(t, accountID, 3, 2, window, store.now))
	require.True(t, store.takeCount(t, accountID, 5, 2, window.Add(time.Hour), store.now))

	counted, found := store.storedCount(t, accountID)
	require.True(t, found)
	require.Equal(t, storedCount{started: 2, expiresAt: window, keyEpoch: 3}, counted,
		"the try at another key epoch started a count of its own")

	var rows int
	require.NoError(t, store.owner.QueryRow(t.Context(),
		`SELECT count(*) FROM transfer_self_test_counts WHERE account_id = $1`, accountID.UUID()).Scan(&rows))
	require.Equal(t, 1, rows)

	require.False(t, store.takeCount(t, accountID, 7, 2, window, store.now), "a take past the cap was counted")

	require.True(t, store.takeCount(t, accountID, 7, 2, window.Add(time.Hour), window))

	counted, found = store.storedCount(t, accountID)
	require.True(t, found)
	require.Equal(t, 1, counted.started)
	require.Equal(t, uint64(7), counted.keyEpoch, "a count that started again kept the key epoch of an earlier try")
}

// A take needs the account's try, whose key epoch a count records; without
// one it stores nothing and fails.
func TestACountWithoutATryIsRefused(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()

	err := store.do(t, func(ctx context.Context) error {
		_, takeErr := store.selfTests.TakeCount(ctx, accountID, 3, store.now.Add(time.Hour), store.now)

		return takeErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)

	_, found := store.storedCount(t, accountID)
	require.False(t, found)
}

// A count whose window ended counts as absent before the sweep deletes it:
// it starts again at one with the window of the take that found it.
func TestAnExpiredCountStartsAgain(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()
	firstWindow := store.now.Add(time.Hour)

	require.True(t, store.takeCount(t, accountID, 1, 2, firstWindow, store.now))
	require.True(t, store.takeCount(t, accountID, 1, 2, firstWindow, store.now))
	require.False(t, store.takeCount(t, accountID, 1, 2, firstWindow, store.now))

	later := firstWindow
	nextWindow := later.Add(time.Hour)
	require.True(t, store.takeCount(t, accountID, 1, 2, nextWindow, later), "an expired count refused a take")

	counted, found := store.storedCount(t, accountID)
	require.True(t, found)
	require.Equal(t, 1, counted.started)
	require.Equal(t, nextWindow, counted.expiresAt)
}

// The count read is what a take judges: none before the first take, the
// takes counted within the window, and none once the window ended.
func TestTheCountReadsAsATakeJudgesIt(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	accountID := newAccountID()
	window := store.now.Add(time.Hour)

	readCount := func(now time.Time) int32 {
		started, err := store.selfTests.Started(t.Context(), accountID, now)
		require.NoError(t, err)

		return started
	}

	require.Zero(t, readCount(store.now))

	require.True(t, store.takeCount(t, accountID, 1, 3, window, store.now))
	require.True(t, store.takeCount(t, accountID, 1, 3, window, store.now))
	require.Equal(t, int32(2), readCount(store.now))
	require.Zero(t, readCount(window), "a count whose window ended still counted")
}

// Begin moves a pending self-test to running; on a running one it changes
// nothing and reports it begun. ExpireOverdue ends only a live self-test
// whose deadline has passed.
func TestBeginLeavesARunningSelfTestRunning(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	_, value := store.tryWithSelfTest(t, "begun")

	require.True(t, store.begin(t, value.AttemptID, store.now))

	running := store.attempt(t, value.AttemptID)
	require.Equal(t, account.AttemptStateRunning, running.State)

	require.True(t, store.begin(t, value.AttemptID, store.now.Add(time.Minute)), "a running self-test did not begin")
	require.Equal(t, running, store.attempt(t, value.AttemptID), "Begin rewrote a running self-test")

	require.False(t, store.begin(t, ids.AttemptID(uuid.Must(uuid.NewV7())), store.now))

	expire := func(attemptID ids.AttemptID, at time.Time) bool {
		expired, err := store.selfTests.ExpireOverdue(t.Context(), attemptID, at)
		require.NoError(t, err)

		return expired
	}

	require.False(t, expire(value.AttemptID, value.ExpiresAt.Add(-time.Second)), "a self-test was expired early")
	require.True(t, expire(value.AttemptID, value.ExpiresAt))

	expired := store.attempt(t, value.AttemptID)
	require.Equal(t, account.AttemptStateExpired, expired.State)
	require.Equal(t, account.ReasonAttemptExpired, expired.ErrorCode.Val)

	_, ended := store.tryWithSelfTest(t, "ended")
	failed, err := store.selfTests.Fail(t.Context(), ended.AttemptID, account.AttemptStateFailed,
		"hub_aborted", "", store.now)
	require.NoError(t, err)
	require.True(t, failed)
	require.False(t, expire(ended.AttemptID, ended.ExpiresAt), "an ended self-test was expired")
	require.Equal(t, account.AttemptStateFailed, store.attempt(t, ended.AttemptID).State)
}

// The sweep deletes only the counts whose window ended by the given
// instant, at most the limit per call, the longest overdue first.
func TestExpiredCountsAreSweptOldestFirst(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabase(t))
	expiringAt := []time.Duration{-time.Hour, -3 * time.Hour, 0, time.Minute}
	accounts := make([]ids.AccountID, len(expiringAt))

	for index, offset := range expiringAt {
		accounts[index] = newAccountID()
		require.True(t, store.takeCount(t, accounts[index], 1, 3, store.now.Add(offset), store.now.Add(-4*time.Hour)))
	}

	sweep := func(limit int32) int64 {
		swept, err := store.selfTests.ExpireSweep(t.Context(), store.now, limit)
		require.NoError(t, err)

		return swept
	}

	stored := func(accountID ids.AccountID) bool {
		_, found := store.storedCount(t, accountID)

		return found
	}

	require.Equal(t, int64(2), sweep(2))
	require.False(t, stored(accounts[1]), "the longest overdue count was left")
	require.False(t, stored(accounts[0]))
	require.True(t, stored(accounts[2]), "the sweep went past its limit")

	require.Equal(t, int64(1), sweep(2))
	require.False(t, stored(accounts[2]), "a count whose window ended at the instant was left")
	require.True(t, stored(accounts[3]), "a count whose window is open was swept")

	require.Zero(t, sweep(2))
}

// A restart ends every pending and running self-test as native_state_lost
// and leaves ended self-tests, tries, counts and restored shares as they
// were.
func TestRestartMarksOnlyLiveSelfTestsLost(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabase(t))
	pendingTry, pending := store.tryWithSelfTest(t, "pending")
	runningTry, running := store.tryWithSelfTest(t, "running")
	succeededTry, succeeded := store.tryWithSelfTest(t, "succeeded")
	failedTry, failed := store.tryWithSelfTest(t, "failed")

	require.True(t, store.begin(t, running.AttemptID, store.now))
	require.True(t, store.begin(t, succeeded.AttemptID, store.now))

	done, err := store.selfTests.Succeed(t.Context(), succeeded.AttemptID, []byte("response"),
		hashOf("response"), store.now)
	require.NoError(t, err)
	require.True(t, done)

	done, err = store.selfTests.Fail(t.Context(), failed.AttemptID, account.AttemptStateFailed,
		"session_failed", "the session failed", store.now)
	require.NoError(t, err)
	require.True(t, done)

	restoredTry := store.try(newAccountID(), 1, "restored", transfer.RoleNew)
	require.True(t, store.putTry(t, restoredTry))
	require.NoError(t, store.putRestored(t, store.restoredShare(restoredTry, 0x66)))
	require.True(t, store.takeCount(t, restoredTry.AccountID, 1, 3, restoredTry.ExpiresAt, store.now))

	before := map[ids.AttemptID]*account.Attempt{
		succeeded.AttemptID: store.attempt(t, succeeded.AttemptID),
		failed.AttemptID:    store.attempt(t, failed.AttemptID),
	}

	var lost int64

	restartAt := store.now.Add(time.Minute)
	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		var markErr error
		lost, markErr = store.selfTests.MarkNonTerminalNativeStateLost(ctx, restartAt)

		return markErr
	}))
	require.Equal(t, int64(2), lost)

	for _, attemptID := range []ids.AttemptID{pending.AttemptID, running.AttemptID} {
		marked := store.attempt(t, attemptID)
		require.Equal(t, account.AttemptStateNativeStateLost, marked.State)
		require.Equal(t, account.ReasonNativeStateLost, marked.ErrorCode.Val)
	}

	for attemptID, attempt := range before {
		require.Equal(t, attempt, store.attempt(t, attemptID), "an ended self-test was rewritten")
	}

	var tries int
	require.NoError(t, store.owner.QueryRow(t.Context(),
		"SELECT count(*) FROM transfer_tries WHERE account_id = ANY($1::uuid[])", uuidArray(
			pendingTry.AccountID.UUID(), runningTry.AccountID.UUID(), succeededTry.AccountID.UUID(),
			failedTry.AccountID.UUID(), restoredTry.AccountID.UUID(),
		)).Scan(&tries))
	require.Equal(t, 5, tries)

	_, found := store.restored(t, restoredTry.AccountID)
	require.True(t, found, "a restart dropped a restored share")

	counted, found := store.storedCount(t, restoredTry.AccountID)
	require.True(t, found)
	require.Equal(t, 1, counted.started)
}

// The node's own public share is cached once per account and key epoch:
// a second value for the key stores nothing and the first stays.
func TestTheOwnPublicShareIsCachedOnce(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	owner := postgres.NewHandle(store.owner)
	_, value := repositoryTestSeededAccount(t, owner)

	inserted, err := postgres.NewMaterialRepo(owner).Insert(t.Context(),
		repositoryTestMaterial(value, value.KeyEpoch, []byte("sealed"), 0x01))
	require.NoError(t, err)
	require.True(t, inserted)

	shares := postgres.NewOwnShareRepo(store.worker)

	_, found, err := shares.Get(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.False(t, found)

	first := fixedBytes(0x02, 33)
	require.NoError(t, shares.Put(t.Context(), value.AccountID, value.KeyEpoch, first, store.now))
	require.NoError(t, shares.Put(t.Context(), value.AccountID, value.KeyEpoch, fixedBytes(0x03, 33), store.now))

	cached, found, err := shares.Get(t.Context(), value.AccountID, value.KeyEpoch)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, first, cached)
}

// The API process reads no self-test, no count and no cached share.
func TestTheAPIRoleReadsNoSelfTestRow(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	try, value := store.tryWithSelfTest(t, "hidden")
	require.True(t, store.takeCount(t, try.AccountID, try.KeyEpoch, 3, try.ExpiresAt, store.now))

	_, _, err := store.apiSelfTests.SelfTest(t.Context(), value.AttemptID)
	requirePermissionDenied(t, err, "the API process read a self-test")

	api := connectAsRole(t, store.testDB, apiRole)

	var counts int
	err = api.QueryRow(t.Context(),
		"SELECT count(*) FROM transfer_self_test_counts WHERE account_id = $1", try.AccountID.UUID()).Scan(&counts)
	requirePermissionDenied(t, err, "the API process read the counts")

	_, _, err = postgres.NewOwnShareRepo(store.api).Get(t.Context(), try.AccountID, 0)
	requirePermissionDenied(t, err, "the API process read a cached share")
}

// A share is cached only for key material the node holds: one for an
// account and key epoch with no material is refused by the foreign key and
// caches nothing.
func TestAnOwnPublicShareWithoutMaterialIsRefused(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t, newTestDatabaseOnShared(t))
	shares := postgres.NewOwnShareRepo(store.worker)
	accountID := newAccountID()

	err := shares.Put(t.Context(), accountID, 0, fixedBytes(0x04, 33), store.now)
	require.ErrorIs(t, err, errorz.StorageFailure)

	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "%v", err)
	require.Equal(t, "own_public_shares_material_fkey", postgresError.ConstraintName)

	_, found, err := shares.Get(t.Context(), accountID, 0)
	require.NoError(t, err)
	require.False(t, found)
}
