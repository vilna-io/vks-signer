package expirysweep_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/workers/expirysweep"
)

// backlog is a store holding due rows: every call retires up to its limit.
type backlog struct {
	mu     sync.Mutex
	due    int64
	limits []int32
	err    error
	hook   func()
}

func (b *backlog) ExpireSweep(_ context.Context, _ time.Time, limit int32) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.limits = append(b.limits, limit)

	if b.hook != nil {
		b.hook()
	}

	if b.err != nil {
		return 0, b.err
	}

	retired := min(b.due, int64(limit))
	b.due -= retired

	return retired, nil
}

const batchSize = 10

func sweeper(transactions, vaults *backlog, versions ...expirysweep.VersionStore) *expirysweep.Sweeper {
	var later expirysweep.VersionStore = &backlog{}
	if len(versions) > 0 {
		later = versions[0]
	}

	return expirysweep.New(transactions, vaults, later, &backlog{}, &backlog{}, time.Now, batchSize, time.Second, nil)
}

// A backlog larger than one batch is drained by bounded statements: no
// statement is asked for more than the limit, and the sweep stops on the first
// batch that comes back short.
func TestASweepDrainsABacklogInBoundedBatches(t *testing.T) {
	t.Parallel()

	transactions := &backlog{due: 25}
	vaults := &backlog{due: 3}

	result, err := sweeper(transactions, vaults).Sweep(t.Context())

	require.NoError(t, err)
	require.Equal(t, expirysweep.Result{Transactions: 25, Vaults: 3}, result)
	require.Equal(t, []int32{10, 10, 10}, transactions.limits)
	require.Equal(t, []int32{10}, vaults.limits)
}

// A batch that is exactly full asks once more, because a full batch is the only
// sign that more may be due; the empty answer ends it.
func TestAFullFinalBatchIsFollowedByOneMoreStatement(t *testing.T) {
	t.Parallel()

	transactions := &backlog{due: 20}

	_, err := sweeper(transactions, &backlog{}).Sweep(t.Context())

	require.NoError(t, err)
	require.Equal(t, []int32{10, 10, 10}, transactions.limits)
}

// The two kinds do not hold each other hostage: a failing store neither skips
// the other nor hides what the other retired.
func TestAFailingStoreDoesNotStopTheOther(t *testing.T) {
	t.Parallel()

	failure := errors.New("the database is away")
	transactions := &backlog{err: failure}
	vaults := &backlog{due: 4}

	result, err := sweeper(transactions, vaults).Sweep(t.Context())

	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "expiring transaction intents")
	require.Equal(t, int64(4), result.Vaults, "the vaults were not swept after the transactions failed")
}

// A stop ends a long drain between statements instead of running it to the end.
func TestASweepStopsDrainingWhenItsContextEnds(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	transactions := &backlog{due: 1000, hook: cancel}

	result, err := sweeper(transactions, &backlog{}).Sweep(ctx)

	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, int64(10), result.Transactions, "the drain went on after its context ended")
	require.Len(t, transactions.limits, 1)
}

// The later versions of vaults are the sweep's third kind: drained like the
// others, independent of them, and counted in the total.
func TestASweepDrainsTheLaterVersionsAndCountsThemInTheTotal(t *testing.T) {
	t.Parallel()

	failure := errors.New("the database is away")
	versions := &backlog{due: 13}

	result, err := sweeper(&backlog{err: failure}, &backlog{due: 2}, versions).Sweep(t.Context())

	require.ErrorIs(t, err, failure)
	require.Equal(t, expirysweep.Result{Transactions: 0, Vaults: 2, Versions: 13}, result)
	require.Equal(t, int64(15), result.Total())
	require.Equal(t, []int32{10, 10}, versions.limits)

	result, err = sweeper(&backlog{}, &backlog{}, &backlog{err: failure}).Sweep(t.Context())
	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "later vault versions")
	require.Zero(t, result.Total())
}

// The tries whose manifest window ended are the sweep's fourth kind:
// drained in bounded batches like the others, independent of them, and
// counted in the total.
func TestTheSweepDropsTriesPastTheirWindow(t *testing.T) {
	t.Parallel()

	failure := errors.New("the database is away")
	tries := &backlog{due: 23}

	result, err := expirysweep.New(&backlog{due: 1}, &backlog{err: failure}, &backlog{due: 2}, tries,
		&backlog{}, time.Now, batchSize, time.Second, nil).Sweep(t.Context())

	require.ErrorIs(t, err, failure)
	require.Equal(t, expirysweep.Result{Transactions: 1, Vaults: 0, Versions: 2, Tries: 23, Counts: 0}, result)
	require.Equal(t, int64(26), result.Total())
	require.Equal(t, []int32{10, 10, 10}, tries.limits)

	result, err = expirysweep.New(&backlog{}, &backlog{}, &backlog{}, &backlog{err: failure},
		&backlog{}, time.Now, batchSize, time.Second, nil).Sweep(t.Context())
	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "transfer tries")
	require.Zero(t, result.Total())
}

// The self-test counts whose window ended are the sweep's fifth kind:
// drained in bounded batches like the others, independent of them, and
// counted in the total.
func TestTheSweepDropsExpiredCounts(t *testing.T) {
	t.Parallel()

	failure := errors.New("the database is away")
	counts := &backlog{due: 12}

	result, err := expirysweep.New(&backlog{due: 1}, &backlog{}, &backlog{}, &backlog{err: failure}, counts,
		time.Now, batchSize, time.Second, nil).Sweep(t.Context())

	require.ErrorIs(t, err, failure)
	require.Equal(t, expirysweep.Result{Transactions: 1, Vaults: 0, Versions: 0, Tries: 0, Counts: 12}, result)
	require.Equal(t, int64(13), result.Total())
	require.Equal(t, []int32{10, 10}, counts.limits)

	result, err = expirysweep.New(&backlog{}, &backlog{}, &backlog{}, &backlog{}, &backlog{err: failure},
		time.Now, batchSize, time.Second, nil).Sweep(t.Context())
	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "self-test counts")
	require.Zero(t, result.Total())
}

// The liveness window leaves room for one statement of each of the five
// kinds.
func TestTheLivenessWindowCoversFiveStatements(t *testing.T) {
	t.Parallel()

	require.Equal(t, time.Minute+5*time.Second+expirysweep.LivenessMargin,
		expirysweep.LivenessWindow(time.Minute, time.Second))
}

// stuck is a store whose first due row always fails: each statement retires
// the others up to its limit and reports the failure beside them.
type stuck struct {
	mu     sync.Mutex
	due    int64
	limits []int32
}

var errStuck = errors.New("one invitation cannot be handled")

func (s *stuck) ExpireSweep(_ context.Context, _ time.Time, limit int32) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.limits = append(s.limits, limit)

	retired := min(s.due, int64(limit)-1)
	s.due -= retired

	return retired, errStuck
}

// A row that keeps failing neither hides what its statements retired nor
// holds back the rows behind it: the drain goes on while a statement retires
// something, counts it, reports the failure, and ends on the statement that
// retired nothing.
func TestAFailingRowDoesNotHoldBackTheBacklogBehindIt(t *testing.T) {
	t.Parallel()

	versions := &stuck{due: 25}

	result, err := sweeper(&backlog{}, &backlog{}, versions).Sweep(t.Context())

	require.ErrorIs(t, err, errStuck)
	require.Equal(t, int64(25), result.Versions, "what the failing statements retired was not counted")
	require.Equal(t, int64(25), result.Total())
	require.Zero(t, versions.due, "the backlog behind the failing row was left for the next pass")
	require.Equal(t, []int32{10, 10, 10, 10}, versions.limits)
}
