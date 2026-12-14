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

func sweeper(transactions, vaults *backlog) *expirysweep.Sweeper {
	return expirysweep.New(transactions, vaults, time.Now, batchSize, time.Second, nil)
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
