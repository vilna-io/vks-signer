package expirysweep

import (
	"context"
	"time"

	"github.com/gokern/watchdog"
	"github.com/gokern/werr/v2"
)

// LivenessMargin allows scheduler, GC and load jitter around the sweep cadence.
const LivenessMargin = 30 * time.Second

// LivenessWindow is the longest legitimate silence of a sweep loop: the pause
// between two passes plus the two statements one pass runs at the least, each
// bounded by timeout, plus the margin. Every statement proves progress when it
// returns, so a pass that drains a large backlog never goes silent.
func LivenessWindow(interval, timeout time.Duration) time.Duration {
	return interval + 2*timeout + LivenessMargin
}

// Store is one kind of row the sweep retires. ExpireSweep retires up to limit
// of the rows whose window ended at or before now, the longest overdue first,
// and reports how many it retired.
//
//nolint:iface // Store, TransactionStore and VaultStore share one shape on purpose, see below.
type Store interface {
	ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error)
}

// TransactionStore and VaultStore are the two kinds the sweep retires. They are
// two ports of one shape so the composition root binds each repository to the
// port of its own kind.
//
//nolint:iface // wire keys providers by type, so the two kinds need two names.
type (
	TransactionStore interface{ Store }
	VaultStore       interface{ Store }
)

// Result is what one sweep retired.
type Result struct {
	Transactions int64
	Vaults       int64
}

// Total is every row the sweep retired.
func (r Result) Total() int64 { return r.Transactions + r.Vaults }

// Sweeper retires due transactions and vault invitations.
type Sweeper struct {
	transactions TransactionStore
	vaults       VaultStore
	now          func() time.Time
	batchSize    int32
	timeout      time.Duration
	track        *watchdog.Track
}

// New builds a Sweeper. batchSize bounds the rows of one statement and timeout
// bounds one statement; now is read before every statement, so a long sweep
// retires what became due while it ran. Every statement runs as one unit of
// track, which proves the loop driving the sweeper is still turning. Nil is
// valid and means no track is wired.
func New(
	transactions TransactionStore,
	vaults VaultStore,
	now func() time.Time,
	batchSize int32,
	timeout time.Duration,
	track *watchdog.Track,
) *Sweeper {
	return &Sweeper{
		transactions: transactions,
		vaults:       vaults,
		now:          now,
		batchSize:    batchSize,
		timeout:      timeout,
		track:        track,
	}
}

// Sweep retires every due row of both kinds, one bounded batch at a time, until
// a batch comes back short or ctx ends. The result carries what was retired
// even when an error ends the sweep early.
//
// The two kinds are independent: a failure on transactions does not stop the
// vaults, and the first failure is the one returned.
func (s *Sweeper) Sweep(ctx context.Context) (Result, error) {
	var result Result

	transactions, txErr := s.drain(ctx, s.transactions)
	result.Transactions = transactions

	vaults, vaultErr := s.drain(ctx, s.vaults)
	result.Vaults = vaults

	if txErr != nil {
		return result, werr.Wrapf(txErr, "expiring transaction intents")
	}

	if vaultErr != nil {
		return result, werr.Wrapf(vaultErr, "expiring vault invitations")
	}

	return result, nil
}

// drain repeats one statement against store while it keeps coming back full.
func (s *Sweeper) drain(ctx context.Context, store Store) (int64, error) {
	var total int64

	for ctx.Err() == nil {
		retired, err := s.batch(ctx, store)
		total += retired

		if err != nil {
			return total, err
		}

		if retired < int64(s.batchSize) {
			return total, nil
		}
	}

	return total, werr.Wrap(ctx.Err())
}

func (s *Sweeper) batch(ctx context.Context, store Store) (int64, error) {
	var (
		retired int64
		err     error
	)

	run := func() {
		statement, cancel := context.WithTimeout(ctx, s.timeout)
		defer cancel()

		retired, err = store.ExpireSweep(statement, s.now(), s.batchSize)
	}

	if s.track != nil {
		s.track.Do(run)
	} else {
		run()
	}

	if err != nil {
		return 0, werr.Wrap(err)
	}

	return retired, nil
}
