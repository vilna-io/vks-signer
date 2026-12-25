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
// between two passes plus the five statements one pass runs at the least,
// one per kind, each bounded by timeout, plus the margin. Every statement
// proves progress when it returns, so a pass that drains a large backlog never
// goes silent.
func LivenessWindow(interval, timeout time.Duration) time.Duration {
	return interval + 5*timeout + LivenessMargin
}

// Store is one kind of row the sweep retires. ExpireSweep retires up to limit
// of the rows whose window ended at or before now, the longest overdue first,
// and reports how many it retired.
//
//nolint:iface // Store and the five kinds below share one shape on purpose, see below.
type Store interface {
	ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error)
}

// TransactionStore, VaultStore, VersionStore, TryStore and CountStore are the
// five kinds the sweep retires: transaction intents, invitations to a vault's
// first version, invitations to its later versions, which the node rejects on
// its own at their deadline within its budget and otherwise marks expired,
// the transfer tries whose manifest window ended, which it deletes with what
// hangs off them, and the counts of the self-tests of transfer tries whose
// window ended, which outlive the tries they counted. They are ports of one
// shape so the composition root binds each to the port of its own kind.
//
//nolint:iface // wire keys providers by type, so the kinds need names of their own.
type (
	TransactionStore interface{ Store }
	VaultStore       interface{ Store }
	VersionStore     interface{ Store }
	TryStore         interface{ Store }
	CountStore       interface{ Store }
)

// Result is what one sweep retired.
type Result struct {
	Transactions int64
	Vaults       int64
	Versions     int64
	Tries        int64
	Counts       int64
}

// Total is every row the sweep retired.
func (r Result) Total() int64 {
	return r.Transactions + r.Vaults + r.Versions + r.Tries + r.Counts
}

// Sweeper retires due transactions, vault invitations, transfer tries and
// the counts of their self-tests.
type Sweeper struct {
	transactions TransactionStore
	vaults       VaultStore
	versions     VersionStore
	tries        TryStore
	counts       CountStore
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
	versions VersionStore,
	tries TryStore,
	counts CountStore,
	now func() time.Time,
	batchSize int32,
	timeout time.Duration,
	track *watchdog.Track,
) *Sweeper {
	return &Sweeper{
		transactions: transactions,
		vaults:       vaults,
		versions:     versions,
		tries:        tries,
		counts:       counts,
		now:          now,
		batchSize:    batchSize,
		timeout:      timeout,
		track:        track,
	}
}

// Sweep retires every due row of each kind, one bounded batch at a time, until
// a batch comes back short or ctx ends. The result carries what was retired
// even when an error ends the sweep early.
//
// The kinds are independent: a failure on one does not stop the others, and
// the first failure is the one returned.
func (s *Sweeper) Sweep(ctx context.Context) (Result, error) {
	var result Result

	transactions, txErr := s.drain(ctx, s.transactions)
	result.Transactions = transactions

	vaults, vaultErr := s.drain(ctx, s.vaults)
	result.Vaults = vaults

	versions, versionErr := s.drain(ctx, s.versions)
	result.Versions = versions

	tries, tryErr := s.drain(ctx, s.tries)
	result.Tries = tries

	counts, countErr := s.drain(ctx, s.counts)
	result.Counts = counts

	if txErr != nil {
		return result, werr.Wrapf(txErr, "expiring transaction intents")
	}

	if vaultErr != nil {
		return result, werr.Wrapf(vaultErr, "expiring vault invitations")
	}

	if versionErr != nil {
		return result, werr.Wrapf(versionErr, "rejecting or expiring the invitations to later vault versions")
	}

	if tryErr != nil {
		return result, werr.Wrapf(tryErr, "dropping the transfer tries whose window ended")
	}

	if countErr != nil {
		return result, werr.Wrapf(countErr, "dropping the self-test counts whose window ended")
	}

	return result, nil
}

// drain repeats one statement against store while it keeps coming back full,
// or while a statement that failed still retired something: one row that
// keeps failing must not hold back the rows behind it until the next pass. A
// statement that failed and retired nothing ends the drain, so a failure
// never spins. The count includes what failed statements retired; the first
// failure is the one returned.
func (s *Sweeper) drain(ctx context.Context, store Store) (int64, error) {
	var (
		total int64
		first error
	)

	for ctx.Err() == nil {
		retired, err := s.batch(ctx, store)
		total += retired

		if err != nil && first == nil {
			first = err
		}

		switch {
		case err != nil && retired == 0:
			return total, first
		case err == nil && retired < int64(s.batchSize):
			return total, first
		}
	}

	if first != nil {
		return total, first
	}

	return total, werr.Wrap(ctx.Err())
}

// batch runs one statement and returns what it retired, also when it failed.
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
		return retired, werr.Wrap(err)
	}

	return retired, nil
}
