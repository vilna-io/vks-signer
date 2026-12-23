package expirysweep

import (
	"context"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/report"
	workersexpirysweep "github.com/vilna-io/vks-signer/internal/workers/expirysweep"
)

// Sweeper is the unit of work one pass runs.
type Sweeper interface {
	Sweep(ctx context.Context) (workersexpirysweep.Result, error)
}

// Loop sweeps once at start and then once per interval, until its context ends.
type Loop struct {
	sweeper  Sweeper
	interval time.Duration
}

// NewLoop builds the loop. The first pass runs as soon as the task starts, so
// a window that closed while the process was down is retired at boot instead of
// one interval later.
func NewLoop(sweeper Sweeper, interval time.Duration) *Loop {
	return &Loop{sweeper: sweeper, interval: interval}
}

// Task is the loop as a member of the process's task group. It returns only
// when its context ends: a task group stops at the first task to return, so a
// failed pass must never end it.
func (l *Loop) Task() taskgroup.Task { return taskgroup.NewTask(l.run) }

func (l *Loop) run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}

		l.pass(ctx)

		timer.Reset(l.interval)
	}
}

// pass runs one sweep and says what it did. A pass that retired nothing is
// silent: it is the ordinary case on every tick.
func (l *Loop) pass(ctx context.Context) {
	result, err := l.sweeper.Sweep(ctx)

	if result.Total() > 0 {
		log.Info().
			Int64("transactions", result.Transactions).
			Int64("vaults", result.Vaults).
			Int64("versions", result.Versions).
			Msg("expired undecided work whose window closed")
	}

	if err == nil {
		return
	}

	// The process stopping mid-statement is the ordinary end of the loop.
	if ctx.Err() != nil {
		log.Debug().Err(err).Msg("expiry sweep interrupted by shutdown")

		return
	}

	report.Error(ctx, err, "expiry sweep failed, retrying at the next interval")
}
