package bootstrap

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gokern/taskgroup"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
)

// NotifyContext derives the context an entrypoint's boot and run share: it ends
// when the process is sent an interrupt or a termination signal. Run derives it
// right after the panic-recovery defer, before anything that dials, and defers
// the returned stop.
//
// It has to be this early because a signal that arrives before anything has
// installed a handler gets Go's default action: the process dies on the spot,
// with no report, no exit code the funnel chose and none of the defers run — the
// pool is not closed, the lease not released, the tracer not flushed. With the
// handler installed the same signal cancels the steps that take a context, the
// boot fails with that cancellation, and the funnel reports it as the failed
// boot it is. After the boot the same cancellation is the operator's stop.
//
// The context also ends the steps that take none. Run checks it once more
// before marking the process started, so a signal that landed during a step with
// no context to cancel — a broker connect, a file read — still fails the boot
// instead of starting a process already told to stop.
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// RunTasks runs the task group on a context that ends when ctx does, with a bare
// cancellation, and returns every failure of the run. What stopped it is logged
// here and is not part of the result: an operator's stop returns nil, and the
// exit funnel decides the exit code by whether anything was returned.
//
// The stop has two witnesses and the group sees whichever comes first: the
// signal task's own result, which names the signal, or the end of ctx, whose
// cause describes it. One line is written for either, so the stop is never
// unlogged and never logged twice.
//
// The group must not be handed NotifyContext's context directly.
// signal.NotifyContext cancels with a cause that names the signal, and a task
// group returns a cause that is not a bare context.Canceled as the run's result:
// an operator's stop would come back as a failure the funnel exits 1 on.
func RunTasks(ctx context.Context, tasks *taskgroup.TaskGroup) error {
	groupCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()

	stopped := make(chan struct{})
	defer close(stopped)

	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-stopped:
		}
	}()

	sig, err := tasks.RunWithSignal(groupCtx)

	logStop(ctx, sig)

	return werr.Wrap(err)
}

// logStop writes the one line that says what began the stop: the signal the
// group's signal task reported, or else the cause the run context ended with. A
// run that ended on a task's own failure with ctx still live writes none; if
// ctx ends while such a failing shutdown is in progress, a cause line is written
// too. The message is fixed and the varying part is a field; it claims no
// outcome, because the stop can still be a failed shutdown, and the funnel's
// line says which.
func logStop(ctx context.Context, sig os.Signal) {
	switch {
	case sig != nil:
		log.Info().Str("signal", sig.String()).Msg("process stop requested")
	case ctx.Err() != nil:
		log.Info().Str("cause", context.Cause(ctx).Error()).Msg("process stop requested")
	default:
	}
}
