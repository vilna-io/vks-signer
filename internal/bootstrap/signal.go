package bootstrap

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/gokern/taskgroup"
	"github.com/gokern/werr/v2"
)

// NotifyContext derives the context an entrypoint's boot and run share: it ends
// when the process is sent an interrupt or a termination signal.
// Run derives it right
// after the panic-recovery defer, before anything that dials, and defers the
// returned stop.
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
// cancellation, and returns the group's result.
//
// The group must not be handed NotifyContext's context directly.
// signal.NotifyContext cancels with a cause that names the signal, and a task
// group returns a cause that is not a bare context.Canceled as the run's result:
// an operator's stop would come back as a failure the funnel exits 1 on. The
// signal still reaches the funnel as it always has, as the signal task's own
// result.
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

	return werr.Wrap(tasks.Run(groupCtx))
}
