package bootstrap_test

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
)

// The signal context ends on a termination signal, so a signal that arrives while
// the boot is still dialling cancels the boot instead of killing the process.
// Not parallel: the signal goes to the whole process.
//
//nolint:paralleltest // delivers a real signal to the test process
func TestNotifyContextEndsOnTerminationSignal(t *testing.T) {
	ctx, stop := bootstrap.NotifyContext(t.Context())
	defer stop()

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))

	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM did not end the context")
	}
}

// A group handed the signal context itself returns the signal's cause as its
// result, and the operator's stop becomes a failure the funnel exits 1 on. The
// group is run on a context that ends with a bare cancellation instead, and the
// clean result is what the group's tasks return.
func TestRunTasksReturnsACleanStopWhateverCancelledTheContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(t.Context())

	tasks := taskgroup.New()
	tasks.AddFunc(func(taskCtx context.Context) error {
		<-taskCtx.Done()

		return nil
	})

	cancel(errors.New("a cause naming the signal"))

	require.NoError(t, bootstrap.RunTasks(ctx, tasks))
}
