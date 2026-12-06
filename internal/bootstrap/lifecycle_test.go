//nolint:testpackage // reportShutdown is the decision core behind os.Exit.
package bootstrap

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/panics"
	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(closeReporter), testinfra.Teardown(pgtest.Stop))
}

func TestRecoverIntoReturnsAPanicAsAnError(t *testing.T) {
	t.Parallel()

	err := recoveredPanic()

	require.Error(t, err)
	require.True(t, panics.Is(err))
}

//nolint:nonamedreturns // RecoverInto must write the recovered panic into the named result.
func recoveredPanic() (err error) {
	defer RecoverInto(&err)

	panic("boom")
}

//nolint:paralleltest // mutates process-global signal and reporter state.
func TestReportShutdown(t *testing.T) {
	//nolint:paralleltest // reportShutdown flushes the process-global reporter.
	t.Run("a clean finish is not a failure", func(t *testing.T) {
		require.False(t, reportShutdown(nil))
	})

	//nolint:paralleltest // reportShutdown reports through process-global state.
	t.Run("a real error demands a non-zero exit", func(t *testing.T) {
		require.True(t, reportShutdown(errors.New("listener exploded")))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("an operator signal is not a failure", func(t *testing.T) {
		require.False(t, reportShutdown(runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			return nil
		})))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("a panic during shutdown outranks the signal", func(t *testing.T) {
		err := runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			panic("boom during shutdown")
		})

		require.True(t, panics.Is(err))
		require.True(t, reportShutdown(err))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("a cleanup failure during shutdown outranks the signal", func(t *testing.T) {
		err := runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			return nil
		}, func(error) error { return errors.New("cleanup failed") })

		require.False(t, panics.Is(err))
		require.True(t, reportShutdown(err))
	})
}

func runUntilSignal(t *testing.T, task taskgroup.ExecuteFunc, defers ...taskgroup.DeferFunc) error {
	t.Helper()

	armed := make(chan os.Signal, 1)
	signal.Notify(armed, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(armed) })

	tasks := taskgroup.New()
	tasks.Add(taskgroup.SignalTask(syscall.SIGTERM))
	tasks.AddFunc(task)

	for _, fn := range defers {
		tasks.Defer(fn)
	}

	stopped := make(chan error, 1)
	go func() { stopped <- tasks.Run(t.Context()) }()

	for {
		require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))

		select {
		case err := <-stopped:

			return err
		case <-time.After(signalRetry):
		}
	}
}

const signalRetry = 20 * time.Millisecond

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter() error {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return nil
}
