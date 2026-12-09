//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package signer

import (
	"context"
	"net/http"
	"syscall"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/probetest"
)

// A refusal in the graph is one of the boot's refusals, so started is announced
// only once the graph is built, and the watchdog's silence windows start only
// after that: while the build is held, the startup probe is red and the
// watchdog is not armed.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestTheSignerAnnouncesStartedAndArmsOnlyAfterTheGraphIsBuilt(t *testing.T) {
	database := pgtest.New(t, migrationsPath)
	entered, release := holdGraph(t)

	running := launchSigner(t, freshDataDir(t), roleDSN(t, database.DSN))

	// Registered after launchSigner's own wait, so it runs first: a failed
	// assertion below must not leave the process blocked in the held graph.
	t.Cleanup(release)

	select {
	case <-entered:
	case err := <-running.done:
		running.done <- err
		t.Fatalf("the signer process failed before it built its graph: %v", err)
	case <-time.After(processPatience):
		t.Fatal("the signer process never reached its graph")
	}

	dog := <-running.watchdogs
	probe := func(path string) int {
		return probetest.Status(t.Context(), running.client, running.probeAddress, path)
	}

	require.Equal(t, http.StatusServiceUnavailable, probe("/startupz"),
		"started was announced before the graph finished building")
	require.False(t, dog.Live(), "the watchdog was armed before the graph finished building")

	release()
	waitReady(t, running)

	require.Equal(t, http.StatusOK, probe("/startupz"))
	require.Equal(t, http.StatusOK, probe("/livez"))
	require.True(t, dog.Live(), "the watchdog is not armed once the process is ready")
	require.NoError(t, running.wait(t))
}

// TestShutdownOrder pins the order a stop takes: readiness is withdrawn while the
// probe server still answers, and the probe server is the last thing to go. Each
// sample asks /readyz, so a refusal seen before any 503 would be a probe server
// that closed ahead of the withdrawal, which no sampling gap can fake.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestShutdownOrder(t *testing.T) {
	database := pgtest.New(t, migrationsPath)
	running := startSigner(t, freshDataDir(t), roleDSN(t, database.DSN))

	running.cancel()

	withdrawn, goneBeforeWithdrawn := false, false

	for stopped := false; !stopped; {
		select {
		case err := <-running.done:
			running.done <- err

			stopped = true
		case <-time.After(2 * time.Millisecond):
			status := probetest.Status(t.Context(), running.client, running.probeAddress, "/readyz")

			withdrawn = withdrawn || status == http.StatusServiceUnavailable
			goneBeforeWithdrawn = goneBeforeWithdrawn || (status == 0 && !withdrawn)
		}
	}

	require.NoError(t, running.wait(t))
	require.True(t, withdrawn, "readiness was never seen withdrawn while the probe server still answered")
	require.False(t, goneBeforeWithdrawn, "the probe server closed before readiness was withdrawn")
}

// TestSignalDuringTheBootIsAFailedBoot pins what a signal does before anything is
// serving: the boot fails with the cancellation, started is never announced, and
// the process does not die on Go's default action with its defers unrun. The
// signal is real and lands while the graph is being built, after Run installed
// its handler. Not parallel: it signals the whole process, and Run owns process
// singletons.
//
//nolint:paralleltest // delivers a real signal to the test process
func TestSignalDuringTheBootIsAFailedBoot(t *testing.T) {
	database := pgtest.New(t, migrationsPath)
	configureSigner(t, freshDataDir(t), roleDSN(t, database.DSN))

	derived := watchSignalContext(t)
	entered, release := holdGraph(t)
	done := make(chan error, 1)

	go func() { done <- Run(t.Context()) }()

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("the signer process failed before it built its graph: %v", err)
	case <-time.After(processPatience):
		t.Fatal("the signer process never reached its graph")
	}

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))

	// The cancellation runs on the signal package's own goroutine, so wait for the
	// context Run derived to be done before letting the boot continue.
	select {
	case <-(<-derived).Done():
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM did not end the signal context")
	}

	release()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)

		_, signalOnly := taskgroup.SignalOnly(err)
		require.False(t, signalOnly, "an interrupted boot is a failure, not an operator's stop")
	case <-time.After(processPatience):
		t.Fatal("Run did not stop")
	}
}
