//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package api

import (
	"context"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/probetest"
)

// A refusal in the graph is one of the boot's refusals, so started is announced
// only once the graph is built: while the build is held, the startup probe is
// still red and nothing is ready.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestAPIAnnouncesStartedOnlyAfterTheGraphIsBuilt(t *testing.T) {
	database := newTestDatabase(t)
	dataDir := t.TempDir()
	seedIdentity(t, database, dataDir)
	configureAPI(t, dataDir, database.roleDSN(t))

	entered, release := holdGraph(t)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	running := &runningAPI{
		token: "", apiAddress: "", probeAddress: "", custodian: nil, attempt: nil, client: newTestClient(),
		cancel: cancel, done: done, once: sync.Once{}, result: nil,
	}

	go func() {
		done <- runProcess(ctx, observers{listening: nil, custody: nil, pairing: nil})
	}()

	t.Cleanup(func() { _ = running.wait(t) })

	// Registered after the wait, so it runs first: a failed assertion below must
	// not leave the process blocked in the held graph.
	t.Cleanup(release)

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("the API process failed before it built its graph: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the API process never reached its graph")
	}

	running.probeAddress = probeAddress(t)

	require.Equal(t, http.StatusServiceUnavailable, running.get(t, running.probeURL("/startupz")).status,
		"started was announced before the graph finished building")
	require.Equal(t, http.StatusServiceUnavailable, running.get(t, running.probeURL("/readyz")).status)

	release()
	waitReady(t, running)

	require.Equal(t, http.StatusOK, running.get(t, running.probeURL("/startupz")).status)
	require.NoError(t, running.wait(t))
}

// TestShutdownOrder pins the order a stop takes: the instance's readiness is
// withdrawn while the business listener still accepts, and the listener is gone
// by the time the probe server is. Each sample asks the probe first and the
// listener second, so an earlier-closing resource answering after a
// later-closing one refused is a violation no sampling gap can fake.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestShutdownOrder(t *testing.T) {
	database := newTestDatabase(t)
	dataDir := t.TempDir()
	seedIdentity(t, database, dataDir)

	running := startAPI(t, dataDir, database.roleDSN(t))

	running.cancel()

	withdrawnWhileAccepting, probeGoneWhileAccepting := false, false

	for stopped := false; !stopped; {
		select {
		case err := <-running.done:
			running.done <- err

			stopped = true
		case <-time.After(5 * time.Millisecond):
			ready := probetest.Status(t.Context(), running.client, running.probeAddress, "/readyz")
			accepting := probetest.Accepts(t.Context(), running.apiAddress)

			withdrawnWhileAccepting = withdrawnWhileAccepting || (ready == http.StatusServiceUnavailable && accepting)
			probeGoneWhileAccepting = probeGoneWhileAccepting || (ready == 0 && accepting)
		}
	}

	require.NoError(t, running.wait(t))
	require.True(t, withdrawnWhileAccepting,
		"readiness was never seen withdrawn while the business listener still accepted")
	require.False(t, probeGoneWhileAccepting, "the probe server closed before the business listener did")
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
	database := newTestDatabase(t)
	dataDir := t.TempDir()
	seedIdentity(t, database, dataDir)
	configureAPI(t, dataDir, database.roleDSN(t))

	derived := watchSignalContext(t)
	entered, release := holdGraph(t)
	done := make(chan error, 1)

	go func() { done <- Run(t.Context()) }()

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("the API process failed before it built its graph: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the API process never reached its graph")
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
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not stop")
	}
}
