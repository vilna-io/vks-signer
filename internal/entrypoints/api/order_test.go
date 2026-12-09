//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package api

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
			ready := probeStatus(t, running.client, running.probeURL("/readyz"))
			accepting := accepts(running.apiAddress)

			withdrawnWhileAccepting = withdrawnWhileAccepting || (ready == http.StatusServiceUnavailable && accepting)
			probeGoneWhileAccepting = probeGoneWhileAccepting || (ready == 0 && accepting)
		}
	}

	require.NoError(t, running.wait(t))
	require.True(t, withdrawnWhileAccepting,
		"readiness was never seen withdrawn while the business listener still accepted")
	require.False(t, probeGoneWhileAccepting, "the probe server closed before the business listener did")
}

// probeStatus reads one URL and returns its HTTP status, or 0 when nothing answered.
func probeStatus(t *testing.T, client *http.Client, target string) int {
	t.Helper()

	request, err := http.NewRequestWithContext(context.WithoutCancel(t.Context()), http.MethodGet, target, nil)
	require.NoError(t, err)

	response, err := client.Do(request)
	if err != nil {
		return 0
	}

	_ = response.Body.Close()

	return response.StatusCode
}

// accepts reports whether a TCP connection to address is accepted.
func accepts(address string) bool {
	dialer := net.Dialer{Timeout: time.Second}

	conn, err := dialer.DialContext(context.Background(), "tcp", address)
	if err != nil {
		return false
	}

	_ = conn.Close()

	return true
}
