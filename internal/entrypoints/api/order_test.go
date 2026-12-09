//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package api

import (
	"context"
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
	configureAPI(t, dataDir, database.roleDSN(t, apiLogin))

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
