//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package signer

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// probeStatus reads one probe path and returns its HTTP status, or 0 when
// nothing answered.
func probeStatus(t *testing.T, running *runningSigner, path string) int {
	t.Helper()

	request, err := http.NewRequestWithContext(
		context.WithoutCancel(t.Context()), http.MethodGet, "http://"+running.probeAddress+path, nil)
	require.NoError(t, err)

	response, err := running.client.Do(request)
	if err != nil {
		return 0
	}

	_ = response.Body.Close()

	return response.StatusCode
}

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

	require.Equal(t, http.StatusServiceUnavailable, probeStatus(t, running, "/startupz"),
		"started was announced before the graph finished building")
	require.False(t, dog.Live(), "the watchdog was armed before the graph finished building")

	release()
	waitReady(t, running)

	require.Equal(t, http.StatusOK, probeStatus(t, running, "/startupz"))
	require.Equal(t, http.StatusOK, probeStatus(t, running, "/livez"))
	require.True(t, dog.Live(), "the watchdog is not armed once the process is ready")
	require.NoError(t, running.wait(t))
}
