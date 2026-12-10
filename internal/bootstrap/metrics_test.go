//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/gokern/watchdog"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/testutil/expositiontest"
)

// metricsShutdownBoundForTest is the bound Shutdown's own close is proved
// against: generous against metricsShutdownTimeout so a slow CI runner does
// not flake, tight enough that a listener that never closes still fails the
// test rather than hanging it.
const metricsShutdownBoundForTest = 2 * time.Second

// a scrape of the metrics surface this process starts serves the
// ecosystem floor StartMetrics registers -- the Go runtime collector's own
// series and this build's identity gauge -- proving the registry, the mux
// and the listener are wired together rather than merely constructed.
func TestStartMetricsServesBuildInfoAndGoGoroutines(t *testing.T) {
	t.Parallel()

	metrics, err := StartMetrics(0)
	require.NoError(t, err)

	t.Cleanup(metrics.Shutdown)

	body := scrapeMetrics(t, metrics.Addr())

	require.Contains(t, body, "go_goroutines")
	require.Contains(t, body, "build_info")

	// Check identity labels, not just the metric name in the HELP text.
	info := appinfo.Current()
	require.Contains(t, body, fmt.Sprintf("version=%q", info.Version))
	require.Contains(t, body, fmt.Sprintf("commit=%q", info.Commit))
	require.Contains(t, body, fmt.Sprintf("build_time=%q", info.BuildTime))
}

// Shutdown must close the metrics listener within its bounded drain window.
func TestMetricsShutdownClosesTheListenerWithinBound(t *testing.T) {
	t.Parallel()

	metrics, err := StartMetrics(0)
	require.NoError(t, err)

	done := make(chan struct{})

	go func() {
		metrics.Shutdown()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(metricsShutdownBoundForTest):
		t.Fatal("metrics shutdown did not return within the bound")
	}

	resp, err := getMetrics(t, metrics.Addr())
	if resp != nil {
		require.NoError(t, resp.Body.Close())
	}

	require.Error(t, err, "the listener must refuse a connection after shutdown")
}

// RegisterWatchdog publishes the same tracks a liveness probe reduces to one
// bit, as a per-track series a scrape can read back.
func TestRegisterWatchdogExposesTrackSeries(t *testing.T) {
	t.Parallel()

	metrics, err := StartMetrics(0)
	require.NoError(t, err)

	t.Cleanup(metrics.Shutdown)

	dog := watchdog.New()
	dog.Track("supervisor_loop", watchdog.NoStuckUnit(time.Minute))
	dog.Arm()

	require.NoError(t, RegisterWatchdog(metrics.Registry(), dog))

	body := scrapeMetrics(t, metrics.Addr())

	require.Contains(t, body, `watchdog_track_fresh{track="supervisor_loop"}`)
}

func scrapeMetrics(t *testing.T, addr string) string {
	t.Helper()

	resp, err := getMetrics(t, addr)
	require.NoError(t, err)

	defer func() { require.NoError(t, resp.Body.Close()) }()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return string(raw)
}

// getMetrics issues one GET against addr's /metrics path, carrying the
// test's own context rather than the context-less http.Get.
func getMetrics(t *testing.T, addr string) (*http.Response, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/metrics", nil)
	require.NoError(t, err)

	return http.DefaultClient.Do(req)
}

// TestSignerExpositionShapeGolden pins what the signer binary's metrics endpoint
// exposes: every family's name, type and label names (testdata/exposition.golden),
// for the floor StartMetrics registers, the connection pool collector and the
// watchdog tracks. A metric rename is allowed only where it is deliberate, and then
// the golden is rewritten with UPDATE_GOLDEN=1 and the diff reviewed as those names
// alone. The pool is never connected: the collector reads its counters, not a
// connection.
func TestSignerExpositionShapeGolden(t *testing.T) {
	t.Parallel()

	metrics, err := StartMetrics(0)
	require.NoError(t, err)

	t.Cleanup(metrics.Shutdown)

	pool, err := pgxpool.New(t.Context(), "postgres://exposition:exposition@127.0.0.1:1/exposition")
	require.NoError(t, err)

	t.Cleanup(pool.Close)

	metrics.Registry().MustRegister(newPoolCollector(pool))

	dog := watchdog.New()
	dog.Track("supervisor_loop", watchdog.NoStuckUnit(time.Minute))
	dog.Arm()

	require.NoError(t, RegisterWatchdog(metrics.Registry(), dog))

	expositiontest.Golden(t, "testdata/exposition.golden", expositiontest.Shape(t, scrapeMetrics(t, metrics.Addr())))
}
