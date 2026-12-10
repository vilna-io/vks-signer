package api_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/testutil/expositiontest"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

// the generated server already carries its own request instrument
// (ogen.server.request_count); WithMeterProvider is what turns that
// recording into a series a scrape can read rather than into the SDK's
// global no-op. This drives one real request through a server built with a
// real bridge into a real Prometheus registry -- the same construction
// bootstrap.StartMetrics and bootstrap.NewMeterProvider give a running
// process -- and reads the series back.
//
// It imports internal/bootstrap, which internal/transport/api may not in
// production code (transport -> app, domain, view): this file is excluded
// from that check (.go-arch-lint.yml excludeFiles, every _test.go), because
// what it proves is the composition, not a transport-layer capability.
func TestGeneratedServerRecordsIntoTheProvidedMeterProvider(t *testing.T) {
	t.Parallel()

	metrics, err := bootstrap.StartMetrics(0)
	require.NoError(t, err)
	t.Cleanup(metrics.Shutdown)

	meterProvider, err := bootstrap.NewMeterProvider(metrics.Registry(), "api")
	require.NoError(t, err)
	t.Cleanup(func() { bootstrap.ShutdownMeterProvider(t.Context(), meterProvider) })

	dependencies := &deps{identity: stubIdentity{metadata: testIdentity(t)}}

	handler, err := transportapi.NewHandler(
		apihandlers.New(dependencies.complete(t)),
		apimiddleware.RequestTimeout(
			testRequestTimeout,
		),
		apimiddleware.MaxInFlight(testMaxInFlight),
		tracenoop.NewTracerProvider(),
		meterProvider,
		apimiddleware.AllowedOrigins{"https://signer.example"},
	)
	require.NoError(t, err)

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)

	body := scrapeAddr(t, metrics.Addr())

	require.Contains(t, body, "ogen_server_request_count",
		"the generated server's request counter did not reach the provided registry:\n%s", body)
}

// scrapeAddr fetches addr's /metrics body over plain HTTP -- addr is a
// loopback address, which bootstrap.StartMetrics binds explicitly for port
// zero (bootstrap.metricsAddress) rather than leaving to the unspecified
// address and the platform convention that resolves it.
func scrapeAddr(t *testing.T, addr string) string {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/metrics", nil)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)

	defer func() { require.NoError(t, resp.Body.Close()) }()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return string(body)
}

// TestAPIExpositionShapeGolden pins what the API binary's metrics endpoint
// exposes after one request: the families StartMetrics registers plus the generated
// server's own and the admission instruments (testdata/exposition.golden). The pool
// collector is the signer binary's golden: the same code registers it in both
// processes. A rename is allowed only where it is deliberate, and then the golden is
// rewritten with UPDATE_GOLDEN=1 and the diff reviewed as those names alone.
func TestAPIExpositionShapeGolden(t *testing.T) {
	t.Parallel()

	metrics, err := bootstrap.StartMetrics(0)
	require.NoError(t, err)
	t.Cleanup(metrics.Shutdown)

	meterProvider, err := bootstrap.NewMeterProvider(metrics.Registry(), "api")
	require.NoError(t, err)
	t.Cleanup(func() { bootstrap.ShutdownMeterProvider(t.Context(), meterProvider) })

	dependencies := &deps{identity: stubIdentity{metadata: testIdentity(t)}}

	handler, err := transportapi.NewHandler(
		apihandlers.New(dependencies.complete(t)),
		apimiddleware.RequestTimeout(testRequestTimeout),
		apimiddleware.MaxInFlight(testMaxInFlight),
		tracenoop.NewTracerProvider(),
		meterProvider,
		apimiddleware.AllowedOrigins{"https://signer.example"},
	)
	require.NoError(t, err)

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	require.Equal(t, http.StatusOK, do(t, server, http.MethodGet, "/v1/status", "", "").status)

	expositiontest.Golden(t, "testdata/exposition.golden", expositiontest.Shape(t, scrapeAddr(t, metrics.Addr())))
}
