package api_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/report"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

// capturedReports stands in for the error destination: every capture the hub
// makes lands here instead of on the network.
type capturedReports struct {
	mu     sync.Mutex
	events []*sentry.Event
}

func (*capturedReports) Configure(sentry.ClientOptions) {}
func (c *capturedReports) SendEvent(event *sentry.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.events = append(c.events, event)
}
func (*capturedReports) Flush(time.Duration) bool              { return true }
func (*capturedReports) FlushWithContext(context.Context) bool { return true }
func (*capturedReports) Close()                                {}
func (c *capturedReports) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.events)
}

// captureReports binds a client that records captures for the test's duration.
// Not for parallel tests: the hub is process-global.
func captureReports(t *testing.T) *capturedReports {
	t.Helper()

	reports := &capturedReports{}
	require.NoError(t, sentry.Init(sentry.ClientOptions{
		Dsn: "https://fixture@example.invalid/1", Transport: reports, DisableTelemetryBuffer: true,
	}))

	// The seam forwards to whatever reporter the process registered; here that is a
	// bridge to the capturing client, so a count of captures is a count of reports.
	report.Register(func(_ context.Context, err error, _ string) {
		sentry.CurrentHub().Clone().CaptureException(err)
	})

	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		report.Register(nil)
		client.Close()
		sentry.CurrentHub().BindClient(nil)
	})

	return reports
}

// captureAccessLog swaps the process logger for a buffer for the test. The
// access logger binds the logger it is built with, so this must run before the
// handler is built.
func captureAccessLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var out bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	return &out
}

// TestNewHandler_ChainOrder pins the chain NewHandler assembles, observed from
// outside: a panic below it is answered by the barrier, logged once by the
// logger with its final status and reported once; an over-limit request is
// answered by admission through the logger and counted; an oversize body and an
// expired budget map as the contract maps them. The rest of the chain is
// tested in httpchain.
//
//nolint:paralleltest // the logger and the error destination are process-global
func TestNewHandler_ChainOrder(t *testing.T) {
	t.Run("a panic is answered by the barrier, logged once with its status and reported once", func(t *testing.T) {
		out := captureAccessLog(t)
		reports := captureReports(t)
		server := newTestServer(t, &deps{identity: stubIdentity{panicWith: "chain order panic"}})

		got := do(t, server, http.MethodGet, "/v1/status", "", "")

		require.Equal(t, http.StatusInternalServerError, got.status)
		require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
		require.Equal(t, "no-store", got.header.Get("Cache-Control"), "no-store sits outside the barrier")
		require.Equal(t, 1, reports.count(), "a panic is reported once, by the barrier")

		var accessLines int

		for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
			if strings.Contains(line, `"status":500`) && strings.Contains(line, `"path":"/v1/status"`) {
				accessLines++

				require.Contains(t, line, `"level":"warn"`, "a 5xx access line is a record, never an error")
				require.Contains(t, line, `"message":"request completed"`, "a constant message groups the access lines")
			}
		}

		require.Equal(t, 1, accessLines, "the access logger sees the barrier's answer, once")
	})

	t.Run("an over-limit request is answered by admission through the logger and counted", func(t *testing.T) {
		out := captureAccessLog(t)
		reader := sdkmetric.NewManualReader()
		hold, entered := make(chan struct{}), make(chan struct{})

		var releaseOnce sync.Once

		release := func() { releaseOnce.Do(func() { close(hold) }) }

		defer release()

		dependencies := &deps{
			identity:    stubIdentity{metadata: testIdentity(t), hold: hold, entered: entered},
			maxInFlight: 1,
		}
		handler, err := transportapi.NewHandler(
			apihandlers.New(dependencies.complete(t)),
			apimiddleware.RequestTimeout(testRequestTimeout),
			apimiddleware.MaxInFlight(1),
			tracenoop.NewTracerProvider(),
			sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)),
			apimiddleware.AllowedOrigins{"https://signer.example"},
		)
		require.NoError(t, err)

		server := serve(t, handler)
		done := make(chan struct{})

		go func() {
			defer close(done)

			request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
			request.Header.Set("Authorization", "Bearer boundary-fixture")

			resp, doErr := server.Client().Do(request)
			if doErr == nil {
				_ = resp.Body.Close()
			}
		}()

		<-entered

		shed := do(t, server, http.MethodGet, "/v1/hub-pairing", "", "")

		release()
		<-done

		require.Equal(t, http.StatusServiceUnavailable, shed.status)
		require.Equal(t, "1", shed.header.Get("Retry-After"))
		require.Contains(t, shed.body, `"code":"request.overloaded"`)
		require.Contains(t, out.String(), `"path":"/v1/hub-pairing"`)

		var collected metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &collected))

		var shedCount int64

		for _, scope := range collected.ScopeMetrics {
			for _, metric := range scope.Metrics {
				if sum, ok := metric.Data.(metricdata.Sum[int64]); ok && metric.Name == "http.server.shed_requests" {
					for _, point := range sum.DataPoints {
						shedCount += point.Value
					}
				}
			}
		}

		require.Equal(t, int64(1), shedCount, "the refusal is counted on the shed instrument")
	})

	t.Run("an oversize body is answered with the contract's fixed 400", func(t *testing.T) {
		captureAccessLog(t)

		server := newTestServer(t, &deps{})
		body := `{"name":"` + strings.Repeat("x", int(apimiddleware.MaxRequestBodyBytes)) + `"}`

		got := do(t, server, http.MethodPut, "/v1/settings", "application/json", body)

		require.Equal(t, http.StatusBadRequest, got.status)
		require.Contains(t, got.body, `"code":"request.invalid"`)
	})
}

// TestAnUnclassifiedFailureIsReportedOnce is the resolver's rule: an error
// nothing classified is answered as the service's own defect and reported once,
// while a catalog sentinel and a request that ended on its own terms are not.
//
//nolint:paralleltest // the error destination is process-global
func TestAnUnclassifiedFailureIsReportedOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		reports int
	}{
		{"an unclassified failure", werr.Wrap(errors.New("secret internal detail")), 500, 1},
		{"a catalog sentinel", werr.Wrap(errorz.SignerNameInvalid), 400, 0},
		{"a request that ended on its own terms", werr.Wrap(context.Canceled), 503, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureAccessLog(t)

			reports := captureReports(t)
			server := newTestServer(t, &deps{settings: &stubSettings{err: tc.err, writeErr: tc.err}})

			var got response
			if tc.status == 400 {
				got = do(t, server, http.MethodPut, "/v1/settings", "application/json", `{"name":"x"}`)
			} else {
				got = do(t, server, http.MethodGet, "/v1/settings", "", "")
			}

			require.Equal(t, tc.status, got.status, got.body)
			require.NotContains(t, got.body, "secret internal detail")
			require.Equal(t, tc.reports, reports.count())
		})
	}
}
