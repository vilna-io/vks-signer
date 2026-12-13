//nolint:testpackage // telemetryResource is unexported, like the rest of this package's white-box tests.
package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gokern/secret"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	metricapi "go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/config"
)

func TestTelemetryResource(t *testing.T) {
	t.Parallel()

	t.Run("names the binary, the service it belongs to, and the build", func(t *testing.T) {
		t.Parallel()

		res, err := telemetryResource("signer")
		require.NoError(t, err)

		attrs := attribute.NewSet(res.Attributes()...)

		name, ok := attrs.Value(semconv.ServiceNameKey)
		require.True(t, ok)
		require.Equal(
			t,
			"signer",
			name.AsString(),
			"the binary, not the service: a trace's hops are told apart by this",
		)

		namespace, ok := attrs.Value(semconv.ServiceNamespaceKey)
		require.True(t, ok)
		require.Equal(t, appinfo.Name, namespace.AsString())

		version, ok := attrs.Value(semconv.ServiceVersionKey)
		require.True(t, ok)
		require.Equal(t, appinfo.Version, version.AsString())
	})

	// resource.Merge refuses two different non-empty schema URLs and hands back a
	// resource with none. Bump the SDK without bumping this package's semconv
	// import and this is the assertion that says so.
	t.Run("carries the schema URL of the SDK's own conventions", func(t *testing.T) {
		t.Parallel()

		res, err := telemetryResource("signer")

		require.NoError(t, err)
		require.Equal(t, semconv.SchemaURL, res.SchemaURL())
	})
}

// ConfigureTracing installs the process-wide propagator and TracerProvider, so
// this test mutates shared global state and does not run in parallel.
func TestConfigureTracingProducesAndPropagatesWithNoCollector(t *testing.T) {
	// The SDK reads OTEL_TRACES_SAMPLER itself: pin the unset default so an
	// ambient always_off cannot fail the sampled assertion.
	t.Setenv("OTEL_TRACES_SAMPLER", "parentbased_always_on")

	provider, err := ConfigureTracing(t.Context(), config.TracingConfig{Endpoint: ""}, "signer")
	require.NoError(t, err)

	t.Cleanup(func() { ShutdownTracing(context.WithoutCancel(t.Context()), provider) })

	ctx, span := provider.Tracer("telemetry_test").Start(t.Context(), "probe")
	defer span.End()

	require.True(t, span.SpanContext().IsValid(), "no exporter is not the same as no tracing")
	require.True(t, span.SpanContext().IsSampled())

	carrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)

	require.Contains(t, carrier, "traceparent")
}

// The boot line says which of the two the process is, so an empty destination is
// a fact an operator reads: with no endpoint nothing is exported and no exporter
// is built.
//
//nolint:paralleltest // replaces the global logger and the process-wide tracer provider.
func TestConfigureTracingSaysWhetherItExports(t *testing.T) {
	var logs bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(zerolog.SyncWriter(&logs))

	t.Cleanup(func() { log.Logger = previous })

	provider, err := ConfigureTracing(t.Context(), config.TracingConfig{Endpoint: ""}, "signer")
	require.NoError(t, err)

	ShutdownTracing(t.Context(), provider)
	require.Contains(t, logs.String(), `"message":"trace export disabled"`)
}

// A credential someone mistypes in OTEL_EXPORTER_OTLP_HEADERS must not reach the
// log of the process that failed to read it. The exporter's parser reports the
// entry it could not parse through the SDK's global sinks, which ConfigureTracing
// routes by category before the exporter is built.
func TestConfigureTracingWritesNoHeaderValueToTheLog(t *testing.T) {
	const sentinel = "SENTINEL-4f9c1d7a"

	// reported is the SDK's own message for the shape: its appearance in the log is
	// what proves the diagnostics reached the sink under test, so that a missing
	// sentinel is not the absence of any line at all.
	shapes := map[string]struct{ headers, reported string }{
		"valid":          {"Authorization=Bearer " + sentinel, ""},
		"malformed":      {"Authorization:" + sentinel, "parse headers"},
		"percent-broken": {"Authorization=Bearer%ZZ" + sentinel, "escape header value"},
	}

	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", shape.headers)

			var logs bytes.Buffer

			previous := log.Logger
			log.Logger = zerolog.New(zerolog.SyncWriter(&logs))

			t.Cleanup(func() { log.Logger = previous })

			// A collector that refuses the export outright: the failure is not retried, so
			// the flush ends inside Shutdown and nothing reports after the subtest.
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
			}))
			t.Cleanup(collector.Close)

			provider, err := ConfigureTracing(t.Context(),
				config.TracingConfig{Endpoint: secret.Value(collector.URL + "/v1/traces")}, "signer")
			require.NoError(t, err)

			_, span := provider.Tracer("telemetry_test").Start(t.Context(), "probe")
			span.End()

			// The flush has nowhere to go: the exporter's failure is the other thing the
			// SDK reports through the handler.
			ShutdownTracing(t.Context(), provider)

			require.NotContains(t, logs.String(), sentinel)
			require.Contains(t, logs.String(), `"message":"trace export enabled"`)
			require.Contains(t, logs.String(), shape.reported)
		})
	}
}

// failingProcessor is a span processor whose shutdown reports a failure and
// records what the context it was handed said.
type failingProcessor struct {
	sdktrace.SpanProcessor

	seen chan error
}

func (p failingProcessor) Shutdown(ctx context.Context) error {
	p.seen <- ctx.Err()

	return errors.New("collector SENTINEL-shutdown did not answer")
}

// The flush that runs after a stop is the point of deferring it, and the stop is a
// cancelled context: the signal context Run derives is done by the time the defers
// run, so the shutdown keeps only its own bound. A failed flush is one Warn and
// returns nothing, so it can never be joined into the process's result and turn
// an operator's stop into a failed exit.
//
//nolint:paralleltest // replaces the global logger.
func TestShutdownTracingRunsAfterTheStopContextAndNeverFailsTheExit(t *testing.T) {
	var logs bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(zerolog.SyncWriter(&logs))

	t.Cleanup(func() { log.Logger = previous })

	processor := failingProcessor{SpanProcessor: nil, seen: make(chan error, 1)}
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(processor))

	stopped, cancel := context.WithCancel(t.Context())
	cancel()

	ShutdownTracing(stopped, provider)

	require.NoError(t, <-processor.seen, "the shutdown was handed a context that was already done")
	require.Contains(t, logs.String(), `"level":"warn"`)
	require.Contains(t, logs.String(), `"message":"telemetry shutdown failed"`)
}

// TestNewMeterProviderPutsTranslatedNamesInOurRegistry pins the decisions that make
// an instrumented library usable here, none of which is visible in the code that
// reads it: the generated server's millisecond recording reaches the endpoint as
// ogen_server_duration_milliseconds only while the OpenTelemetry-to-Prometheus
// translation keeps appending the unit, and the two exports switched off (scope
// labels on every series, a second identity metric beside build_info) would come
// back silently on an upgrade that changed a default.
func TestNewMeterProviderPutsTranslatedNamesInOurRegistry(t *testing.T) {
	t.Parallel()

	registry := prometheus.NewRegistry()

	provider, err := NewMeterProvider(registry, "signer")
	require.NoError(t, err)

	t.Cleanup(func() { ShutdownMeterProvider(context.WithoutCancel(t.Context()), provider) })

	duration, err := provider.Meter("github.com/ogen-go/ogen").Float64Histogram(
		"ogen.server.duration",
		metricapi.WithDescription("Incoming end to end duration"),
		metricapi.WithUnit("ms"),
	)
	require.NoError(t, err)

	duration.Record(t.Context(), 12.5, metricapi.WithAttributes(attribute.String("oas.operation", "getStatus")))

	families, err := registry.Gather()
	require.NoError(t, err)

	names := make([]string, 0, len(families))
	for _, family := range families {
		names = append(names, family.GetName())

		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				require.NotContains(t, label.GetName(), "otel_scope")
			}
		}
	}

	require.Contains(t, names, "ogen_server_duration_milliseconds")
	require.NotContains(t, names, "target_info")
}
