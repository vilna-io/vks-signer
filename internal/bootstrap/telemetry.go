package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/gokern/werr/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/config"
)

var errTraceExporter = errors.New("invalid trace export destination")

const (
	// tracerShutdownTimeout bounds ShutdownTracing's flush: a collector torn down
	// alongside this process must never hold up its exit. It is also the exporter's own request
	// timeout: when the flush runs out of time the batch processor returns
	// without stopping the exporter, so an export a collector never answers
	// would otherwise keep its goroutine for the exporter's default ten seconds
	// after the provider reported its shutdown.
	tracerShutdownTimeout = 5 * time.Second

	// meterShutdownTimeout bounds the meter provider's own stop, the same shape
	// every other bootstrap-owned teardown in this package has.
	meterShutdownTimeout = 5 * time.Second
)

// ConfigureTracing assembles this binary's trace pipeline and installs it as the
// process-wide default: the one W3C propagator every extraction and injection
// site reads from, and a TracerProvider that instrumented code finds through
// otel.GetTracerProvider().
//
// Whether spans leave the process is decided by one thing: whether the operator
// named a collector. Without one the tracer still runs at full strength: spans are
// created and sampled and trace ids reach the logs, so a process with no backend
// is one that participates correctly in other processes' traces rather than one
// that silently breaks them. One Info line says which of the two the process is.
//
// The SDK's own diagnostics are routed first, before the resource, the exporter or
// the provider exists: the exporter's header parser reports a malformed
// OTEL_EXPORTER_OTLP_HEADERS entry with the entry in hand, and until the sink is
// set that report is printed as written.
func ConfigureTracing(
	ctx context.Context,
	cfg config.TracingConfig,
	binaryName string,
) (*sdktrace.TracerProvider, error) {
	// The SDK reports from its own goroutines, some of which outlive the call that
	// started them, so both sinks write through the logger as it is now and not
	// through the process-wide one looked up at each report.
	logger := log.Logger

	otel.SetLogger(logr.New(otelSink{logger: logger}))
	otel.SetErrorHandler(sdkErrorHandler{logger: logger})
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))

	res, err := telemetryResource(binaryName)
	if err != nil {
		return nil, err
	}

	// No WithSampler: the SDK reads OTEL_TRACES_SAMPLER and its argument itself, and
	// with neither set it uses ParentBased(AlwaysSample).
	//
	// WithoutPanicRecording: by default a span that ends while a panic unwinds
	// records the panic's value as an exception event, and the value is whatever the
	// panicking code passed. The panic is reported by the barrier as its type and
	// frames; the span must not carry more than the report does.
	opts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res), sdktrace.WithoutPanicRecording()}

	// No endpoint, no exporter. The value reaches the option unchanged:
	// OTEL_TRACES_ENDPOINT carries the full signal URL and WithEndpointURL is the
	// use-as-is option. Its shape was settled at load, because this option would not
	// have complained about a malformed one.
	if cfg.Endpoint != "" {
		exporter, expErr := otlptracehttp.New(ctx,
			otlptracehttp.WithEndpointURL(cfg.Endpoint.Reveal()),
			otlptracehttp.WithTimeout(tracerShutdownTimeout),
		)
		if expErr != nil {
			// The exporter's own text can quote the endpoint, which may carry a credential.
			return nil, werr.Wrap(errTraceExporter)
		}

		opts = append(opts, sdktrace.WithBatcher(exporter))
	}

	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)

	if cfg.Endpoint != "" {
		logger.Info().Msg("trace export enabled")
	} else {
		logger.Info().Msg("trace export disabled")
	}

	return tp, nil
}

// sdkErrorHandler hands the errors the OpenTelemetry SDK reports to the logger by
// category: a fixed message and the error's type, never its text, which can quote
// the input that failed. A line is Warn: a collector that is down is a degraded
// condition the process continues past.
type sdkErrorHandler struct{ logger zerolog.Logger }

// Handle implements otel.ErrorHandler.
func (h sdkErrorHandler) Handle(err error) {
	h.logger.Warn().Str("kind", fmt.Sprintf("%T", err)).Msg("OpenTelemetry SDK error")
}

// otelSink is the logr sink the SDK's own diagnostics are routed through: Warn for
// its errors and warnings and nothing below, with the SDK's own constant text as
// the diagnostic field and no key or value pair (they can quote the input that
// failed), and an error as its type only. The message stays one fixed literal.
type otelSink struct{ logger zerolog.Logger }

// otelVerbosityWarn is the highest logr verbosity the SDK uses for a warning.
const otelVerbosityWarn = 1

func (otelSink) Init(logr.RuntimeInfo) {}

func (otelSink) Enabled(level int) bool { return level <= otelVerbosityWarn }

func (s otelSink) Info(_ int, msg string, _ ...any) {
	s.logger.Warn().Str("diagnostic", msg).Msg("OpenTelemetry SDK diagnostic")
}

func (s otelSink) Error(err error, msg string, _ ...any) {
	event := s.logger.Warn().Str("diagnostic", msg)
	if err != nil {
		event = event.Str("error", fmt.Sprintf("%T", err))
	}

	event.Msg("OpenTelemetry SDK diagnostic")
}

func (s otelSink) WithValues(...any) logr.LogSink { return s }

func (s otelSink) WithName(string) logr.LogSink { return s }

// NewMeterProvider builds the OpenTelemetry meter provider whose readings
// land in reg -- the same registry the metrics endpoint already serves,
// so adopting an instrumented dependency (the generated server's own
// request/error/duration instruments) adds series rather than a second
// exposition surface. The exporter is itself a prometheus.Collector, which
// is what makes that possible; passing the registerer is not optional
// politeness -- without it the exporter registers on
// prometheus.DefaultRegisterer, which nothing here serves.
//
// Unlike a process-wide global, this provider is not installed as one:
// exactly one thing reads it, the generated server built at the composition
// root, so it travels as an argument and the binary's composition says out
// loud that it has request metrics. It carries the resource the tracer does, so
// the process identifies itself the same way whichever signal is being read.
func NewMeterProvider(reg prometheus.Registerer, binaryName string) (*sdkmetric.MeterProvider, error) {
	res, err := telemetryResource(binaryName)
	if err != nil {
		return nil, err
	}

	exporter, err := otelprom.New(
		otelprom.WithRegisterer(reg),
		// Scope info adds three labels to every series, two of them always
		// empty, and distinguishes libraries that collide on a metric name --
		// none here do. Target info would state the resource a second time,
		// in OpenTelemetry's vocabulary, beside the build_info gauge that
		// already states it in Prometheus's.
		otelprom.WithoutScopeInfo(),
		otelprom.WithoutTargetInfo(),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "building the meter provider's prometheus bridge")
	}

	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter), sdkmetric.WithResource(res)), nil
}

// telemetryResource identifies this process to whatever reads its metrics: the
// product's own name, the binary within it, and the build. Nothing
// deployment-scoped belongs here -- cluster, region, environment are not
// properties of a build.
func telemetryResource(binaryName string) (*resource.Resource, error) {
	info := appinfo.Current()

	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(binaryName),
		semconv.ServiceNamespace(info.Name),
		semconv.ServiceVersion(info.Version),
	))
	if err != nil {
		return nil, werr.Wrapf(err, "building the telemetry resource")
	}

	return res, nil
}

// ShutdownTracing flushes tp, bounded by a fixed timeout. The batch processor
// holds the most recent spans in memory by design, so the ones an abrupt exit
// destroys are exactly the ones describing whatever caused it.
//
// A failed flush is a Warn and nothing else: it returns no error, so no caller can
// join it into Run's result. A collector that does not answer the last export is a
// degraded neighbour, and it must not turn an operator's stop into a failed exit.
func ShutdownTracing(ctx context.Context, tp *sdktrace.TracerProvider) {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tracerShutdownTimeout)
	defer cancel()

	warnTelemetryShutdown(tp.Shutdown(shutdownCtx))
}

// ShutdownMeterProvider stops mp, bounded by a fixed timeout so a stalled
// exporter never hangs process exit. The deadline is detached from ctx: a caller
// whose context has already been cancelled by a signal still gets the full window
// to flush. Like ShutdownTracing, a failure is a Warn and never a return value.
func ShutdownMeterProvider(ctx context.Context, mp *sdkmetric.MeterProvider) {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), meterShutdownTimeout)
	defer cancel()

	warnTelemetryShutdown(mp.Shutdown(shutdownCtx))
}

// warnTelemetryShutdown is the one place a provider's failed shutdown is told: one
// fixed text for the tracer and the meter provider, with the error as a field.
func warnTelemetryShutdown(err error) {
	if err != nil {
		log.Warn().Err(err).Msg("telemetry shutdown failed")
	}
}
