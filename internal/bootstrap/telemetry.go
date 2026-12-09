package bootstrap

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/prometheus/client_golang/prometheus"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"

	"github.com/vilna-io/vks-signer/internal/appinfo"
)

// meterShutdownTimeout bounds the meter provider's own stop,
// the same shape every other bootstrap-owned
// teardown in this package has.
const meterShutdownTimeout = 5 * time.Second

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
// loud that it has request metrics. No tracer is configured in this
// delivery, so there is no shared resource identity to keep in
// step with -- this is the only place appinfo's identity becomes an
// OpenTelemetry resource.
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

// ShutdownMeterProvider stops mp, bounded by a fixed timeout so a stalled
// exporter never hangs process exit. The deadline is detached from ctx: a
// caller whose context has already been cancelled by a signal still gets the
// full window to flush.
func ShutdownMeterProvider(ctx context.Context, mp *sdkmetric.MeterProvider) error {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), meterShutdownTimeout)
	defer cancel()

	err := mp.Shutdown(shutdownCtx)
	if err != nil {
		return werr.Wrapf(err, "shutting down the meter provider")
	}

	return nil
}
