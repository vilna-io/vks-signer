package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gokern/watchdog"
	"github.com/gokern/watchdog/watchdogprom"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/appinfo"
)

const (
	// Bound shutdown so a stalled exposition listener cannot prevent exit.
	metricsShutdownTimeout = 5 * time.Second

	// metricsReadHeaderTimeout bounds a scraper that opens a connection and
	// then sends nothing: this server has no other deadline of its own.
	metricsReadHeaderTimeout = 5 * time.Second
)

// Metrics owns the process's Prometheus registry and exposition server.
//
// It is deliberately not a task of the process's own taskgroup. Like the
// probe server it is started before the composition graph exists and closed
// after the graph is gone, because a process is at its most interesting
// while it is failing to start or failing to stop -- the window a
// task-group member is not present for.
type Metrics struct {
	registry *prometheus.Registry
	server   *http.Server
	addr     string

	// done closes when the serving goroutine has returned, so Shutdown can
	// promise the goroutine is gone rather than merely asked to stop.
	done chan struct{}
}

// metricsAddress is where the exposition listens.
//
// A configured port binds every interface, which is what a scraper in another
// container needs and what probez does for the health server beside it. Port
// ZERO is the test path -- "give me an ephemeral port" -- and it binds
// loopback explicitly: a test that dials the address this returns must reach
// the listener it just started, and the unspecified address only resolves to
// localhost by a platform convention rather than a guarantee. Binding a
// throwaway port on every interface would also expose it, briefly, on a
// developer's network for no reason.
func metricsAddress(port int) string {
	if port == 0 {
		return loopbackEphemeral
	}

	return fmt.Sprintf(":%d", port)
}

// loopbackEphemeral is "bind loopback, let the kernel pick the port" -- the
// address every test in this package listens on.
const loopbackEphemeral = "127.0.0.1:0"

// StartMetrics serves runtime, process and build_info metrics on port.
// Start it after probes but before connecting to infrastructure, so startup
// stalls remain observable. Infrastructure collectors register into Registry()
// when their resources are acquired.
func StartMetrics(port int) (*Metrics, error) {
	registry := prometheus.NewRegistry()

	registry.MustRegister(
		collectors.NewGoCollector(),
		//nolint:exhaustruct_v5 // the zero value is this collector's documented default: this process, unprefixed.
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfoCollector(),
	)

	mux := http.NewServeMux()
	//nolint:exhaustruct_v5 // third-party option bag; the three fields set below are the exposition's whole policy.
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{
		// A scrape that fails partway still returns what it collected: a
		// broken collector must not take the whole exposition down with it.
		ErrorHandling: promhttp.ContinueOnError,
		// The handler's own scrape-failure counter, in the registry it serves.
		Registry: registry,
		// Negotiate OpenMetrics when requested by the scraper.
		EnableOpenMetrics: true,
	}))

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(context.Background(), "tcp", metricsAddress(port))
	if err != nil {
		return nil, fmt.Errorf("starting the metrics server: %w", err)
	}

	metrics := &Metrics{
		registry: registry,
		server:   &http.Server{Handler: mux, ReadHeaderTimeout: metricsReadHeaderTimeout},
		addr:     listener.Addr().String(),
		done:     make(chan struct{}),
	}

	go func() {
		defer close(metrics.done)

		serveErr := metrics.server.Serve(listener)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Error().Err(serveErr).Msg("metrics server failed")
		}
	}()

	log.Info().Str("address", metrics.addr).Msg("metrics server listening")

	return metrics, nil
}

// RegisterWatchdog publishes a watchdog's tracks into reg:
// the same strands the liveness probe reduces to one bit, as numbers. The
// two are not one signal wearing two hats -- the probe answers live or not,
// while the per-track series are what size a composition root's guessed
// windows against what the process actually did, a number nobody can
// produce before the binary has run under load.
func RegisterWatchdog(reg prometheus.Registerer, dog *watchdog.Watchdog) error {
	collector, err := watchdogprom.New(dog)
	if err != nil {
		return fmt.Errorf("building the watchdog collector: %w", err)
	}

	reg.MustRegister(collector)

	return nil
}

// Registry is the registerer every collector in this process is handed
// -- there is no default registry in play, so a metric
// nobody passes here is a metric nobody exposes.
func (m *Metrics) Registry() prometheus.Registerer {
	return m.registry
}

// Addr is the address the server actually listens on, which is what a test
// binding port 0 needs.
func (m *Metrics) Addr() string {
	return m.addr
}

// Shutdown stops the exposition server, bounded by a fixed timeout
// so a stalled listener close never hangs exit.
func (m *Metrics) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), metricsShutdownTimeout)
	defer cancel()

	err := m.server.Shutdown(ctx)
	if err != nil {
		log.Warn().Err(err).Dur("timeout", metricsShutdownTimeout).
			Msg("metrics server shutdown timed out, abandoning")

		return
	}

	<-m.done

	log.Info().Msg("metrics server shutdown complete")
}

// buildInfoCollector exposes the same build identity as the startup banner.
func buildInfoCollector() prometheus.Collector {
	info := appinfo.Current()

	//nolint:exhaustruct_v5 // third-party option bag; Namespace, Name, Help and ConstLabels are the whole identity.
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: metricNamespace(),
		Name:      "build_info",
		Help: "Identity of the running build, as a constant 1 labelled by the " +
			"version, commit and build time it was built from.",
		ConstLabels: prometheus.Labels{
			"version":    info.Version,
			"commit":     info.Commit,
			"build_time": info.BuildTime,
		},
	}, func() float64 { return 1 })
}

// metricNamespace is appinfo.Current().Name in the character set a
// Prometheus metric name allows. It is the only place the product's
// identity is spelled as a metric prefix -- deriving it here rather than
// declaring a second constant is what keeps a rename from having to find
// this one.
func metricNamespace() string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			return r
		default:
			return '_'
		}
	}, appinfo.Current().Name)
}
