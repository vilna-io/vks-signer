package api

import (
	"net/http"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"
	"go.opentelemetry.io/otel/metric"

	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// mountPrefix is where the generated routes are served. The internal contract
// surface describes them unprefixed and the mux mounts them here,
// so this constant is the whole of the public
// path contract this process owns.
const mountPrefix = "/v1"

// NewServer mounts the generated bearer-secured router at /v1 behind the
// configured exact-origin CORS policy and the shared 1 MiB body limit.
// Handler owns both generated security and operation adapters; only typed
// transport configuration enters this package.
//
// meterProvider is the OpenTelemetry bridge into this process's own
// Prometheus registry: the generated server already carries its own
// request/error/duration instruments (oas_cfg_gen.go), and without a
// provider they record into the SDK's global no-op — WithMeterProvider is
// what turns them into series on /metrics rather than into nothing.
func NewServer(
	handler *handlers.Handler,
	requestTimeout middleware.RequestTimeout,
	maxInFlight middleware.MaxInFlight,
	meterProvider metric.MeterProvider,
	origins middleware.AllowedOrigins,
) (http.Handler, error) {
	server, err := oas.NewServer(handler, handler,
		oas.WithPathPrefix(mountPrefix),
		oas.WithNotFound(problem.NotFoundRoute),
		oas.WithErrorHandler(problem.ErrorHandler),
		oas.WithMeterProvider(meterProvider),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "building the signer API server")
	}

	// RequestLogger is outermost, then Admission — a request
	// that will not be served should not first be given a budget — then the
	// request budget, then Recovery innermost, closest to the generated
	// server, so the 500 it converts a panic into flows back out through the
	// logger like any other response.
	chain := middleware.RequestLogger(
		middleware.Admission(maxInFlight)(
			middleware.RequestBudget(requestTimeout)(
				middleware.Recovery(handler.CaptureActivity(server)))))

	return middleware.LimitRequestBody(noStore(middleware.CORS(origins, chain))), nil
}

// noStore also covers overload and recovery responses before generated handlers run.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
