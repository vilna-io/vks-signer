package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/gokern/httpchain"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-openapi/signer/oas"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// mountPrefix is where the generated routes are served. The internal contract
// surface describes them unprefixed and the mux mounts them here,
// so this constant is the whole of the public
// path contract this process owns.
const mountPrefix = "/v1"

// meterName is the instrumentation scope of the admission instruments.
const meterName = "vks-signer/http"

var (
	errTracerProviderRequired = errors.New("the API handler requires an explicit tracer provider")
	errMeterProviderRequired  = errors.New("the API handler requires an explicit meter provider")
)

// NewHandler is the one place this API's chain is assembled: the generated
// bearer-secured router mounted at /v1 inside the shared httpchain middleware,
// outermost first: trace context extraction, the request-body cap, no-store, the
// exact-origin CORS policy, the access logger, admission, the request budget and
// the panic barrier, innermost, so the 500 it converts a panic into flows back
// out through the logger like any other response.
//
// Trace context is outermost so every line the chain writes, the access line and
// a refusal included, carries the trace the caller sent. CORS and no-store sit
// outside the logger and admission on purpose, so a preflight is neither logged
// nor shed and overload and recovery answers carry no-store too. Handler owns
// both generated security and operation adapters; only typed transport
// configuration enters this package.
//
// tracerProvider is the generated server's tracer. It reaches the server through
// httpchain.TypeOnlyErrors, so a span records the type of an error and never its
// text: the decoder's own message quotes a byte of the value it refused, and on
// the routes that decode a password, a TOTP code or an enrollment token that value
// is a credential.
//
// meterProvider is the OpenTelemetry bridge into this process's own
// Prometheus registry: the generated server carries its own request, error
// and duration instruments (oas_cfg_gen.go), and admission records its active
// and shed counts through the same provider.
func NewHandler(
	handler *handlers.Handler,
	requestTimeout middleware.RequestTimeout,
	maxInFlight middleware.MaxInFlight,
	tracerProvider trace.TracerProvider,
	meterProvider metric.MeterProvider,
	origins middleware.AllowedOrigins,
) (http.Handler, error) {
	if tracerProvider == nil {
		return nil, werr.Wrap(errTracerProviderRequired)
	}

	if meterProvider == nil {
		return nil, werr.Wrap(errMeterProviderRequired)
	}

	server, err := oas.NewServer(handler, handler,
		oas.WithPathPrefix(mountPrefix),
		oas.WithNotFound(problem.NotFoundRoute),
		oas.WithErrorHandler(problem.ErrorHandler),
		oas.WithTracerProvider(httpchain.TypeOnlyErrors(tracerProvider)),
		oas.WithMeterProvider(meterProvider),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "building the signer API server")
	}

	capBody, err := httpchain.BodyLimit(middleware.MaxRequestBodyBytes)
	if err != nil {
		return nil, werr.Wrap(err)
	}

	admission, err := httpchain.Admission(int(maxInFlight), meterProvider.Meter(meterName), middleware.Overloaded())
	if err != nil {
		return nil, werr.Wrap(err)
	}

	budget, err := httpchain.Budget(time.Duration(requestTimeout))
	if err != nil {
		return nil, werr.Wrap(err)
	}

	barrier, err := middleware.Recovery()
	if err != nil {
		return nil, werr.Wrap(err)
	}

	inner := httpchain.Wrap(middleware.CaptureActivity(server),
		httpchain.RequestLogger(log.Logger, httpchain.WithLevel(middleware.AccessLevel)),
		admission,
		budget,
		barrier,
	)

	return httpchain.Wrap(inner,
		httpchain.TraceContext,
		capBody,
		noStore,
		middleware.CORS(origins),
	), nil
}

// noStore also covers overload and recovery responses before generated handlers run.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
