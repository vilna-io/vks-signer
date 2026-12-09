package httpchain

import (
	"net/http"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

// TraceContext extracts the inbound trace context (W3C traceparent and
// tracestate, or whatever the process-wide propagator reads) from the request
// headers into the request context, so spans and log events further in
// continue the caller's trace instead of starting a new one.
//
// It reads the propagator that [otel.SetTextMapPropagator] installed at
// startup. Without an inbound trace the request context is unchanged. It runs
// first in the chain: nothing else extracts on its own.
func TraceContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
