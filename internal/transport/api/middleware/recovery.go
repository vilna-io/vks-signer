package middleware

import (
	"fmt"
	"net/http"
	"runtime"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/panics"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// Recovery is the mandatory, innermost panic barrier:
// a handler panic becomes this API's own generic
// Problem+JSON 500, through the same encoder and the same error shape
// ErrorHandler already produces, plus one structured error-level log line
// carrying the panic value and its stack.
//
// Without it, net/http's own recovery applies: one unstructured
// "http: panic serving" line to stderr and the connection closed — no status
// code, no response body, nothing in the structured log stream this process
// otherwise writes. Authentication and application refusals use curated
// problems; this barrier gives unexpected panics the same response boundary
// while preserving their stack for reporting.
//
// It sits closest to the handler — innermost in the chain NewServer builds —
// so the 500 it converts a panic into flows back out through the request
// logger like any other response, and it never answers log-only: a barrier
// that only logs leaves the request looking like a 200 with an empty body
// while its handler never finished, which is worse than no barrier at all.
//
// http.ErrAbortHandler passes through untouched: that sentinel is net/http's
// own documented way for a handler to abort a response deliberately, and
// converting it into a 500 here would turn a deliberate abort into a reported
// failure. A panic in a goroutine a handler spawns is out of any
// middleware's reach and still kills the process, as it does for every
// service in this family.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			recoverToProblem(recover(), w, r)
		}()

		next.ServeHTTP(w, r)
	})
}

// recoverToProblem takes recover()'s result rather than calling recover()
// itself: recover only answers the function that calls it directly, and one
// frame deeper — as this function would be — it returns nil while the panic
// keeps unwinding.
func recoverToProblem(rec any, w http.ResponseWriter, r *http.Request) {
	if rec == nil {
		return
	}

	if rec == http.ErrAbortHandler { //nolint:errorlint,err113 // net/http's contract is identity comparison on the sentinel panic value
		panic(rec)
	}

	caught := panics.Recover(rec)

	log.Error().
		Str("method", r.Method).
		Str("path", r.URL.Path).
		Strs("stack", formatStack(caught.StackTrace())).
		Msg(caught.Error())

	// Each capture owns its metadata. No request, headers, query or body are attached.
	extras := map[string]any{"method": r.Method, "path": r.URL.Path}
	span := trace.SpanContextFromContext(r.Context())
	if span.IsValid() {
		extras["trace_id"] = span.TraceID().String()
		extras["span_id"] = span.SpanID().String()
	}
	hub := sentry.CurrentHub().Clone()
	hub.Scope().SetContext("report", extras)
	hub.CaptureException(caught)

	// Best-effort: if the handler already wrote headers before panicking,
	// this write is a no-op beyond net/http's own "superfluous WriteHeader"
	// log line — the same shape every other refusal in this package writes
	// through, so a client parses one error shape rather than two.
	problem.Write(w, http.StatusInternalServerError,
		problem.TransportCode(http.StatusInternalServerError),
		problem.TransportDetail(http.StatusInternalServerError))
}

// formatStack renders a recovered panic's program counters into one line per
// frame, innermost first — the shape a structured log field can carry without
// fragmenting a log aggregator that treats one line as one record.
func formatStack(pcs []uintptr) []string {
	if len(pcs) == 0 {
		return nil
	}

	frames := runtime.CallersFrames(pcs)
	lines := make([]string, 0, len(pcs))

	for {
		frame, more := frames.Next()

		lines = append(lines, fmt.Sprintf("%s (%s:%d)", frame.Function, frame.File, frame.Line))

		if !more {
			break
		}
	}

	return lines
}
