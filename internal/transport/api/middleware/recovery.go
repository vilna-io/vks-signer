package middleware

import (
	"context"
	"fmt"
	"net/http"
	"runtime"

	"github.com/gokern/httpchain"
	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// Recovery is the mandatory, innermost panic barrier: a handler panic becomes
// this API's own generic Problem+JSON 500, through the same encoder and the
// same error shape ErrorHandler already produces, plus one structured
// error-level log line carrying the panic type and its stack and one report.
//
// Without it, net/http's own recovery applies: one unstructured
// "http: panic serving" line to stderr and the connection closed — no status
// code, no response body, nothing in the structured log stream this process
// otherwise writes. It sits closest to the handler — innermost in the chain
// NewHandler builds — so the 500 it converts a panic into flows back out
// through the request logger like any other response. A panic after the
// response began aborts the connection instead of writing a second body, and
// http.ErrAbortHandler passes through untouched: that sentinel is net/http's
// own documented way for a handler to abort a response deliberately. A panic
// in a goroutine a handler spawns is out of any middleware's reach and still
// kills the process, as it does for every service in this family.
func Recovery() (httpchain.Middleware, error) {
	barrier, err := httpchain.Recovery(reportPanic, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		problem.Write(w, http.StatusInternalServerError,
			problem.TransportCode(http.StatusInternalServerError),
			problem.TransportDetail(http.StatusInternalServerError))
	}))
	if err != nil {
		return nil, werr.Wrap(err)
	}

	return barrier, nil
}

// reportPanic reports a recovered panic once: one structured error line and one
// capture through the report seam. What it reports is the panic's description,
// the type of the value and the panic's own frames, never the value: the barrier
// hands over the *panics.Panic whose text is "panic: <value>", and the value is
// whatever the panicking code passed. The capture owns its metadata: the line
// names the sanitized method only, and neither the line nor the report carries a
// path, request, headers, query or body. A request line carries any method token
// and any path a client likes, so the report names neither verbatim.
//
// The line also carries the panic's frames, so an operator who reads logs and has
// no reporter still sees where it was raised.
func reportPanic(ctx context.Context, r *http.Request, err error) {
	reported := err

	failure, ok := panics.As(err)
	if ok {
		reported = panics.Describe(failure)
		ctx = report.WithField(ctx, "stack", formatStack(failure.StackTrace()))
	}

	ctx = report.WithField(ctx, "method", httpchain.KnownMethod(r.Method))

	report.Error(ctx, reported, "HTTP handler panicked")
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
