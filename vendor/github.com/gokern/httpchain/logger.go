package httpchain

import (
	"net/http"
	"time"

	"github.com/rs/zerolog"
)

// LoggerOption configures [RequestLogger].
type LoggerOption func(*func(status int) zerolog.Level)

// WithLevel sets the level of each access line from the status the response
// ended with (200 for a handler that wrote nothing). The default is Warn
// for a 5xx status and Info for every other. A nil function keeps the default.
func WithLevel(level func(status int) zerolog.Level) LoggerOption {
	return func(levelOf *func(status int) zerolog.Level) {
		if level != nil {
			*levelOf = level
		}
	}
}

// defaultLevel is the level [RequestLogger] writes an access line at unless
// [WithLevel] chooses another: Warn for a server fault (a 5xx status), Info for
// every other status, a client fault included.
//
// An access line is a record, never an alert, so it is never Error: Error is
// the level that pages, and a defect already writes its own report line. A 5xx
// is Warn because the service could not do what was asked, which is worth
// finding in the log and is not by itself an operator's emergency (an overload
// refusal is a 503).
func defaultLevel(status int) zerolog.Level {
	if status >= http.StatusInternalServerError {
		return zerolog.WarnLevel
	}

	return zerolog.InfoLevel
}

// AccessLineMessage is the constant text of every access line. A log pipeline
// groups records by their message, and a record with none is grouped by its
// whole attribute dump, which makes every request a group of its own; the
// varying parts stay in the fields.
const AccessLineMessage = "request completed"

// RequestLogger writes one access line per request after the rest of the chain
// has returned: method, path, the first final status, the bytes written and
// the duration. A handler that wrote nothing is logged as 200, which is what
// net/http sends for it.
//
// The method is [KnownMethod] of the request's, so a made-up method token
// cannot create a new value in the log; the path is the raw URL path, without
// the query. By default a line is Warn for a 5xx and Info otherwise; [WithLevel]
// changes that. The line is a record, not an alert: a failure is reported once,
// where it stops, not again here.
//
// The event carries the request context ([zerolog.Event.Ctx]), so a hook
// installed on logger can add the trace identifiers. The field names are not
// stable before v1.
//
// A request that ends by aborting the connection (a panic with
// [http.ErrAbortHandler]) writes no line.
func RequestLogger(logger zerolog.Logger, opts ...LoggerOption) Middleware {
	levelOf := defaultLevel

	for _, opt := range opts {
		opt(&levelOf)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			// Copied before the handler runs: it shares the request and its URL, and
			// a router that strips a prefix or rewrites the path must not change
			// what the access line says was asked.
			method, path := KnownMethod(r.Method), r.URL.Path
			recorder := NewResponseRecorder(w)

			next.ServeHTTP(recorder, r)

			status := recorder.Status()
			if status == 0 {
				status = http.StatusOK
			}

			logger.WithLevel(levelOf(status)).
				Ctx(r.Context()).
				Str("method", method).
				Str("path", path).
				Int("status", status).
				Int64("bytes", recorder.Bytes()).
				Dur("duration", time.Since(start)).
				Msg(AccessLineMessage)
		})
	}
}
