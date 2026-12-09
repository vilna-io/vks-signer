package httpchain

import (
	"net/http"
	"time"

	"github.com/rs/zerolog"
)

// LoggerOption configures [RequestLogger].
type LoggerOption func(*func(status int) zerolog.Level)

// WithLevel sets the level of each access line from the status the response
// ended with (200 for a handler that wrote nothing). The default is Info for
// every status. A nil function keeps the default.
func WithLevel(level func(status int) zerolog.Level) LoggerOption {
	return func(levelOf *func(status int) zerolog.Level) {
		if level != nil {
			*levelOf = level
		}
	}
}

// RequestLogger writes one access line per request after the rest of the chain
// has returned: method, path, the first final status, the bytes written and
// the duration. A handler that wrote nothing is logged as 200, which is what
// net/http sends for it.
//
// By default every line is Info, whatever the status. The access line is a record, not an
// alert: a failure is reported once, where it stops, not again here.
//
// The event carries the request context ([zerolog.Event.Ctx]), so a hook
// installed on logger can add the trace identifiers. The field names are not
// stable before v1.
//
// A request that ends by aborting the connection (a panic with
// [http.ErrAbortHandler]) writes no line.
//
// [WithLevel] chooses the level per response instead, for a service whose
// alerts read the level of an access line.
func RequestLogger(logger zerolog.Logger, opts ...LoggerOption) Middleware {
	levelOf := func(int) zerolog.Level { return zerolog.InfoLevel }

	for _, opt := range opts {
		opt(&levelOf)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			// Copied before the handler runs: it shares the request and its URL, and
			// a router that strips a prefix or rewrites the path must not change
			// what the access line says was asked.
			method, path := r.Method, r.URL.Path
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
				Send()
		})
	}
}
