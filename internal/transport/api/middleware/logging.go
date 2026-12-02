package middleware

import (
	"net/http"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// statusRecorder captures what the generated server wrote, which
// http.ResponseWriter otherwise gives no way to read back: the status code it
// answered with, defaulting to net/http's own implicit 200 when a handler
// returns without writing one, and how many response bytes it sent.
type statusRecorder struct {
	http.ResponseWriter

	status int
	bytes  int
}

func (rw *statusRecorder) WriteHeader(code int) {
	if rw.status == 0 {
		rw.status = code
	}

	rw.ResponseWriter.WriteHeader(code)
}

func (rw *statusRecorder) Write(b []byte) (int, error) {
	if rw.status == 0 {
		rw.status = http.StatusOK
	}

	n, err := rw.ResponseWriter.Write(b)
	rw.bytes += n

	return n, err //nolint:wrapcheck // pass-through delegation to the wrapped http.ResponseWriter
}

// Unwrap hands http.ResponseController the real writer, so a handler that
// asks for Flush or a per-request deadline still reaches it through this
// wrapper.
func (rw *statusRecorder) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

// RequestLogger records method, path, status, duration and response size.
// Bodies, headers, query strings, bearer tokens and principals are never logged.
//
// It wraps admission and request timeouts, so their refusals are recorded.
// CORS preflights return earlier and are not logged here. LimitRequestBody only
// wraps the reader; body-limit errors still pass through this logger.
func RequestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 0, bytes: 0}

		next.ServeHTTP(rec, r)

		status := rec.status
		if status == 0 {
			// The handler returned without writing anything; net/http sends
			// an implicit 200 in that case, so the log should say 200, not 0.
			status = http.StatusOK
		}

		level := zerolog.InfoLevel
		if status >= http.StatusInternalServerError {
			level = zerolog.ErrorLevel
		}

		log.WithLevel(level).
			Ctx(r.Context()).
			Str("method", r.Method).
			Str("path", r.URL.Path).
			Int("status", status).
			Dur("duration_ms", time.Since(start)).
			Int("response_bytes", rec.bytes).
			Msg("request handled")
	})
}
