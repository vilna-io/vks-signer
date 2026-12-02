package middleware

import (
	"net/http"

	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// MaxInFlight is how many requests this API works on at once; the rest are
// refused immediately with 503 rather than queued behind the ones already
// running. Refusing rather than queuing matters
// because a queued caller is already holding a connection open against a
// deadline of its own — a refused one learns immediately instead of by
// timeout.
//
// Plain data, the same shape as RequestTimeout, so transport never imports
// internal/config.
type MaxInFlight int

// codeOverloaded and its detail answer the one refusal this chain writes on
// its own, before any generated handler runs — the same entity.reason shape
// the transport-owned codes in errors.go take.
const codeOverloaded = "request.overloaded"

// Admission bounds the requests worked on at once and refuses the rest
// immediately. The slot channel is the whole limit: a send that cannot
// proceed is a request that does not fit, and select's default is what turns
// that into an answer instead of a wait — a blocking acquire here would let
// every caller past the limit queue instead of learning immediately that its
// request did not run at all.
func Admission(limit MaxInFlight) func(http.Handler) http.Handler {
	slots := make(chan struct{}, int(limit))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case slots <- struct{}{}:
			default:
				// A Retry-After of one second: a detail string inviting a
				// retry is read by a human, the header by the SDK that would
				// otherwise retry instantly, straight back into the shed.
				w.Header().Set("Retry-After", "1")
				problem.Write(w, http.StatusServiceUnavailable,
					codeOverloaded, "too many requests in flight; retry")

				return
			}

			defer func() { <-slots }()

			next.ServeHTTP(w, r)
		})
	}
}
