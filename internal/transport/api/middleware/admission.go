package middleware

import (
	"errors"
	"net/http"

	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// codeOverloaded and its detail answer the one refusal this chain writes on
// its own, before any generated handler runs — the same entity.reason shape
// the transport-owned codes in errors.go take.
var errShed = errors.New("request shed: the in-flight limit is reached")

const codeOverloaded = "request.overloaded"

// Overloaded is the refusal admission answers a request past the in-flight
// limit with. A Retry-After of one second: a detail string inviting a retry is
// read by a human, the header by the SDK that would otherwise retry instantly,
// straight back into the shed.
func Overloaded() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A refusal is a 503 this service sent: reported once, here.
		report.Error(r.Context(), errShed, "request shed at the in-flight limit")

		w.Header().Set("Retry-After", "1")
		problem.Write(w, http.StatusServiceUnavailable, codeOverloaded, "too many requests in flight; retry")
	})
}
