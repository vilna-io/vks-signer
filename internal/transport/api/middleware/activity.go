package middleware

import (
	"net/http"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// activityHeader declares that a request is manager activity, which renews the
// session's idle window; a request without it only reads.
const activityHeader = "X-Signer-Activity"

func parseActivity(header http.Header) (bool, error) {
	values := header.Values(activityHeader)
	if len(values) == 0 {
		return false, nil
	}

	if len(values) != 1 || values[0] != "active" {
		return false, auth.ErrInvalidInput
	}

	return true, nil
}

// CaptureActivity validates the activity header before the generated security
// hook can renew the idle window, records it for the hook through the request
// context, and gives a 401 the bearer challenge. A malformed header is refused
// here with the contract's fixed 400.
func CaptureActivity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active, err := parseActivity(r.Header)
		if err != nil {
			problem.Write(w, http.StatusBadRequest, "request.invalid", "the request could not be decoded")

			return
		}

		next.ServeHTTP(bearerChallenge{w}, r.WithContext(decode.WithActivity(r.Context(), active)))
	})
}

type bearerChallenge struct{ http.ResponseWriter }

func (w bearerChallenge) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}

	w.ResponseWriter.WriteHeader(status)
}

func (w bearerChallenge) Unwrap() http.ResponseWriter { return w.ResponseWriter }
