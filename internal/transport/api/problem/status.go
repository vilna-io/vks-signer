package problem

import (
	"net/http"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// kindStatus is the HTTP status a Kind answers with. The set is closed and the
// default panics rather than answering a client with an unremarkable 500:
// reaching it means a Kind was invented without a status decision, which is
// a bug in this file, not a client error.
func kindStatus(kind errorz.Kind) int {
	switch kind {
	case errorz.Unauthenticated:
		return http.StatusUnauthorized
	case errorz.Forbidden:
		return http.StatusForbidden
	case errorz.InvalidArgument:
		return http.StatusBadRequest
	case errorz.NotFound:
		return http.StatusNotFound
	case errorz.Precondition:
		return http.StatusUnprocessableEntity
	case errorz.Conflict:
		return http.StatusConflict
	case errorz.Unavailable:
		return http.StatusServiceUnavailable
	case errorz.Internal:
		return http.StatusInternalServerError
	default:
		panic("unsupported errorz.Kind: " + string(kind))
	}
}
