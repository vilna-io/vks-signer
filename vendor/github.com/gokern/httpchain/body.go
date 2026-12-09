package httpchain

import (
	"fmt"
	"net/http"
)

// BodyLimit caps every request body at limit bytes with [http.MaxBytesHandler].
// Nothing here reads, buffers or answers: the body is replaced by a reader
// that fails past the limit, so whoever reads it meets the error and the
// service decides what that means to the client.
//
// A limit below one is [ErrInvalidConfig].
func BodyLimit(limit int64) (Middleware, error) {
	if limit < 1 {
		return nil, fmt.Errorf("%w: body limit %d must be at least 1", ErrInvalidConfig, limit)
	}

	return func(next http.Handler) http.Handler {
		return http.MaxBytesHandler(next, limit)
	}, nil
}
