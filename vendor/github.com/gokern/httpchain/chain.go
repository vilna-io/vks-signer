package httpchain

import (
	"errors"
	"net/http"
	"slices"
)

// ErrInvalidConfig is wrapped by every constructor that refuses its input: a
// limit below one, a non-positive budget, a missing meter, handler or reporter.
// A bad value is rejected when the chain is built instead of failing quietly
// on every request.
var ErrInvalidConfig = errors.New("httpchain: invalid configuration")

// Middleware wraps an [http.Handler] with additional behavior. It is an alias
// for the bare function type, so middleware from other packages (chi, otelhttp)
// fits without conversion.
type Middleware = func(http.Handler) http.Handler

// Wrap applies middlewares to handler in order: the first argument wraps
// outermost, so it runs first on the way in and last on the way out.
func Wrap(handler http.Handler, middlewares ...Middleware) http.Handler {
	for _, middleware := range slices.Backward(middlewares) {
		handler = middleware(handler)
	}

	return handler
}
