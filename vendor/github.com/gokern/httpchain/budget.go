package httpchain

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// ResponseWriteMargin is the time a server leaves between the end of a request
// budget and its write deadline, so a handler stopped by the budget can still
// publish its own answer. Size [http.Server.WriteTimeout] as the longest
// budget plus this margin.
const ResponseWriteMargin = 2 * time.Second

// Budget gives every request a deadline of duration on its context. The budget does
// not interrupt the handler: whatever it is waiting on observes the expired
// context, and the service turns that into an answer. It never extends a
// deadline the request already had.
//
// A duration that is not positive is [ErrInvalidConfig].
func Budget(duration time.Duration) (Middleware, error) {
	if duration <= 0 {
		return nil, fmt.Errorf("%w: budget %s must be positive", ErrInvalidConfig, duration)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), duration)
			defer cancel()

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}
