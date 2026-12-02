package middleware

import (
	"context"
	"net/http"
	"time"
)

// RequestTimeout is the handler budget passed by the composition root.
// Socket deadlines alone do not cancel a handler blocked on database or network
// work; this budget must propagate through the request context.
type RequestTimeout time.Duration

// RequestBudget bounds every request behind it. The expired budget surfaces
// as a context error on whatever the handler was waiting for; ErrorHandler
// and NewError already answer any resulting failure through the contract's
// Problem shape, so no new response path is needed here.
func RequestBudget(timeout RequestTimeout) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout))
			defer cancel()

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
