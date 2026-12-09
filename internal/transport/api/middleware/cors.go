package middleware

import "net/http"

// AllowedOrigins is the validated exact browser-origin allowlist.
type AllowedOrigins []string

// CORS answers the browser the manager UI runs in: `Vary: Origin` on every
// response, the allow headers for an allowlisted origin only, and 204 to every
// preflight — an origin off the allowlist gets the 204 without permission.
// It is service-local on purpose: only a process that faces a browser carries
// one, and this one answers every preflight itself.
func CORS(origins AllowedOrigins) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		allowed[origin] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Vary", "Origin")
			if _, ok := allowed[r.Header.Get("Origin")]; ok {
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Signer-Activity")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)

				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
