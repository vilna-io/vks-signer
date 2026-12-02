// Package middleware is the HTTP chain this API serves its generated router
// behind: its exact-origin CORS policy, the request-body cap, the admission
// bound, the per-request budget, the access log and the panic barrier. Each is
// a plain http.Handler wrapper, and the order they compose in is server.go's
// statement, not theirs.
package middleware
