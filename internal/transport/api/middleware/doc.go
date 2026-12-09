// Package middleware holds what the API's HTTP chain needs beyond the shared
// httpchain module: its typed bounds, its exact-origin CORS policy, the
// activity header's validation, the panic report and the refusal an
// over-limit request is answered with. The order they compose in is
// server.go's statement, not theirs.
package middleware
