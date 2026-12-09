// Package httpchain is the canonical net/http middleware chain: trace context,
// hygiene, an access log, admission, a request budget and a panic barrier.
//
// Every middleware has the shape func(http.Handler) http.Handler, so the chain
// composes with any router and with middleware from other packages. The
// intended order, outermost first, is:
//
//  1. [TraceContext]: the inbound trace becomes the request context, so every
//     later step (the access log included) sees it.
//  2. Hygiene: [IdentityHeaders] and [BodyLimit].
//  3. [RequestLogger]: it sits outside the steps that can refuse or fail a
//     request, so the line it writes carries the final status.
//  4. [Admission]: refuses what does not fit, before any work starts.
//  5. [Budget]: gives the rest of the chain a deadline.
//  6. [Recovery]: the panic barrier, innermost, so a recovered panic is
//     answered and logged like any other response.
//
// The package carries no problem bodies, CORS, authentication, idempotency, a
// reverse proxy or server construction. What a refusal or a panic looks like
// to a client is the service's own, injected as a handler.
package httpchain
