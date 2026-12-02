package middleware

import "net/http"

// MaxRequestBodyBytes caps every request at 1 MiB before decoding or password
// hashing. The same bound applies to credential and business requests; escaped
// Unicode passwords can legitimately exceed 16 KiB of JSON.
const MaxRequestBodyBytes int64 = 1 << 20

// LimitRequestBody caps every request body before the generated decoder ever
// reads one.
//
// http.MaxBytesReader rather than a manual io.LimitReader: it also tells the
// server to stop reading the rest of the request, so an oversized body is not
// silently drained after the refusal. The read failure surfaces through ogen's
// own decoder and comes back out of ErrorHandler as this contract's Problem —
// 400, since the contract declares no 413 and the detail is fixed per status
// and derived from nothing the caller sent. What matters is that the body is
// never decoded, so a token inside an oversized body is never parsed, quoted
// or echoed.
//
// It is the OUTERMOST wrapper, outside CORS: a preflight carries no body, and
// a cap that sat inside the CORS handler would still have let the router read
// past it on a route CORS answers itself.
func LimitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)

		next.ServeHTTP(w, r)
	})
}
