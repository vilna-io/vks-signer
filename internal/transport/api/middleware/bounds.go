package middleware

import "time"

// MaxRequestBodyBytes caps every request at 1 MiB before decoding or password
// hashing. The same bound applies to credential and business requests; escaped
// Unicode passwords can legitimately exceed 16 KiB of JSON. An oversize body
// fails the generated decoder's read and is answered with the contract's fixed
// 400, since the contract declares no 413 and the detail is derived from
// nothing the caller sent.
const MaxRequestBodyBytes int64 = 1 << 20

// RequestTimeout is the handler budget passed by the composition root.
// Socket deadlines alone do not cancel a handler blocked on database or network
// work; this budget must propagate through the request context.
type RequestTimeout time.Duration

// MaxInFlight is how many requests this API works on at once; the rest are
// refused immediately with 503 rather than queued behind the ones already
// running. Refusing rather than queuing matters because a queued caller is
// already holding a connection open against a deadline of its own — a refused
// one learns immediately instead of by timeout.
//
// Plain data, the same shape as RequestTimeout, so transport never imports
// internal/config.
type MaxInFlight int
