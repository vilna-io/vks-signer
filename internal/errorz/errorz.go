// Package errorz defines the errors this service reports on its own surfaces.
//
// Each error is a sentinel with a stable code (e.g. "signer.name_required")
// that clients match on, a Kind that fixes the HTTP status, and a curated
// detail written once here rather than at every failure site. Codes are
// entity.reason, one file per entity, and the registry's shape is pinned by
// the package's own tests. The shape of an error, the lookup and the registry
// live in github.com/gokern/errorz; this package keeps what the service owns:
// the Kind set, the param keys and the sentinels. The aliases let every
// sentinel file and the transport resolver say errorz.Error and errorz.Resolve
// without importing the core a second time.
//
// Usage:
//
//	// Define (in errorz/pairing.go)
//	var PairingExpired = New("pairing.expired", Precondition, "the enrollment window has closed")
//
//	// Raise, wrapped at the origin so the chain carries the stack
//	return werr.Wrapf(errorz.PairingExpired, "redeeming the token")
//
//	// Resolve at a boundary
//	resolved := errorz.Resolve(err)
//
// Resolve answers nil for anything that is not an errorz value, so no cause
// chain ever reaches a client through the resolver — an unwrapped cause is
// exactly where a secret leaks into a response.
package errorz

import core "github.com/gokern/errorz"

type (
	// Error is a sentinel public error, declared as a package-level var in the
	// entity files. Its detail is the message a client reads, so it is written
	// for the client, not the log.
	Error = core.Error

	// Kind determines the HTTP status a failure of this kind answers with; the
	// transport owns the mapping.
	Kind = core.Kind

	// ParamKey names a runtime parameter an error can carry beside its code.
	ParamKey = core.ParamKey

	// Resolved holds everything a boundary needs to answer one failure.
	Resolved = core.Resolved
)

// The first four kinds come from the shared core library; Unavailable and Internal are this
// project's own additions for work this service shed and for failures it could
// not classify.
const (
	Unauthenticated Kind = "Unauthenticated" // 401
	Forbidden       Kind = "Forbidden"       // 403
	InvalidArgument Kind = "InvalidArgument" // 400
	NotFound        Kind = "NotFound"        // 404
	Precondition    Kind = "Precondition"    // 422
	Conflict        Kind = "Conflict"        // 409
	Unavailable     Kind = "Unavailable"     // 503
	Internal        Kind = "Internal"        // 500
)

// New creates a public error definition AND records it in the registry of the
// core, which is what makes the vocabulary's completeness testable: the test
// compares what the package really declares against a fixed expected set, so
// an omission and an unannounced addition both fail.
func New(code string, kind Kind, detail string) *Error {
	return core.New(code, kind, detail)
}

// Resolve returns the first public error in the chain, or nil when the chain
// holds none. Nil is what keeps the cause chain out of the caller's choice of
// a substitute such as backend.failure.
func Resolve(err error) *Resolved {
	return core.Resolve(err)
}

// RequestInvalid is the one code that belongs to no entity: the transport's
// own refusal of a body it could not decode. It lives here, beside the core,
// rather than in an entity file that would have to invent a subject for it.
var RequestInvalid = New("request.invalid", InvalidArgument, "the request could not be decoded")
