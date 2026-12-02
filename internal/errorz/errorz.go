// Package errorz defines the errors this service reports on its own surfaces.
//
// Each error is a sentinel with a stable code (e.g. "signer.name_required")
// that clients match on, a Kind that fixes the HTTP status, and a curated
// detail written once here rather than at every failure site. Codes are
// entity.reason, one file per entity, and the registry's shape is pinned by
// the package's own tests.
//
// Usage:
//
//	// Define (in errorz/pairing.go)
//	var PairingExpired = New("pairing.expired", Precondition, "the enrollment window has closed")
//
//	// Raise, keeping any local context for the logs
//	return fmt.Errorf("redeeming the token: %w", errorz.PairingExpired)
//
//	// Resolve at a boundary
//	resolved := errorz.Resolve(err)
//
// Resolve answers nil for anything that is not an errorz value, so no cause
// chain ever reaches a client through the resolver — an unwrapped cause is
// exactly where a secret leaks into a response.
package errorz

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
)

// Kind determines the HTTP status a failure of this kind answers with. The
// first four are Vilna's; Unavailable and Internal are this project's own
// additions for work this service shed and for failures it could not
// classify.
type Kind string

const (
	Unauthenticated Kind = "Unauthenticated" // 401
	Forbidden       Kind = "Forbidden"       // 403
	InvalidArgument Kind = "InvalidArgument" // 400
	NotFound        Kind = "NotFound"        // 404
	Precondition    Kind = "Precondition"    // 422, as in vilna-api
	Conflict        Kind = "Conflict"        // 409
	Unavailable     Kind = "Unavailable"     // 503
	Internal        Kind = "Internal"        // 500
)

// Status is the HTTP status a Kind answers with. The set is closed and the
// default panics rather than answering a client with an unremarkable 500:
// reaching it means a Kind was invented without a status decision, which is
// a bug in this file, not a client error.
func (k Kind) Status() int {
	switch k {
	case Unauthenticated:
		return http.StatusUnauthorized
	case Forbidden:
		return http.StatusForbidden
	case InvalidArgument:
		return http.StatusBadRequest
	case NotFound:
		return http.StatusNotFound
	case Precondition:
		return http.StatusUnprocessableEntity
	case Conflict:
		return http.StatusConflict
	case Unavailable:
		return http.StatusServiceUnavailable
	case Internal:
		return http.StatusInternalServerError
	default:
		panic("unsupported errorz.Kind: " + string(k))
	}
}

// Error is a sentinel public error, declared as a package-level var in the
// entity files. Its detail is the message a client reads, so it is written
// for the client, not the log.
type Error struct {
	code   string
	kind   Kind
	detail string
}

// registry is every sentinel New has ever created, and the mutex guards it.
// Every call is a package-level var initialiser, which runs single-threaded,
// but New is exported and the lock costs nothing at init time.
var (
	registryMu sync.Mutex
	registry   []*Error
)

// New creates a public error definition AND records it in the package
// registry.
//
// The registration is what makes the vocabulary's completeness testable. A
// hand-written list in the test file can only fail for a code somebody
// remembered to add to it, so it agrees with whatever the entity files happen
// to declare — the tautology a closed vocabulary most invites. Registry is
// filled by the declaration itself, so the test compares what the package
// really declares against a fixed expected set, and an omission and an
// unannounced addition both fail.
func New(code string, kind Kind, detail string) *Error {
	value := &Error{code: code, kind: kind, detail: detail}

	registryMu.Lock()
	defer registryMu.Unlock()

	registry = append(registry, value)

	return value
}

// Registry returns every sentinel this package declares, in declaration
// order. The slice is a copy: a caller that appended to it would corrupt the
// list the completeness test reads.
func Registry() []*Error {
	registryMu.Lock()
	defer registryMu.Unlock()

	return slices.Clone(registry)
}

func (e *Error) Error() string { return e.detail }
func (e *Error) Code() string  { return e.code }
func (e *Error) Kind() Kind    { return e.kind }

// WithParam returns an error wrapping this sentinel with one runtime
// parameter. The sentinel identity survives, so errors.Is keeps classifying
// the failure while the parameter carries what varied between instances.
func (e *Error) WithParam(key ParamKey, value string) error {
	return &withParams{
		sentinel: e,
		params:   map[ParamKey]string{key: value},
	}
}

// withParams wraps a sentinel with runtime parameters.
type withParams struct {
	sentinel *Error
	params   map[ParamKey]string
}

func (w *withParams) Error() string { return w.sentinel.detail }
func (w *withParams) Unwrap() error { return w.sentinel }

// Resolved holds everything a boundary needs to answer one failure.
type Resolved struct {
	Code   string              // "signer.name_required"
	Kind   Kind                // Precondition
	Detail string              // the sentinel's curated detail
	Params map[ParamKey]string // runtime params from WithParam
}

// Resolve extracts the public error metadata from a chain. Anything that is
// not an errorz value resolves to nil: storage.failure or backend.failure is
// the caller's choice to substitute, and Resolve returning nil is what keeps
// the cause chain out of that decision.
func Resolve(err error) *Resolved {
	if params, ok := errors.AsType[*withParams](err); ok {
		return &Resolved{
			Code:   params.sentinel.code,
			Kind:   params.sentinel.kind,
			Detail: params.sentinel.detail,
			Params: maps.Clone(params.params),
		}
	}

	if sentinel, ok := errors.AsType[*Error](err); ok {
		return &Resolved{
			Code:   sentinel.code,
			Kind:   sentinel.kind,
			Detail: sentinel.detail,
			Params: map[ParamKey]string{},
		}
	}

	return nil
}

// RequestInvalid is the one code that belongs to no entity: the transport's
// own refusal of a body it could not decode. It lives here, beside the core,
// rather than in an entity file that would have to invent a subject for it.
var RequestInvalid = New("request.invalid", InvalidArgument, "the request could not be decoded")
