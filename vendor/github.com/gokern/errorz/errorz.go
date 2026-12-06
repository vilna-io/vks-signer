package errorz

import (
	"maps"
	"slices"
	"sync"
)

// Kind classifies a public error for the transport that renders it. The
// package attaches no meaning to a value: the set, and what each member maps
// to, belongs to the application.
type Kind string

// ParamKey names a runtime parameter of a public error. The vocabulary of
// keys belongs to the application.
type ParamKey string

// Error is a public error definition: a stable code, a kind and a detail
// text. It is declared once as a package-level variable with [New] and is
// immutable afterwards.
type Error struct {
	code   string
	kind   Kind
	detail string
}

// resolvable is implemented by every error this package produces; [Resolve]
// finds the first such error in a chain with a single lookup.
type resolvable interface {
	error

	resolved() *Resolved
}

//nolint:gochecknoglobals // the registry is the package's one piece of shared state, guarded by registryMu
var (
	registryMu sync.Mutex
	registry   []*Error
)

// New returns a public error definition and records it in the registry.
// The code is the frozen machine identifier, the detail the English text
// that [Error.Error] reports.
func New(code string, kind Kind, detail string) *Error {
	def := &Error{code: code, kind: kind, detail: detail}

	registryMu.Lock()
	defer registryMu.Unlock()

	registry = append(registry, def)

	return def
}

// Registry returns every definition created by [New], in creation order. The
// slice is a copy. Intended for tests that pin the vocabulary.
func Registry() []*Error {
	registryMu.Lock()
	defer registryMu.Unlock()

	return slices.Clone(registry)
}

// Error returns the detail text.
func (e *Error) Error() string { return e.detail }

// Code returns the machine identifier.
func (e *Error) Code() string { return e.code }

// Kind returns the kind the definition was created with.
func (e *Error) Kind() Kind { return e.kind }

// WithParam returns an error that wraps e with one runtime parameter.
func (e *Error) WithParam(key ParamKey, value string) error {
	return &paramsError{sentinel: e, params: map[ParamKey]string{key: value}}
}

// WithParams returns an error that wraps e with runtime parameters. The map
// is copied, so the caller may reuse it; nil and empty maps are the same as
// no parameters.
func (e *Error) WithParams(params map[ParamKey]string) error {
	cp := make(map[ParamKey]string, len(params))
	maps.Copy(cp, params)

	return &paramsError{sentinel: e, params: cp}
}

func (e *Error) resolved() *Resolved {
	return &Resolved{Code: e.code, Kind: e.kind, Detail: e.detail, Params: map[ParamKey]string{}}
}

// paramsError is a definition plus the params of one occurrence. Unwrap
// returns the definition, so [errors.Is] and [errors.As] see it.
type paramsError struct {
	sentinel *Error
	params   map[ParamKey]string
}

func (w *paramsError) Error() string { return w.sentinel.detail }
func (w *paramsError) Unwrap() error { return w.sentinel }

func (w *paramsError) resolved() *Resolved {
	return &Resolved{
		Code:   w.sentinel.code,
		Kind:   w.sentinel.kind,
		Detail: w.sentinel.detail,
		Params: maps.Clone(w.params),
	}
}
