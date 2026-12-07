package errorz

import "errors"

// Resolved is what a transport needs to answer one failure.
type Resolved struct {
	Code   string              // the definition's machine identifier
	Kind   Kind                // the definition's kind
	Detail string              // the definition's detail text
	Params map[ParamKey]string // runtime params; never nil, owned by the caller
}

// Resolve returns the first public error in err's chain, in the order
// [errors.As] visits it: err itself, then what it wraps, a joined error
// branch by branch. An error with params counts as its definition. It
// returns nil when the chain holds no public error.
//
// The result is a fresh value: the caller may modify Params.
func Resolve(err error) *Resolved {
	r, ok := errors.AsType[resolvable](err)
	if !ok {
		return nil
	}

	return r.resolved()
}
