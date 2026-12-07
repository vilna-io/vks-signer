// Package errorz is the core of a catalog of public errors: sentinels that
// carry a stable machine code, a caller-defined kind and a fixed human
// detail, and that a transport boundary turns into a response.
//
// The package owns the shape and the lookup; the catalog stays with the
// application. An application declares its own [Kind] values and its own
// [ParamKey] vocabulary, then declares one package-level sentinel per public
// failure with [New]:
//
//	const NotFound errorz.Kind = "NotFound"
//
//	var MemberNotFound = errorz.New("member.not_found", NotFound, "member not found")
//
// # Raising
//
// A sentinel is returned wrapped, like any other error. [Error.WithParam] and
// [Error.WithParams] attach runtime context that a boundary may show; both
// return an error that still satisfies [errors.Is] for the sentinel.
// Classification plus a diagnostic cause is [errors.Join] with the sentinel
// first:
//
//	return werr.Wrap(errors.Join(errorz.MemberNotFound, cause))
//
// # Resolving
//
// [Resolve] walks the chain in the order [errors.As] does (the error itself,
// then its wrapped errors, a joined error branch by branch) and answers with
// the first public error it meets. A sentinel carrying params counts as that
// sentinel, so the answer depends on the position in the chain and never on
// whether params were attached. An error with no public error in its chain
// resolves to nil, which keeps a cause chain out of a response.
//
// # Detail text
//
// [Error.Error] returns the detail text exactly as given to [New], for the
// sentinel and for the error [Error.WithParam] returns. Diagnostic context is
// added by wrapping at the call site; it never changes what a sentinel
// reports about itself.
//
// # Registry
//
// Every sentinel created by [New] in the process is recorded. [Registry]
// lists them in creation order, which across packages is package
// initialization order; a test can compare the list with the expected
// vocabulary, which a hand-written list in the test cannot do. Nothing reads
// the registry unless called.
//
// # Bounding params
//
// Params are not bounded automatically. [Cut] is the rune-safe helper for a
// caller that builds a param from input it does not control.
package errorz
