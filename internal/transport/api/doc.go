// Package api assembles the signer HTTP surface: the generated router around
// the handlers, behind the middleware chain, with every refusal written as
// Problem+JSON. The work itself lives in its five subpackages — handlers,
// decode, encode, middleware and problem — and this root holds only the
// composition.
package api
