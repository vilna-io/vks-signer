// Package rpcsource describes a blockchain RPC source this signer reads from: the stored
// source with its sealed configuration, the plain configuration an operator submits and the
// binding of a source to a signer and chain.
//
// Kind: value object.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 1 here: Validate wraps errorz.RequestInvalid for a chain
// identifier, endpoint or header that does not pass. The package declares no
// sentinel of its own.
package rpcsource
