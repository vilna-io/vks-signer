// Package audit owns the append-only identity-signed audit chain projection.
//
// Kind: fact.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 3 here: ErrInvalidEvent (the constructor refused its
// input) and the ErrInvalid<Type> parse refusals of the generated enums.
package audit
