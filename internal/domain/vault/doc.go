// Package vault owns Hub vault-invitation state and its exact signed decision artifact.
//
// Kind: entity.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 3 here: ErrInvalidVault (the constructor refused its
// input) and the ErrInvalid<Type> parse refusals of the generated enums.
//
// A refused state edge has no client path: it stays a wrapped *transition.Error
// (class 2), matched by errors.Is(err, transition.ErrForbidden), with no package
// sentinel.
package vault
