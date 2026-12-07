// Package vault owns Hub vault-invitation state and its exact signed decision artifact.
//
// Errors: class 2 sentinels name which rule a value broke and are not branched
// on: ErrInvalidVault (the constructor refused its input) and the
// ErrInvalid<Type> parse refusals of the generated enums.
package vault
