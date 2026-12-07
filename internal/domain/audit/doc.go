// Package audit owns the append-only identity-signed audit chain projection.
//
// Errors: class 2 sentinels name which rule a value broke and are not branched
// on: ErrInvalidEvent (the constructor refused its input) and the
// ErrInvalid<Type> parse refusals of the generated enums.
package audit
