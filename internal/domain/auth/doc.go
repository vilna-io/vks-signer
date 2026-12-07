// Package auth owns local operator identities, session snapshots and
// credential policy. The credential capability ports live with their consumer
// in the application layer. It performs no storage or cryptographic work.
//
// Errors: class 1 sentinels are the ones a caller outside this package branches
// on with errors.Is to choose its answer: ErrNotFound, ErrOwnerProtected,
// ErrLoginConflict, ErrInvalidInput, ErrUnauthorized, ErrForbidden,
// ErrStateConflict, ErrPolicyInvalid, ErrPasswordInvalid. Class 2 sentinels name
// which rule a value broke and are not branched on: the ErrInvalid<Type> parse
// refusals of the generated enums.
package auth
