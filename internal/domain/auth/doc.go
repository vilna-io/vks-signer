// Package auth owns local operator identities, session snapshots and
// credential policy. The credential capability ports live with their consumer
// in the application layer. It performs no storage or cryptographic work.
//
// Kind: entity.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrNotFound, ErrOwnerProtected, ErrLoginConflict,
// ErrInvalidInput, ErrUnauthorized, ErrForbidden, ErrStateConflict,
// ErrPolicyInvalid, ErrPasswordInvalid. Class 3 here: the ErrInvalid<Type> parse
// refusals of the generated enums.
package auth
