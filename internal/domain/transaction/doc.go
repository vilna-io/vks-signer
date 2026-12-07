// Package transaction owns signing-intent state and exact decision/result bytes.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrUnsupportedProtocol, ErrIntentInvalid. Class 3
// here: ErrInvalidTransaction (the constructor refused its input), ErrNotFound,
// ErrDecisionConflict, ErrExpired, ErrNotPending, ErrImmutableMismatch,
// ErrUnstorableKind, ErrResultSuperseded, ErrNotApproved, ErrApprovalUnverified,
// ErrReasonMissing, and the ErrInvalid<Type> parse refusals of the generated
// enums.
package transaction
