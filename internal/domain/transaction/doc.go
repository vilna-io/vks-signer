// Package transaction owns signing-intent state and exact decision/result bytes.
//
// Errors: class 1 sentinels are the ones a caller outside this package branches
// on with errors.Is to choose its answer: ErrUnsupportedProtocol,
// ErrIntentInvalid. Class 2 sentinels name which rule a value broke and are not
// branched on: ErrInvalidTransaction (the constructor refused its input),
// ErrNotFound, ErrDecisionConflict, ErrExpired, ErrNotPending,
// ErrImmutableMismatch, ErrUnstorableKind, ErrResultSuperseded, ErrNotApproved,
// ErrApprovalUnverified, ErrReasonMissing, and the ErrInvalid<Type> parse
// refusals of the generated enums.
package transaction
