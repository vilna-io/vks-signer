// Package account owns signer account state and its immutable epoch axis.
//
// Errors: class 1 sentinels are the ones a caller outside this package branches
// on with errors.Is to choose its answer: ErrManifestFamilyUnknown,
// ErrAttemptNotFound, ErrAttemptConflict, ErrAttemptNotRemintable,
// ErrAttemptStillLive, ErrCertificateConflict, ErrMaterialUnusable. Class 2
// sentinels name which rule a value broke and are not branched on:
// ErrInvalidAttempt, ErrInvalidEpoch, ErrInvalidMaterial (a constructor refused
// its input), ErrCertificateInvalid, ErrUncappedDeadline, ErrReasonMismatch, and
// the ErrInvalid<Type> parse refusals of the generated enums.
package account
