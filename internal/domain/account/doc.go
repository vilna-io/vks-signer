// Package account owns signer account state and its immutable epoch axis.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrManifestFamilyUnknown, ErrAttemptNotFound,
// ErrAttemptConflict, ErrAttemptNotRemintable, ErrAttemptStillLive,
// ErrCertificateConflict, ErrMaterialUnusable. Class 3 here: ErrInvalidAttempt,
// ErrInvalidEpoch, ErrInvalidMaterial (a constructor refused data the database
// or transport already validated), ErrCertificateInvalid, ErrUncappedDeadline,
// ErrReasonMismatch, and the ErrInvalid<Type> parse refusals of the generated
// enums.
package account
