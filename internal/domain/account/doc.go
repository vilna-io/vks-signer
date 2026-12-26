// Package account owns signer account state and its immutable epoch axis.
//
// Kind: entity.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrManifestFamilyUnknown, ErrAttemptNotFound,
// ErrAttemptConflict, ErrAttemptNotRemintable, ErrAttemptStillLive,
// ErrCertificateConflict, ErrMaterialUnusable,
// ErrTransferEpochRefused. Class 3 here: ErrInvalidAttempt,
// ErrInvalidEpoch, ErrInvalidMaterial (a constructor refused data the database
// or transport already validated), ErrCertificateInvalid, ErrUncappedDeadline,
// ErrReasonMismatch, ErrNoCertifiedState (a caller asked for the current
// certificate among none), ErrCertificatesConflict (a defect of the node's own
// storage), and the ErrInvalid<Type> parse refusals of the generated enums.
//
// A refused state edge has no client path: it stays a wrapped *transition.Error
// (class 2), matched by errors.Is(err, transition.ErrForbidden), with no package
// sentinel.
package account
