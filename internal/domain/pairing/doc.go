// Package pairing owns the paired-Hub projection, durable session generation
// and relay vocabulary: handshake, heartbeat, stream error codes, node answers and frame classes.
//
// Kind: fact.
//
// Transport owns session cadence and dispatch; infrastructure maps this domain
// vocabulary to the gRPC channel. This package does not depend on protobuf.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrEnrollmentTransient, ErrTokenMalformed,
// ErrTokenRefused, ErrIdentityRejected, ErrHubUnavailable, ErrHubSubstitution,
// ErrAlreadyPaired, ErrEnrollmentPending, ErrNoPendingEnrollment,
// ErrEnrollmentExpired, ErrRosterUntrusted, ErrDirectoryUnreachable,
// ErrUnmappableFrame, ErrUndecodableFrame. Class 3 here: ErrInvalidAnswer, and
// the ErrInvalid<Type> parse refusals of the generated enums.
package pairing
