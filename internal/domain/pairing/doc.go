// Package pairing owns the paired-Hub projection, durable session generation
// and relay vocabulary: handshake, heartbeat, error codes and frame classes.
//
// Transport owns session cadence and dispatch; infrastructure maps this domain
// vocabulary to the gRPC channel. This package does not depend on protobuf.
//
// Errors: class 1 sentinels are the ones a caller outside this package branches
// on with errors.Is to choose its answer: ErrEnrollmentTransient,
// ErrTokenMalformed, ErrTokenRefused, ErrIdentityRejected, ErrHubUnavailable,
// ErrHubSubstitution, ErrAlreadyPaired, ErrEnrollmentPending,
// ErrNoPendingEnrollment, ErrEnrollmentExpired, ErrRosterUntrusted,
// ErrDirectoryUnreachable, ErrUnmappableFrame, ErrUndecodableFrame. Class 2
// sentinels name which rule a value broke and are not branched on: the
// ErrInvalid<Type> parse refusals of the generated enums.
package pairing
