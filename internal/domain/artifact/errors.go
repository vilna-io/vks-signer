package artifact

import "errors"

// What this package refuses, and why none of these is an errorz value.
//
// Every one of them classifies an artifact an untrusted Hub put in front of
// this signer, and the answer a caller needs is which of three things is
// wrong — the manifest does not belong here, the manifest's window has
// elapsed, or the certificate did not verify. Each maps to a different V1
// relay ProtocolErrorCode at the transport boundary, and the package that
// decides which situation this is and the worker that decides what the Hub is
// told may not import one another. errors.Is against the sentinel IS the
// classification; there is no second code to keep in step with it.
var (
	// ErrManifestMismatch reports an artifact that is not about the vault, the
	// account, the epoch or the key this signer holds.
	//
	// It is attempt-terminal and permanent. Nothing about a manifest naming
	// somebody else's vault repairs itself, and a retry would put the same
	// bytes through the same comparison.
	ErrManifestMismatch = errors.New("artifact: this artifact does not describe what this signer holds")

	// ErrKeyEpochUnsupported reports an account manifest above key epoch
	// zero. Such a manifest names a later key of an existing account, which
	// this signer never generates. It is always joined with
	// ErrManifestMismatch, whose permanence it shares, and says which of the
	// manifest's defects it is.
	ErrKeyEpochUnsupported = errors.New("artifact: this account manifest names a key epoch above zero")

	// ErrManifestExpired reports a manifest whose own window has elapsed
	// against wall-clock time.
	//
	// vks-core checks the window STRUCTURALLY -- that it ends after it begins
	// -- and deliberately reads no clock, because it is the one module hub and
	// signer execute byte for byte identically. Whether the window has
	// actually elapsed is the caller's job, and this is where the signer does
	// it for an account manifest.
	ErrManifestExpired = errors.New("artifact: this manifest's window has elapsed")

	// ErrCertificateInvalid reports a certificate that failed one of
	// vks-core's own checks, or one of the local checks that ask whether it is
	// about THIS signer's vault, account and key. Nothing is stored and no
	// acceptance is signed.
	ErrCertificateInvalid = errors.New("artifact: this account certificate did not verify")

	// ErrLocalIncomplete reports a CALLER that asked for a certificate to be
	// verified without supplying everything the local half compares against.
	//
	// It is this signer's own defect, not the Hub's, and it fails loudly for
	// the reason an empty comparison always must: a missing public key or
	// address would otherwise make the local checks vacuously true, and the
	// certificate would be accepted as "mine" on the strength of checks that
	// compared nothing.
	ErrLocalIncomplete = errors.New("artifact: the local account this certificate is checked against is incomplete")
)
