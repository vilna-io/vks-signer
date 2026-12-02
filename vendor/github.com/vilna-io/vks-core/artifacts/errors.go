package artifacts

import "errors"

// The four error classes every artifact in this package reports. They are
// sentinels, not codes: a caller branches with errors.Is, and the artifact
// that refused wraps its own reason behind them, so what exactly went wrong
// stays in the message and in the chain while the class stays comparable
// across a process boundary (design D11 -- vks-core carries no codes).
//
// Four rather than one because hub and signer act differently on each. An
// artifact that does not decode or does not validate is permanently
// unusable; a version nobody speaks is a deployment mismatch; a signature
// that does not verify may be an attack. There is deliberately no separate
// class for "decoded but out of date": whether a window has elapsed is the
// caller's clock, not this package's (see TransactionIntent.Validate).
var (
	// ErrInvalid is every shape and content refusal: a field that does not
	// decode, a hash that is not the right length, a required id that is
	// nil, a timestamp ordering that cannot be.
	ErrInvalid = errors.New("artifact is invalid")

	// ErrUnsupported is every version and vocabulary refusal: an artifact
	// layout version this build does not speak, a suite whose curve or
	// scheme does not match, an address format outside its family.
	ErrUnsupported = errors.New("artifact declares something this build does not support")

	// ErrSignatureInvalid is every signature and attestation failure,
	// including a broken audit chain: a chain is a signer's signed
	// statement about its own history, so a gap in it is a signature
	// problem, not a shape problem.
	ErrSignatureInvalid = errors.New("artifact signature does not verify")

	// ErrIntentInvalid belongs to TransactionIntent alone. It is separate
	// from ErrInvalid because a manager's refusal of a transaction and a
	// hub's refusal of a malformed manifest are different events for
	// everyone downstream.
	ErrIntentInvalid = errors.New("transaction intent is invalid")
)
