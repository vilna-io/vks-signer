package support

import "errors"

// The error classes this package reports. They are sentinels: a caller
// branches with errors.Is, and the failing function wraps its own reason
// behind them.
var (
	// ErrInvalid is every shape and content refusal: a string or field that
	// does not parse or does not validate.
	ErrInvalid = errors.New("support data is invalid")

	// ErrUnsupported is every version and vocabulary refusal: a layout
	// version this build does not speak.
	ErrUnsupported = errors.New("support data declares something this build does not support")

	// ErrSignatureInvalid is every signature failure.
	ErrSignatureInvalid = errors.New("support signature does not verify")
)
