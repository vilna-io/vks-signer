package announcement_responder

import (
	"errors"
	"fmt"

	"github.com/gokern/panics"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Failure wrappers distinguish reconnectable session errors from process
// failures. Unclassified transport errors default to reconnectable; trust,
// mandatory-version, and persisted-invariant failures must be classified
// explicitly by the producer that can identify them.

// processTerminalError marks a failure that must end the signer process. A session
// error is not one of these; a trust failure always is.
type processTerminalError struct{ cause error }

func (e processTerminalError) Error() string { return e.cause.Error() }
func (e processTerminalError) Unwrap() error { return e.cause }

// terminal builds a process-terminal failure. The message is a plain,
// unclassified error: nothing outside endsProcess's own errors.As check ever
// reads this cause (grepped), and it never crosses an HTTP boundary, so it
// carries no errorz classification -- there is no public code for it to keep
// in step with.
func terminal(format string, args ...any) error {
	return processTerminalError{cause: fmt.Errorf(format, args...)} //nolint:err113 // one process-terminal marker.
}

// terminalWrap marks an existing error as process-terminal.
func terminalWrap(cause error) error {
	return processTerminalError{cause: cause}
}

// endsProcess reports whether err must end the process rather than the
// session.
//
// A recovered panic always does, and that check comes first: a panic inside a
// session task is a bug in this process, and converting it into ordinary
// reconnect noise would hide it behind an infinite retry loop that looks like
// an unreachable Hub. panics.Is finds a panic
// contained anywhere in a joined error, which is what the inner task group
// hands back.
func endsProcess(err error) bool {
	if err == nil {
		return false
	}

	if panics.Is(err) {
		return true
	}

	var marked processTerminalError

	return errors.As(err, &marked)
}

// relayCodeFor and errorFromRelayCode map local failures to and from the
// closed pairing.ErrorCode vocabulary. hubclient owns protobuf conversion;
// this layer must not duplicate that generated-wire mapping.
//
// Unknown local failures become retryable CONTROL_OVERLOAD, not an
// attempt-terminal verdict.
//
//nolint:revive // one arm per V1 code; a map would hide which codes this table deliberately covers.
func relayCodeFor(err error) pairing.ErrorCode {
	switch {
	case errors.Is(err, pairing.ErrUndecodableFrame), errors.Is(err, errorz.CeremonyInvalidEnvelope):
		return pairing.ErrorInvalidEnvelope
	case errors.Is(err, errorz.CeremonyStaleAttempt):
		return pairing.ErrorStaleAttempt
	case errors.Is(err, errorz.CeremonyExpired):
		return pairing.ErrorAttemptExpired
	case errors.Is(err, errorz.CeremonyEnvelopeReplay):
		return pairing.ErrorEnvelopeReplay
	case errors.Is(err, errorz.CeremonyNativeStateLost):
		return pairing.ErrorNativeStateLost
	case errors.Is(err, errorz.CeremonyPublicKeyMismatch):
		return pairing.ErrorPublicKeyMismatch
	case errors.Is(err, errSessionSuperseded):
		return pairing.ErrorSessionPreempted
	case errors.Is(err, errorz.CeremonyUnsupportedProtocol):
		return pairing.ErrorUnsupportedProtocol
	case errors.Is(err, errorz.CeremonyIdentityMismatch):
		return pairing.ErrorIdentityMismatch
	case errors.Is(err, errorz.AccountStateInvalid):
		return pairing.ErrorAccountStateInvalid
	default:
		return pairing.ErrorControlOverload
	}
}

// errorFromRelayCode maps an incoming protocol code to a local cause.
// ErrorControlOverload has no terminal cause. Unspecified or unknown codes
// map defensively to BackendFailure; the wire adapter normally rejects them
// before this layer.
//
//nolint:revive // one arm per V1 code; a map would hide which codes this table deliberately covers.
func errorFromRelayCode(code pairing.ErrorCode) error {
	switch code {
	case pairing.ErrorControlOverload:
		return nil
	case pairing.ErrorStaleAttempt:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyStaleAttempt)
	case pairing.ErrorAttemptExpired:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyExpired)
	case pairing.ErrorEnvelopeReplay:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyEnvelopeReplay)
	case pairing.ErrorInvalidEnvelope:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyInvalidEnvelope)
	case pairing.ErrorNativeStateLost:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyNativeStateLost)
	case pairing.ErrorPublicKeyMismatch:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyPublicKeyMismatch)
	case pairing.ErrorSessionPreempted:
		return fmt.Errorf("%s: %w", code, errSessionSuperseded)
	case pairing.ErrorUnsupportedProtocol:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyUnsupportedProtocol)
	case pairing.ErrorIdentityMismatch:
		return fmt.Errorf("%s: %w", code, errorz.CeremonyIdentityMismatch)
	case pairing.ErrorAccountStateInvalid:
		return fmt.Errorf("%s: %w", code, errorz.AccountStateInvalid)
	case pairing.ErrorIntentInvalid:
		// Invalid intent bytes are permanent, not retryable or lost computation;
		// classify them as a stale attempt locally.
		return fmt.Errorf("%s: %w", code, errorz.CeremonyStaleAttempt)
	case pairing.ErrorUnspecified:
		fallthrough
	default:
		return fmt.Errorf("relay code %s is outside the V1 contract: %w", code, errorz.BackendFailure)
	}
}
