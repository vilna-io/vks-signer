package hubclient

import (
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// codes pairs the two closed vocabularies. One table serves both directions,
// so a code cannot be mapped one way and forgotten the other -- the failure a
// pair of hand-written switches produces, and the one the completeness test
// beside this file would then have to catch twice.
//
//nolint:gochecknoglobals // an immutable translation table between two closed enums.
var codes = []struct {
	product pairing.ErrorCode
	wire    relayv1.ProtocolErrorCode
}{
	{pairing.ErrorUnspecified, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSPECIFIED},
	{pairing.ErrorControlOverload, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_CONTROL_OVERLOAD},
	{pairing.ErrorStaleAttempt, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT},
	{pairing.ErrorAttemptExpired, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ATTEMPT_EXPIRED},
	{pairing.ErrorEnvelopeReplay, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ENVELOPE_REPLAY},
	{pairing.ErrorInvalidEnvelope, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_INVALID_ENVELOPE},
	{pairing.ErrorNativeStateLost, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_NATIVE_STATE_LOST},
	{pairing.ErrorPublicKeyMismatch, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_PUBLIC_KEY_MISMATCH},
	{pairing.ErrorSessionPreempted, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_SESSION_PREEMPTED},
	{pairing.ErrorUnsupportedProtocol, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSUPPORTED_PROTOCOL},
	{pairing.ErrorIdentityMismatch, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_IDENTITY_MISMATCH},
	{pairing.ErrorAccountStateInvalid, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ACCOUNT_STATE_INVALID},
	{pairing.ErrorIntentInvalid, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_INTENT_INVALID},
}

func encodeErrorCode(code pairing.ErrorCode) *relayv1.ProtocolErrorCode {
	for _, pair := range codes {
		if pair.product == code {
			return pair.wire.Enum()
		}
	}

	return relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSPECIFIED.Enum()
}

// decodeErrorCode refuses a code outside the closed set rather than folding it
// into "unspecified": every V1 code names the action its receiver must take,
// so a code with no action is a contract this signer does not implement, and
// silently downgrading it would take an unknown action instead of none.
//
// UNSPECIFIED itself is refused for exactly the same reason, and that is the
// one arm worth spelling out: it is the proto3 zero value, so it is also what
// an error frame whose code field was never set looks like on the wire. It
// names no action, so an error frame carrying it is a frame this signer cannot
// act on -- an invalid frame, not a peer condition.
func decodeErrorCode(wire relayv1.ProtocolErrorCode) (pairing.ErrorCode, error) {
	if wire == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSPECIFIED {
		return pairing.ErrorUnspecified, unmappable("protocol error frame carries no code")
	}

	for _, pair := range codes {
		if pair.wire == wire {
			return pair.product, nil
		}
	}

	return pairing.ErrorUnspecified, unmappable("protocol error code %d is not in the V1 contract", wire)
}
