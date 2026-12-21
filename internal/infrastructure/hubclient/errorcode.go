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
	{pairing.ErrorUnsupportedMessage, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSUPPORTED_MESSAGE},
}

func encodeErrorCode(code pairing.ErrorCode) *relayv1.ProtocolErrorCode {
	for _, pair := range codes {
		if pair.product == code {
			return pair.wire.Enum()
		}
	}

	return relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSPECIFIED.Enum()
}

// decodeErrorCode reads a received code. A code outside this build's table is
// carried as its number, which pairing reads as unknown: the wire set only
// grows, and a later contract's code is logged and otherwise ignored, never a
// reason to refuse the frame.
//
// UNSPECIFIED alone is refused. It is the proto3 zero value, so it is what an
// error frame whose code was never set looks like, and the contract rejects
// it: it names nothing, not even an unknown condition.
func decodeErrorCode(wire relayv1.ProtocolErrorCode) (pairing.ErrorCode, error) {
	if wire == relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_UNSPECIFIED {
		return pairing.ErrorUnspecified, undecodable("protocol error frame carries no code")
	}

	for _, pair := range codes {
		if pair.wire == wire {
			return pair.product, nil
		}
	}

	// A negative wire value wraps to a number no build declares, which still
	// reads as unknown.
	return pairing.ErrorCode(wire), nil
}
