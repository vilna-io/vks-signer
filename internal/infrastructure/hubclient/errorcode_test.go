//nolint:testpackage // checks the unexported codes registry against both closed error vocabularies.
package hubclient

import (
	"testing"

	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The mapping must cover both error vocabularies exactly once.
// Round trips over domain codes alone would miss a newly added wire code or a
// duplicate row that silently overwrote another mapping.
func TestTheCodeRegistryCoversBothClosedVocabularies(t *testing.T) {
	t.Parallel()

	// The size pin closes the one hole the two per-code loops below leave
	// open: a row whose product side is a typed pairing.ErrorCode constant
	// that never joined ErrorCodes() would satisfy every per-code assertion
	// (it collides with nothing) and still be a translation the vocabulary
	// does not declare. The table holds exactly the declared codes, so the
	// count must too.
	require.Len(t, codes, len(pairing.ErrorCodes()))

	seenProduct := make(map[pairing.ErrorCode]int, len(codes))
	seenWire := make(map[relayv1.ProtocolErrorCode]int, len(codes))
	for _, pair := range codes {
		seenProduct[pair.product]++
		seenWire[pair.wire]++
	}

	for _, code := range pairing.ErrorCodes() {
		require.Equal(t, 1, seenProduct[code],
			"product code %s must appear in the registry exactly once", code)
	}

	for value := range relayv1.ProtocolErrorCode_name {
		wire := relayv1.ProtocolErrorCode(value)
		require.Equal(t, 1, seenWire[wire],
			"wire code %s must appear in the registry exactly once", wire)
	}
}

// The stream carries only the stream's own codes: a failure of the work a
// frame carries is answered with a SignerAnswer, never with a code.
func TestOnlyStreamCodesAreMapped(t *testing.T) {
	t.Parallel()

	names := make([]string, 0, len(codes))
	for _, pair := range codes {
		names = append(names, pair.wire.String())
	}

	require.ElementsMatch(t, []string{
		"PROTOCOL_ERROR_CODE_UNSPECIFIED",
		"PROTOCOL_ERROR_CODE_CONTROL_OVERLOAD",
		"PROTOCOL_ERROR_CODE_ENVELOPE_REPLAY",
		"PROTOCOL_ERROR_CODE_INVALID_ENVELOPE",
		"PROTOCOL_ERROR_CODE_SESSION_PREEMPTED",
		"PROTOCOL_ERROR_CODE_UNSUPPORTED_PROTOCOL",
		"PROTOCOL_ERROR_CODE_IDENTITY_MISMATCH",
		"PROTOCOL_ERROR_CODE_UNSUPPORTED_MESSAGE",
	}, names)
}
