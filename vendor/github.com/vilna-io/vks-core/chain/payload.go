package chain

import "fmt"

// MaxIntentPayloadBytes bounds one complete canonical family payload. HTTP body
// limits are separate: signer ingress also receives intents outside HTTP create.
const MaxIntentPayloadBytes = 1 << 20

// CheckIntentPayload rejects oversized payloads before family decoding. Family
// encoders apply the same inclusive bound to locally constructed intents.
func CheckIntentPayload(payload []byte) error {
	if len(payload) > MaxIntentPayloadBytes {
		return fmt.Errorf("%w: family payload exceeds %d bytes", ErrIntentInvalid, MaxIntentPayloadBytes)
	}

	return nil
}
