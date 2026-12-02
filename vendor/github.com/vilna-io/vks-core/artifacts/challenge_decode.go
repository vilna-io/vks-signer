package artifacts

// DecodeActivationAttestation reverses ActivationAttestation.Canonical using the
// same field decoder as ActivationTest.Attestations. Retained bytes are copied.
//
// IdentitySignature is nil because it is not part of the signed canonical bytes.
// Callers must attach the signature and call Verify before trusting the result.
//
// Unsupported versions return ErrUnsupported; malformed encodings return
// ErrInvalid. Decoding alone does not establish validity or authenticity.
func DecodeActivationAttestation(canonicalBytes []byte) (*ActivationAttestation, error) {
	return decodeOneActivationAttestation(canonicalBytes)
}
