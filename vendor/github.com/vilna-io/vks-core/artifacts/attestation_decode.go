package artifacts

// DecodeDKGAttestation reverses DKGAttestation.Canonical using the same field
// decoder as AccountCertificate.DKGAttestations. Retained byte slices are copied.
//
// IdentitySignature is nil because it signs, and is not part of, the canonical
// bytes. Callers must attach the signature and call Verify with the account's
// key profile before trusting the attestation.
//
// Unsupported versions return ErrUnsupported; malformed encodings return
// ErrInvalid. Decoding does not establish validity or authenticity.
func DecodeDKGAttestation(canonicalBytes []byte) (*DKGAttestation, error) {
	return decodeOneDKGAttestation(canonicalBytes)
}
