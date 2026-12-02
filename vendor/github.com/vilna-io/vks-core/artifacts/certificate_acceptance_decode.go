package artifacts

// DecodeCertificateAcceptance reverses CertificateAcceptance.Canonical using the
// same field decoder as AccountCertificate.Acceptances. Retained bytes are copied.
//
// IdentitySignature is nil because it is not part of the signed canonical bytes.
// Callers must attach the signature, call Verify, and compare CertificateHash
// with the expected certificate before accepting the result.
//
// Unsupported versions return ErrUnsupported; malformed encodings return
// ErrInvalid. Decoding alone does not establish validity or authenticity.
func DecodeCertificateAcceptance(canonicalBytes []byte) (*CertificateAcceptance, error) {
	return decodeOneCertificateAcceptance(canonicalBytes)
}
