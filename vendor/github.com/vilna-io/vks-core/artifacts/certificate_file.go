package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// CertificateFileVersion is the only version of the certificate container
// this package writes. It is the container's own version, independent of
// AccountCertificateVersion: the certificate is an artifact whose bytes are
// hashed and signed over, this is the envelope it is stored and shipped in,
// and the two can change for entirely different reasons.
const CertificateFileVersion uint64 = 1

// EncodeFile returns the full-fidelity transport and storage container for a
// certificate, including acceptances.
//
// It exists because Canonical is deliberately lossy in exactly one place.
// Canonical excludes Acceptances so that CertificateAcceptance.CertificateHash
// -- the certificate's own Hash() -- is computable before the first
// acceptance exists to sign over (see Canonical's doc comment). A file that
// stored Canonical alone would therefore drop every acceptance, and a
// certificate read back from it would fail Verify's checks 14 and 15. This
// container carries them.
//
// The layout is three canonical fields and nothing else:
//
//  1. Uint64(CertificateFileVersion)
//  2. Nested(c.Canonical())
//  3. Repeated over the acceptances, each Nested as the pair
//     (acceptance.Canonical(), acceptance.IdentitySignature)
//
// That pair is the shape the CertificateAcceptance frame of relay V1
// (vks.relay.v1, module vks-proto/vks/relay) already uses, so a file and a
// wire frame carry an acceptance the same way rather than two ways.
//
// The container is NOT hashed and NOT signed, and it has no domain separator
// of its own: ADR-003's artifact domains stand as they are.
// Nothing needs one. The certificate's identity is still Hash() over
// Canonical(), each acceptance's signature still stands over its own
// canonical bytes, and Verify's check 15 still binds the two together -- a
// container is a way of holding those bytes, not a new claim about them. A
// domain here would be one more separator protecting nothing, and a hash
// here would be a second identity for one certificate.
//
// A nil element of Acceptances is written as a pair of two empty fields,
// never dereferenced, the same way Canonical writes a nil attestation: this
// method has no error return and must stay total on any value a caller holds.
// Those two empty fields are also what DecodeAccountCertificateFile reads back
// as a nil element, since no acceptance encodes to zero bytes.
func (c *AccountCertificate) EncodeFile() []byte {
	return canonical.New().
		Uint64(CertificateFileVersion).
		Nested(c.Canonical()).
		Repeated(len(c.Acceptances), func(i int, sub *canonical.Encoder) {
			acc := c.Acceptances[i]

			accCanonical, signature := []byte(nil), []byte(nil)
			if acc != nil {
				accCanonical, signature = acc.Canonical(), acc.IdentitySignature
			}

			sub.Nested(canonical.New().
				Bytes(accCanonical).
				Bytes(signature).
				Finish())
		}).
		Finish()
}

// DecodeAccountCertificateFile reverses EncodeFile: container bytes in, a whole
// certificate out, acceptances included. The certificate it returns verifies
// exactly as the one that was written -- Canonical byte for byte, the same
// Hash, and the same fifteen checks.
//
// Everything DecodeAccountCertificate's doc comment says about strictness holds
// here too, and this function adds the container's own version refusal: the
// field order below is version 1's, so a foreign container version is
// refused with ErrUnsupported rather than read as if the fields
// still meant what they mean here. A version refusal from further in --
// the certificate's, a nested attestation's, the embedded configuration's --
// arrives with its own code intact rather than flattened into a shape
// complaint.
//
// The bytes are untrusted: an operator may hand this decoder a file they
// received from somebody else. Nothing here panics on any input, and a
// truncated container is refused by the framing before any field of the
// certificate inside it is interpreted -- the certificate is one
// length-prefixed field, so its bytes are either all present or the frame is
// rejected. No partially-decoded certificate is ever returned: every error
// path returns a nil certificate.
func DecodeAccountCertificateFile(container []byte) (*AccountCertificate, error) {
	dec, err := canonical.NewDecoder(container)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a certificate file: %w", ErrInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the certificate file version: %w", ErrInvalid, err)
	}

	if version != CertificateFileVersion {
		return nil, fmt.Errorf(
			"%w: certificate file version %d, want %d", ErrUnsupported, version, CertificateFileVersion)
	}

	body, err := dec.Nested()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the certificate body: %w", ErrInvalid, err)
	}

	cert, err := DecodeAccountCertificate(body)
	if err != nil {
		return nil, fmt.Errorf("reading the certificate body: %w", err)
	}

	err = decodeFileAcceptances(dec, cert)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the certificate file decode: %w", ErrInvalid, err)
	}

	return cert, nil
}

// decodeFileAcceptances reads the acceptance list that closes a container
// into cert.
func decodeFileAcceptances(dec *canonical.Decoder, cert *AccountCertificate) error {
	elems, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the acceptance list: %w", ErrInvalid, err)
	}

	cert.Acceptances, err = decodeCertificateAcceptances(elems)

	return err
}
