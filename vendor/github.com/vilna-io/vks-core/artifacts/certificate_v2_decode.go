package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
)

// decodeCertificateV2 reads the fields of a layout-2 certificate after its
// version, in the order canonicalV2 writes them. The embedded vault manifest
// may be of either layout. Lists are bounded by what a valid certificate can
// hold: at most MaxLineageLength lineage entries and at most as many key
// attestations as a vault may have participants. A key attestation pair of
// two empty fields decodes to a nil element. Lineage entries are read with
// DecodeLineageEntry, so a decision without an acceptance is refused.
func decodeCertificateV2(dec *canonical.Decoder) (*AccountCertificate, error) {
	var cert AccountCertificate

	cert.Version = AccountCertificateVersion2

	err := decodeCertificateHeader(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateSummary(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateKey(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateV2Holdings(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateActivationTests(dec, &cert)
	if err != nil {
		return nil, err
	}

	cert.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the account certificate decode: %w", ErrInvalid, err)
	}

	return &cert, nil
}

// decodeCertificateV2Holdings reads the previous certificate hash, the
// lineage and the key attestations.
func decodeCertificateV2Holdings(dec *canonical.Decoder, cert *AccountCertificate) error {
	var err error

	cert.PreviousCertificateHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading previous_certificate_hash: %w", ErrInvalid, err)
	}

	elems, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the lineage: %w", ErrInvalid, err)
	}

	cert.Lineage, err = decodeCertificateLineage(elems)
	if err != nil {
		return err
	}

	elems, err = dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the key attestation list: %w", ErrInvalid, err)
	}

	cert.KeyAttestations, err = decodeKeyAttestationPairs(elems)

	return err
}

// decodeCertificateLineage reads the lineage entries. An empty list decodes
// to nil.
func decodeCertificateLineage(elems [][]byte) ([]LineageEntry, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	if len(elems) > MaxLineageLength {
		return nil, fmt.Errorf("%w: the certificate lineage has %d versions, more than %d", ErrInvalid,
			len(elems), MaxLineageLength)
	}

	entries := make([]LineageEntry, len(elems))

	for i, raw := range elems {
		entry, err := DecodeLineageEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("reading lineage version %d: %w", i, err)
		}

		entries[i] = *entry
	}

	return entries, nil
}

// decodeKeyAttestationPairs reads the (canonical, identity signature) pairs
// the key attestations are written as. An empty list decodes to nil, and a
// pair of two empty fields to a nil element.
func decodeKeyAttestationPairs(elems [][]byte) ([]*KeyAttestation, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	if len(elems) > accessrule.MaxParticipants {
		return nil, fmt.Errorf(
			"%w: the certificate carries %d key attestations, more than the %d participants a vault may have",
			ErrInvalid, len(elems), accessrule.MaxParticipants)
	}

	attestations := make([]*KeyAttestation, len(elems))

	for i, raw := range elems {
		pair, err := decodeSignedPair(raw, "key attestation")
		if err != nil {
			return nil, fmt.Errorf("%w: reading key attestation %d: %w", ErrInvalid, i, err)
		}

		if pair.isNilElement() {
			continue
		}

		attestations[i], err = DecodeKeyAttestation(pair.Canonical)
		if err != nil {
			return nil, fmt.Errorf("reading key attestation %d: %w", i, err)
		}

		attestations[i].IdentitySignature = cloneBytes(pair.Signature)
	}

	return attestations, nil
}
