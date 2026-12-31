package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeCertificateStored reverses CertificateStored.Canonical. It reads the
// version first and refuses any other with ErrUnsupported; anything else
// malformed, including another field count, a field of the wrong width and
// trailing bytes, wraps ErrInvalid.
//
// IdentitySignature is nil because it signs, and is not part of, the
// canonical bytes. Decoding does not establish validity or authenticity:
// callers attach the signature and call Verify before trusting the
// statement.
func DecodeCertificateStored(canonicalBytes []byte) (*CertificateStored, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a certificate stored statement: %w", ErrInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the certificate stored version: %w", ErrInvalid, err)
	}

	if version != CertificateStoredVersion {
		return nil, fmt.Errorf("%w: certificate stored version %d, want %d",
			ErrUnsupported, version, CertificateStoredVersion)
	}

	var stored CertificateStored

	stored.Version = CertificateStoredVersion

	stored.SignerID, err = decodeUUIDField(dec, "certificate stored signer_id")
	if err != nil {
		return nil, err
	}

	stored.AccountID, err = decodeUUIDField(dec, "certificate stored account_id")
	if err != nil {
		return nil, err
	}

	err = decodeCertificateStoredTail(dec, &stored)
	if err != nil {
		return nil, err
	}

	return &stored, nil
}

// decodeCertificateStoredTail reads the key epoch, the certificate hash and
// the time, and finishes the decode.
func decodeCertificateStoredTail(dec *canonical.Decoder, stored *CertificateStored) error {
	var err error

	stored.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the certificate stored key_epoch: %w", ErrInvalid, err)
	}

	stored.CertificateHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the certificate stored certificate_hash: %w", ErrInvalid, err)
	}

	stored.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the certificate stored created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return fmt.Errorf("%w: finishing a certificate stored decode: %w", ErrInvalid, err)
	}

	return nil
}
