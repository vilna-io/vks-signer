package backup

import (
	"bytes"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/canonical"
)

// attestationFields is how many fields one attestation of a result carries.
const attestationFields = 3

// SignedAttestation is one holder's signed backup attestation as a round's
// result carries it: the canonical attestation, the identity signature over
// it and the identity public key the hub says signed it. The node checks the
// key against the fingerprint its own vault version records before the
// signature counts.
type SignedAttestation struct {
	Canonical         []byte
	IdentitySignature []byte
	IdentityPublicKey []byte
}

// EncodeResult returns the bytes a confirmed round's result is stored as: a
// canonical list of the attestations in their order, each as its three
// fields. The result shares no memory with the attestations.
func EncodeResult(attestations []SignedAttestation) []byte {
	return canonical.New().
		Repeated(len(attestations), func(i int, sub *canonical.Encoder) {
			attestation := attestations[i]
			sub.Nested(canonical.New().
				Bytes(attestation.Canonical).
				Bytes(attestation.IdentitySignature).
				Bytes(attestation.IdentityPublicKey).
				Finish())
		}).
		Finish()
}

// DecodeResult reverses EncodeResult. It refuses with ErrInvalidResult every
// input EncodeResult did not write, and an attestation with an empty field,
// which no verified result holds. The result shares no memory with raw.
func DecodeResult(raw []byte) ([]SignedAttestation, error) {
	decoder, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(ErrInvalidResult, err), "reading the result")
	}

	elements, err := decoder.Repeated()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(ErrInvalidResult, err), "reading the attestation list")
	}

	err = decoder.Finish()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(ErrInvalidResult, err), "finishing the result")
	}

	attestations := make([]SignedAttestation, 0, len(elements))

	for index, element := range elements {
		attestation, decodeErr := decodeAttestation(element)
		if decodeErr != nil {
			return nil, werr.Wrapf(decodeErr, "attestation %d", index)
		}

		attestations = append(attestations, attestation)
	}

	return attestations, nil
}

func decodeAttestation(element []byte) (SignedAttestation, error) {
	var none SignedAttestation

	decoder, err := canonical.NewDecoder(element)
	if err != nil {
		return none, werr.Wrapf(errors.Join(ErrInvalidResult, err), "reading an attestation")
	}

	fields := make([][]byte, 0, attestationFields)

	for range attestationFields {
		field, fieldErr := decoder.Bytes()
		if fieldErr != nil {
			return none, werr.Wrapf(errors.Join(ErrInvalidResult, fieldErr), "reading an attestation field")
		}

		if len(field) == 0 {
			return none, werr.Wrapf(ErrInvalidResult, "an attestation field is empty")
		}

		fields = append(fields, bytes.Clone(field))
	}

	err = decoder.Finish()
	if err != nil {
		return none, werr.Wrapf(errors.Join(ErrInvalidResult, err), "finishing an attestation")
	}

	return SignedAttestation{Canonical: fields[0], IdentitySignature: fields[1], IdentityPublicKey: fields[2]}, nil
}
