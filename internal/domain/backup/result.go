package backup

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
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
//
// It refuses with ErrInvalidResult what DecodeResult refuses: more than
// accessrule.MaxParticipants attestations, an empty field, a canonical
// attestation longer than MaxAttestationCanonicalBytes, and a signature or
// public key of another length than an identity key's. Within those bounds
// a result is never longer than MaxResultCanonicalBytes.
func EncodeResult(attestations []SignedAttestation) ([]byte, error) {
	if len(attestations) > accessrule.MaxParticipants {
		return nil, werr.Wrapf(ErrInvalidResult, "a result holds %d attestations, at most %d",
			len(attestations), accessrule.MaxParticipants)
	}

	for index, attestation := range attestations {
		err := attestation.validate()
		if err != nil {
			return nil, werr.Wrapf(err, "attestation %d", index)
		}
	}

	return canonical.New().
		Repeated(len(attestations), func(i int, sub *canonical.Encoder) {
			attestation := attestations[i]
			sub.Nested(canonical.New().
				Bytes(attestation.Canonical).
				Bytes(attestation.IdentitySignature).
				Bytes(attestation.IdentityPublicKey).
				Finish())
		}).
		Finish(), nil
}

// DecodeResult reverses EncodeResult. It refuses with ErrInvalidResult input
// longer than MaxResultCanonicalBytes before decoding it, every input
// EncodeResult did not write, and every attestation list EncodeResult
// refuses. The result shares no memory with raw.
func DecodeResult(raw []byte) ([]SignedAttestation, error) {
	if len(raw) > MaxResultCanonicalBytes {
		return nil, werr.Wrapf(ErrInvalidResult, "a result has %d bytes, at most %d",
			len(raw), MaxResultCanonicalBytes)
	}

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

	if len(elements) > accessrule.MaxParticipants {
		return nil, werr.Wrapf(ErrInvalidResult, "a result holds %d attestations, at most %d",
			len(elements), accessrule.MaxParticipants)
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

		fields = append(fields, bytes.Clone(field))
	}

	err = decoder.Finish()
	if err != nil {
		return none, werr.Wrapf(errors.Join(ErrInvalidResult, err), "finishing an attestation")
	}

	attestation := SignedAttestation{Canonical: fields[0], IdentitySignature: fields[1], IdentityPublicKey: fields[2]}

	err = attestation.validate()
	if err != nil {
		return none, err
	}

	return attestation, nil
}

// validate applies the bounds a stored attestation keeps.
func (a SignedAttestation) validate() error {
	switch {
	case len(a.Canonical) == 0 || len(a.Canonical) > MaxAttestationCanonicalBytes:
		return werr.Wrapf(ErrInvalidResult, "an attestation has %d canonical bytes, want 1 to %d",
			len(a.Canonical), MaxAttestationCanonicalBytes)
	case len(a.IdentitySignature) != ed25519.SignatureSize:
		return werr.Wrapf(ErrInvalidResult, "an attestation signature has %d bytes, want %d",
			len(a.IdentitySignature), ed25519.SignatureSize)
	case len(a.IdentityPublicKey) != ed25519.PublicKeySize:
		return werr.Wrapf(ErrInvalidResult, "an attestation public key has %d bytes, want %d",
			len(a.IdentityPublicKey), ed25519.PublicKeySize)
	default:
		return nil
	}
}
