package keyprofile

import (
	"fmt"

	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/secp256k1"
)

// digestSize is the message length the ECDSA profile accepts. ECDSA signs a
// number, not a message: whatever hashed the transaction produced this, and
// a profile that accepted another length would be letting its caller decide
// what was hashed.
const digestSize = 32

// ecdsaSecp256k1 is the profile of cb-mpc/ecdsa-mp-ac/v1: SEC1 uncompressed
// keys, DER signatures, low-S enforced.
type ecdsaSecp256k1 struct{}

func (ecdsaSecp256k1) Curve() protocol.Curve { return protocol.CurveSecp256k1 }

func (ecdsaSecp256k1) ValidatePublicKey(pub []byte) error {
	return validateSECP256K1PublicKey(pub)
}

// Verify rejects a high-S signature, because secp256k1.Verify does: every
// ECDSA signature has a malleable twin, and accepting both would give one
// signed statement two encodings and so two hashes.
func (ecdsaSecp256k1) Verify(pub, message, sig []byte) error {
	err := validateSECP256K1PublicKey(pub)
	if err != nil {
		return err
	}

	if len(message) != digestSize {
		return fmt.Errorf("%w: %d bytes, want a %d-byte digest",
			ErrMessageLength, len(message), digestSize)
	}

	var digest [digestSize]byte
	copy(digest[:], message)

	err = secp256k1.Verify(pub, digest, sig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// schnorrSecp256k1 is the profile of cb-mpc/schnorr-mp-ac/v1. Its keys are
// the same SEC1 points -- Taproot's x-only form is derived when an address
// is, not when a key is stored -- but its signatures are BIP-340, which
// nothing in this module verifies yet.
//
// It is declared now rather than left out so that a suite reaching this
// module gets a truthful refusal instead of an ECDSA verification of a
// Schnorr signature, which would fail for the wrong reason.
type schnorrSecp256k1 struct{}

func (schnorrSecp256k1) Curve() protocol.Curve { return protocol.CurveSecp256k1 }

func (schnorrSecp256k1) ValidatePublicKey(pub []byte) error {
	return validateSECP256K1PublicKey(pub)
}

func (schnorrSecp256k1) Verify(pub, _, _ []byte) error {
	err := validateSECP256K1PublicKey(pub)
	if err != nil {
		return err
	}

	return fmt.Errorf("%w: BIP-340 verification arrives with Bitcoin", ErrSchemeUnsupported)
}

func validateSECP256K1PublicKey(pub []byte) error {
	err := secp256k1.ValidatePublicKey(pub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyMalformed, err)
	}

	return nil
}
