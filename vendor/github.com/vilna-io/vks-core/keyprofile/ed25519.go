package keyprofile

import (
	"crypto/ed25519"
	"fmt"
	"math/big"

	"github.com/vilna-io/vks-core/protocol"
)

// signatureSizeEd25519 is Ed25519's fixed signature length: R || S.
const signatureSizeEd25519 = ed25519.SignatureSize

// The field this curve is defined over is 2^fieldBits - fieldOffset, and its
// curve constant d is -dNumerator/dDenominator in that field. The numbers
// are named rather than written as one hex literal each: a mistyped constant
// here would reject valid keys, and there is no cheaper way to notice than
// not having typed one.
const (
	fieldBits     = 255
	fieldOffset   = 19
	dNumerator    = -121665
	dDenominator  = 121666
	signBitOfLast = 0x80
)

// fieldPrime returns p = 2^255 - 19.
func fieldPrime() *big.Int {
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), fieldBits), big.NewInt(fieldOffset))
}

// curveConstant returns d = -121665/121666 mod p.
func curveConstant(prime *big.Int) *big.Int {
	return new(big.Int).Mod(
		new(big.Int).Mul(
			big.NewInt(dNumerator),
			new(big.Int).ModInverse(big.NewInt(dDenominator), prime),
		),
		prime,
	)
}

// isSquare reports whether value is a square mod prime, by Euler's
// criterion: value^((p-1)/2) == 1. p is an odd prime, so this settles
// whether an x exists without computing one.
func isSquare(value, prime *big.Int) bool {
	exponent := new(big.Int).Rsh(new(big.Int).Sub(prime, big.NewInt(1)), 1)

	return new(big.Int).Exp(value, exponent, prime).Cmp(big.NewInt(1)) == 0
}

// ed25519Profile is the profile of cb-mpc/eddsa-mp-ac/v1: 32 raw bytes, a
// canonical point, for a key and for a public share alike, and a 64-byte
// signature over the message itself.
type ed25519Profile struct{}

func (ed25519Profile) Curve() protocol.Curve { return protocol.CurveEd25519 }

// ValidatePublicKey checks what crypto/ed25519 does not.
//
// The standard library's verifier accepts a non-canonical encoding: the
// point decoder reduces a y at or above the field prime instead of refusing
// it, which is documented behaviour and correct for a verifier that only has
// to agree with other verifiers. It is not correct for a key this module
// stores, hashes into a certificate and shows to an operator -- two
// encodings of one point would be two account fingerprints for one account,
// and the second one would verify every signature the first does.
//
// So canonicity is checked explicitly, and so is membership of the curve.
// The membership test asks only whether x exists, not what it is: for the
// encoded y, x^2 = (y^2 - 1) / (d*y^2 + 1), and a point is on the curve
// exactly when that right-hand side is a square mod p.
func (ed25519Profile) ValidatePublicKey(pub []byte) error {
	return validateEd25519Point(pub, "public key")
}

// ValidatePublicShare applies the rules of ValidatePublicKey to a share. Like
// the key check it does not refuse every small-order point: a share from a
// key generation is one only with negligible probability.
func (ed25519Profile) ValidatePublicShare(share []byte) error {
	return validateEd25519Point(share, "public share")
}

// validateEd25519Point is the encoding and curve check of ValidatePublicKey;
// what names the value in a refusal.
func validateEd25519Point(point []byte, what string) error {
	if len(point) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %s has length %d, want %d",
			ErrKeyMalformed, what, len(point), ed25519.PublicKeySize)
	}

	if isAllZero(point) {
		// A valid order-4 point, and also the value a zeroed struct
		// carries. Refused for the same reason identity.PublicKey.Valid
		// refuses it: no account's key or share is ever legitimately this.
		return fmt.Errorf("%w: %s is all-zero", ErrKeyMalformed, what)
	}

	// Ed25519 encodes y little-endian in 255 bits, with the top bit of the
	// last byte carrying the sign of x.
	encoded := make([]byte, ed25519.PublicKeySize)
	for i, b := range point {
		encoded[ed25519.PublicKeySize-1-i] = b
	}

	xIsNegative := encoded[0]&signBitOfLast != 0
	encoded[0] &^= signBitOfLast

	prime := fieldPrime()

	ordinate := new(big.Int).SetBytes(encoded)
	if ordinate.Cmp(prime) >= 0 {
		return fmt.Errorf("%w: y is not below the field prime, so the encoding is not canonical",
			ErrKeyMalformed)
	}

	squared := new(big.Int).Mod(new(big.Int).Mul(ordinate, ordinate), prime)
	numerator := new(big.Int).Mod(new(big.Int).Sub(squared, big.NewInt(1)), prime)
	denominator := new(big.Int).Mod(
		new(big.Int).Add(new(big.Int).Mul(curveConstant(prime), squared), big.NewInt(1)), prime)

	if denominator.Sign() == 0 {
		return fmt.Errorf("%w: no x exists for this y", ErrKeyMalformed)
	}

	abscissaSquared := new(big.Int).Mod(
		new(big.Int).Mul(numerator, new(big.Int).ModInverse(denominator, prime)), prime)

	if abscissaSquared.Sign() == 0 {
		if xIsNegative {
			// x is zero, so it has no sign: an encoding that claims one is
			// a second spelling of a point that already has one.
			return fmt.Errorf("%w: x is zero and the sign bit is set, so the encoding is not canonical",
				ErrKeyMalformed)
		}

		return nil
	}

	if !isSquare(abscissaSquared, prime) {
		return fmt.Errorf("%w: the point is not on the curve", ErrKeyMalformed)
	}

	return nil
}

// Verify checks a 64-byte signature over the message itself: Ed25519 hashes
// internally, so no message length is special and none is refused.
func (p ed25519Profile) Verify(pub, message, sig []byte) error {
	err := p.ValidatePublicKey(pub)
	if err != nil {
		return err
	}

	if len(sig) != signatureSizeEd25519 {
		return fmt.Errorf("%w: signature has length %d, want %d",
			ErrSignatureInvalid, len(sig), signatureSizeEd25519)
	}

	if !ed25519.Verify(ed25519.PublicKey(pub), message, sig) {
		return fmt.Errorf("%w: not under this key and message", ErrSignatureInvalid)
	}

	return nil
}

// isAllZero reports whether every byte in b is zero. An empty slice is not
// considered all-zero; the caller has already refused it on length.
func isAllZero(b []byte) bool {
	if len(b) == 0 {
		return false
	}

	for _, v := range b {
		if v != 0 {
			return false
		}
	}

	return true
}
