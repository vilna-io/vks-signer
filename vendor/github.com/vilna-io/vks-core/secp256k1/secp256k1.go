// Package secp256k1 validates public keys, verifies DER-encoded signatures,
// and recovers signature parity.
//
// Errors are three sentinels for three failure classes, and callers may
// branch on which one they got with errors.Is: ErrSignatureMalformed means
// the input was not a signature at all -- malformed DER, or an r or s that
// is zero, negative, or wider than 32 bytes -- ErrSignatureInvalid means the
// input parsed as a well-formed signature but did not check out, against the
// given key and digest for Verify or against either recovery candidate for
// RecoverParity, and ErrKeyMalformed belongs to ValidatePublicKey alone.
//
// Both Verify and RecoverParity accept exactly one public key encoding,
// 65-byte uncompressed SEC1 -- the encoding an account's key is stored and
// hashed in. Verify says so by checking; RecoverParity says so by comparing
// its recovered candidate against the caller's bytes in that encoding, so a
// compressed key of the very same point matches neither.
//
// The dcrd implementation is used consistently with and without CGO.
// Unlike go-ethereum/crypto, it does not select a different implementation
// through the cgo build tag; see ADR-007.
//
// One asymmetry is intentional and easy to "fix" by mistake: Verify rejects a
// high-S signature, RecoverParity accepts one. See each function's comment.
package secp256k1

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// The package's three error classes; see the package comment for what
// separates them.
var (
	ErrSignatureMalformed = errors.New("secp256k1 signature is malformed")
	ErrSignatureInvalid   = errors.New("secp256k1 signature does not verify")
	ErrKeyMalformed       = errors.New("secp256k1 public key is malformed")
)

// componentSize is the fixed width, in bytes, of r and s in the 64-byte
// R||S form: secp256k1's order is just under 2^256, so a valid component
// always fits in 32 bytes.
const componentSize = 32

// compactSigSize is the size of dcrd's compact signature form: one recovery
// byte ahead of the 64-byte R||S pair. The recovery byte leads here, where
// go-ethereum's R||S||V form put it last -- the two encodings differ in more
// than the offset below, so neither buffer can be handed to the other API.
const compactSigSize = 1 + 2*componentSize

// compactSigMagicOffset is dcrd's compact-signature recovery-code base: its
// RecoverCompact takes [27+v] || R || S, while every other API in this
// ecosystem -- including cb-mpc's consumers -- speaks v in {0, 1}. The
// conversion lives here rather than at call sites so the offset appears once.
//
// The +4 bit dcrd adds for a compressed public key is deliberately not set,
// but not because it would change what comes back: RecoverCompact reads it
// into the `wasCompressed` bool this package discards, masks the recovery
// code with &3 for the maths, and returns the same point either way --
// setting the bit leaves every test in this package green. It stays unset to
// match go-ethereum, whose Sign passes `false` for the same field. This is a
// convention deliberately kept, not a property any test pins.
const compactSigMagicOffset = 27

// PublicKeySize is the length of the only public key encoding this package
// accepts: SEC1 uncompressed, 0x04 followed by the two 32-byte coordinates.
const PublicKeySize = 1 + 2*componentSize

// uncompressedPrefix is SEC1's tag for an uncompressed point.
const uncompressedPrefix = 0x04

// ValidatePublicKey reports whether pubSEC1 is a point on secp256k1 in the
// one encoding this module accepts.
//
// The compressed forms are refused even though the underlying parser takes
// them: an account's public key is hashed into its certificate, so two
// encodings of one key would give one account two certificate hashes. There
// is one encoding, and it is this one.
func ValidatePublicKey(pubSEC1 []byte) error {
	if len(pubSEC1) != PublicKeySize {
		return fmt.Errorf("%w: public key has length %d, want %d (SEC1 uncompressed)",
			ErrKeyMalformed, len(pubSEC1), PublicKeySize)
	}

	if pubSEC1[0] != uncompressedPrefix {
		return fmt.Errorf("%w: public key has prefix 0x%02x, want 0x%02x (SEC1 uncompressed)",
			ErrKeyMalformed, pubSEC1[0], uncompressedPrefix)
	}

	// ErrKeyMalformed, not the signature class: this function answers "is this
	// a usable public key?", and a point off the curve is one more way of
	// answering no. The parser's own wrapper is the only refusal here that
	// does not come from a check written above, and it is the one whose class
	// would otherwise be whatever dcrd happened to hand back.
	_, err := secp256k1.ParsePubKey(pubSEC1)
	if err != nil {
		return fmt.Errorf("%w: parsing the public key: %w", ErrKeyMalformed, err)
	}

	return nil
}

// derSignature mirrors the ASN.1 SEQUENCE{r, s} cb-mpc returns. Its fields
// must be exported: encoding/asn1 sets them by reflection.
type derSignature struct {
	R *big.Int
	S *big.Int
}

// ParseDER splits a DER SEQUENCE{r,s} into the 64-byte R||S form the rest of
// the ecosystem speaks. It does not normalise S — see IsLowS. It rejects any
// r or s that is not strictly positive (SEC1 §4.1.3 requires r, s in
// [1, n-1]): encoding/asn1 honours ASN.1 INTEGER's two's-complement sign, and
// (*big.Int).Bytes returns the absolute value, so without this check a
// negative-encoded component would silently become a different, wrong
// unsigned value instead of being rejected.
//
// It also requires the input to be the CANONICAL DER encoding of the
// components it parsed: the parsed pair is re-encoded and compared with the
// input byte for byte. What the comparison uniquely catches is the
// SEQUENCE's own slack -- encoding/asn1's struct decoding reads the two
// INTEGERs and ignores whatever else the SEQUENCE's length covers, so a
// signature whose SEQUENCE hides extra bytes parses as the untouched
// original. The gate review's own reproduction: raise the SEQUENCE length by
// one and append 0xFF inside it; every downstream stage saw the original
// valid r, s and accepted. The non-minimal component and length encodings
// DER forbids are refused by encoding/asn1's own parsing on this Go
// version; the re-encode comparison re-checks them rather than trusting
// that, so the strictness this function promises -- byte-exact canonical
// form, nothing else accepted -- is enforced here and not borrowed from
// parser behaviour a future release could change. Signatures are
// certificate content hashed and compared byte for byte, so the canonical
// form is not a nicety here -- it is what makes "same signature" and "same
// bytes" the same statement.
func ParseDER(der []byte) ([64]byte, error) {
	var rsBytes [64]byte

	var sig derSignature

	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return rsBytes, fmt.Errorf("%w: parsing DER signature (%d bytes): %w", ErrSignatureMalformed, len(der), err)
	}

	if len(rest) != 0 {
		return rsBytes, fmt.Errorf(
			"%w: DER signature has %d trailing byte(s) after the SEQUENCE", ErrSignatureMalformed, len(rest))
	}

	canonical, err := asn1.Marshal(sig)
	if err != nil {
		return rsBytes, fmt.Errorf("%w: re-encoding the parsed signature: %w", ErrSignatureMalformed, err)
	}

	if !bytes.Equal(canonical, der) {
		return rsBytes, fmt.Errorf(
			"%w: DER signature is %d bytes, want the %d-byte canonical encoding of its components",
			ErrSignatureMalformed, len(der), len(canonical))
	}

	if sig.R.Sign() != 1 || sig.S.Sign() != 1 {
		return rsBytes, fmt.Errorf(
			"%w: DER signature component is not strictly positive: SEC1 §4.1.3 requires r, s in [1, n-1]",
			ErrSignatureMalformed,
		)
	}

	rBytes := sig.R.Bytes()
	sBytes := sig.S.Bytes()

	if len(rBytes) > componentSize || len(sBytes) > componentSize {
		return rsBytes, fmt.Errorf(
			"%w: DER signature component out of range: r=%d byte(s), s=%d byte(s), want <= %d each",
			ErrSignatureMalformed,
			len(rBytes),
			len(sBytes),
			componentSize,
		)
	}

	copy(rsBytes[componentSize-len(rBytes):componentSize], rBytes)
	copy(rsBytes[len(rsBytes)-len(sBytes):], sBytes)

	return rsBytes, nil
}

// IsLowS reports whether s is in the lower half of the group order.
func IsLowS(der []byte) (bool, error) {
	rsBytes, err := ParseDER(der)
	if err != nil {
		return false, err
	}

	sValue := new(big.Int).SetBytes(rsBytes[componentSize:])

	order := secp256k1.Params().N
	halfOrder := new(big.Int).Rsh(order, 1)

	return sValue.Cmp(halfOrder) <= 0, nil
}

// Verify checks a DER signature against a 65-byte uncompressed SEC1 key, and
// against nothing else: a compressed encoding of the same point is refused.
// It rejects a high-S signature even when the pair (r, s) is mathematically
// valid for the key and digest: ECDSA malleability means every signature has
// such a twin, and accepting both would give one signed statement two
// distinct encodings.
func Verify(pubSEC1 []byte, digest [32]byte, der []byte) error {
	rsBytes, err := ParseDER(der)
	if err != nil {
		return err
	}

	var sigR, sigS secp256k1.ModNScalar

	if sigR.SetByteSlice(rsBytes[:componentSize]) { // true means overflow: value >= N
		return fmt.Errorf("%w: signature r is not below the group order", ErrSignatureInvalid)
	}

	if sigS.SetByteSlice(rsBytes[componentSize:]) {
		return fmt.Errorf("%w: signature s is not below the group order", ErrSignatureInvalid)
	}

	// Reject malleable signatures. libsecp256k1 does this; dcrd does not, and
	// go-ethereum's pure-Go branch added it back explicitly ("Reject malleable
	// signatures. libsecp256k1 does this check but decred doesn't",
	// crypto/signature_nocgo.go). Losing it here would weaken
	// the certificate's activation-signature check silently.
	if sigS.IsOverHalfOrder() {
		return fmt.Errorf("%w: signature has high S", ErrSignatureInvalid)
	}

	// The encoding is checked before the point is parsed. dcrd's parser takes
	// the two compressed forms as well, and an account's public key is hashed
	// into its certificate: accepting a second encoding of one key here would
	// let a caller that bypasses keyprofile verify against bytes that hash to
	// a different account. The class stays ErrSignatureInvalid, the class this
	// function has always reported for a key it could not use.
	if len(pubSEC1) != PublicKeySize || pubSEC1[0] != uncompressedPrefix {
		return fmt.Errorf(
			"%w: public key is not %d-byte uncompressed SEC1", ErrSignatureInvalid, PublicKeySize)
	}

	key, err := secp256k1.ParsePubKey(pubSEC1)
	if err != nil {
		return fmt.Errorf("%w: parsing the public key: %w", ErrSignatureInvalid, err)
	}

	if !dcrecdsa.NewSignature(&sigR, &sigS).Verify(digest[:], key) {
		return fmt.Errorf(
			"%w: signature does not verify against the given public key and digest", ErrSignatureInvalid)
	}

	return nil
}

// RecoverParity returns the y-parity bit v such that ecrecover(digest, r, s, v)
// yields pubSEC1, and errors if neither candidate does.
//
// DER carries no parity bit, so each candidate is checked against the supplied
// public key and digest rather than guessed.
//
// Unlike Verify, RecoverParity accepts high-S signatures. Callers that require
// low-S must enforce that policy separately.
func RecoverParity(pubSEC1 []byte, digest [32]byte, der []byte) (byte, error) {
	rsBytes, err := ParseDER(der)
	if err != nil {
		return 0, err
	}

	var compact [compactSigSize]byte
	copy(compact[1:], rsBytes[:])

	// Ethereum supports parity IDs 0 and 1. IDs 2 and 3 represent an X
	// coordinate in [n, p) and are intentionally outside this API's search.
	for _, v := range []byte{0, 1} {
		compact[0] = compactSigMagicOffset + v

		recovered, _, recoverErr := dcrecdsa.RecoverCompact(compact[:], digest[:])
		if recoverErr != nil {
			continue
		}

		if bytes.Equal(recovered.SerializeUncompressed(), pubSEC1) {
			return v, nil
		}
	}

	return 0, fmt.Errorf(
		"%w: no recovery id in {0, 1} yields the given public key for this digest", ErrSignatureInvalid)
}
