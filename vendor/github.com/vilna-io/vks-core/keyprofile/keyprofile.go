// Package keyprofile selects a suite's curve, validates its public keys,
// and verifies signatures according to that suite's rules.
//
// A profile is deliberately narrow. It does not derive addresses (that is
// the address format's business, chain.Family.DeriveAddress), does not
// produce signatures, and never touches private key material.
package keyprofile

import (
	"errors"

	"github.com/vilna-io/vks-core/protocol"
)

// The errors every profile reports. They are sentinels, not codes: a caller
// branches with errors.Is, and the profile that produced the failure wraps
// its own cause behind them, so the specific reason survives in the chain
// while the class stays comparable.
var (
	// ErrKeyMalformed means the bytes are not a public key, or a public
	// share, of this profile: the wrong length, the wrong encoding, or a
	// point that is not on the curve.
	ErrKeyMalformed = errors.New("public key is malformed for this profile")

	// ErrSignatureInvalid means the signature did not check out against the
	// given key and message -- including a signature that is not
	// well-formed at all, since a caller can do nothing different about
	// either.
	ErrSignatureInvalid = errors.New("signature does not verify")

	// ErrMessageLength means the message is not the length this profile
	// signs. It exists only for the ECDSA profile, whose message is a
	// 32-byte digest.
	ErrMessageLength = errors.New("message has the wrong length for this profile")

	// ErrSchemeUnsupported means the profile knows the key encoding but
	// cannot verify signatures of its scheme yet. It is what the Schnorr
	// profile returns until BIP-340 verification lands with Bitcoin.
	ErrSchemeUnsupported = errors.New("signature scheme is not implemented")
)

// Profile is one suite's public key encoding, shape check and signature
// verification.
type Profile interface {
	// Curve reports the curve this profile's keys live on. It always
	// agrees with protocol.CurveOf for every suite that selects this
	// profile.
	Curve() protocol.Curve

	// ValidatePublicKey reports whether pub is a well-formed public key of
	// this profile: the right encoding, and a point on the curve.
	ValidatePublicKey(pub []byte) error

	// ValidatePublicShare reports whether share is a well-formed public share
	// of one holder of a key of this profile: the profile's own share
	// encoding, and a point on the curve. A share is the public part of a
	// holder's share of the key, not the key itself, and has its own encoding.
	ValidatePublicShare(share []byte) error

	// Verify checks sig over message under pub. What message means is the
	// profile's own: a 32-byte digest for the ECDSA profile, whose scheme
	// hashes nothing itself, and the message in full for the EdDSA one,
	// which does.
	Verify(pub, message, sig []byte) error
}

// For reports the profile a suite's keys follow. A suite this module does
// not declare has no profile: an account created under it could be stored
// but never checked, which is worse than refusing it here.
func For(s protocol.Suite) (Profile, bool) {
	switch s {
	case protocol.SuiteCBMPCEcdsaMPACv1:
		return ecdsaSecp256k1{}, true
	case protocol.SuiteCBMPCSchnorrMPACv1:
		return schnorrSecp256k1{}, true
	case protocol.SuiteCBMPCEddsaMPACv1:
		return ed25519Profile{}, true
	default:
		return nil, false
	}
}
