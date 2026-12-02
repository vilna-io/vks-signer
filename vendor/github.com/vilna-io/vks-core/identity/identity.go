// Package identity signs and verifies security artifacts with Ed25519 identities.
// Signatures are always made over a domain-separated hash (canonical.Hash),
// never over raw bytes, so a signature over one artifact type can never be
// replayed as a signature over another.
package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/vilna-io/vks-core/canonical"
)

// The package's error classes.
var (
	// ErrKeyMalformed means a key is not the shape an Ed25519 key has: the
	// wrong length, or the all-zero value a zeroed struct carries.
	ErrKeyMalformed = errors.New("identity key is malformed")

	// ErrSignatureInvalid is every failure of Verify -- a malformed key, a
	// malformed signature, or a genuine mismatch. A caller can do nothing
	// different about the three, and distinguishing them in a message a
	// remote party sees would be telling an attacker which half of the
	// forgery to fix.
	ErrSignatureInvalid = errors.New("identity signature does not verify")

	// ErrKeyNotSerialisable is what PrivateKey.MarshalJSON always returns:
	// encoding/json would otherwise base64 the raw key bytes with no error
	// at all. See the PrivateKey doc comment.
	ErrKeyNotSerialisable = errors.New("identity.PrivateKey must never be serialised")
)

// PublicKey is a raw Ed25519 public key: 32 bytes.
type PublicKey []byte

// PrivateKey is a raw Ed25519 private key: 64 bytes (seed || public key, the
// crypto/ed25519 convention). It must never be logged, marshalled or
// formatted. A named []byte cannot get that by declining to implement
// fmt.Stringer or json.Marshaler -- it is precisely the absence of a
// String method that makes %v print the raw bytes, and encoding/json
// base64-encodes an unadorned []byte with no error at all. So PrivateKey
// implements the interfaces on purpose, safely: String and GoString return a
// fixed redaction, and MarshalJSON always fails, so an accidental
// serialisation errors loudly instead of silently emitting the key. No
// method here ever returns the key's bytes in an error.
type PrivateKey []byte

// privateKeyRedacted is what PrivateKey.String and PrivateKey.GoString
// return in place of the key's bytes.
const privateKeyRedacted = "identity.PrivateKey(redacted)"

// String implements fmt.Stringer with a fixed redaction, so %v and %s never
// print the key's bytes.
func (PrivateKey) String() string {
	return privateKeyRedacted
}

// GoString implements fmt.GoStringer with the same redaction, so %#v is safe
// too.
func (PrivateKey) GoString() string {
	return privateKeyRedacted
}

// MarshalJSON always fails: encoding/json would otherwise base64-encode the
// raw key bytes with no error at all, since PrivateKey is an unadorned
// []byte. Failing here turns an accidental json.Marshal of a PrivateKey into
// a loud error instead of a silent leak.
func (PrivateKey) MarshalJSON() ([]byte, error) {
	return nil, ErrKeyNotSerialisable
}

// Fingerprint is the stable, non-secret identifier for a PublicKey:
// "sha256:" followed by 64 lowercase hex characters.
type Fingerprint string

// Generate creates a new Ed25519 key pair. Callers outside tests must pass
// crypto/rand.Reader; a deterministic reader belongs only in a test vector.
func Generate(rand io.Reader) (PublicKey, PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, nil, fmt.Errorf("generating ed25519 key pair: %w", err)
	}

	return PublicKey(pub), PrivateKey(priv), nil
}

// Fingerprint returns "sha256:" plus the hex-encoded SHA-256 of the raw
// public key bytes. It is stable across calls and safe to log.
func (p PublicKey) Fingerprint() Fingerprint {
	sum := sha256.Sum256(p)

	return Fingerprint("sha256:" + hex.EncodeToString(sum[:]))
}

// Valid reports whether p has the shape of a usable Ed25519 public key: the
// right length, and not the all-zero value. All-zero is not a valid curve
// point and is the classic uninitialized-struct value; accepting it would
// let a zeroed manifest participant pass validation.
func (p PublicKey) Valid() error {
	if len(p) != ed25519.PublicKeySize {
		return fmt.Errorf(
			"%w: public key has length %d, want %d", ErrKeyMalformed, len(p), ed25519.PublicKeySize)
	}

	if isAllZero(p) {
		return fmt.Errorf("%w: public key is all-zero", ErrKeyMalformed)
	}

	return nil
}

// Sign signs the domain-separated hash of canonicalBytes, never the raw
// bytes themselves: a signature over one artifact type can then never be
// replayed as a signature over another.
func Sign(priv PrivateKey, domain canonical.Domain, canonicalBytes []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf(
			"%w: private key has length %d, want %d", ErrKeyMalformed, len(priv), ed25519.PrivateKeySize)
	}

	hash := canonical.Hash(domain, canonicalBytes)

	return ed25519.Sign(ed25519.PrivateKey(priv), hash[:]), nil
}

// Verify recomputes the same domain-separated hash Sign signed and checks
// sig against it under pub. Every failure wraps ErrSignatureInvalid: a
// malformed key, a malformed signature or a genuine mismatch.
func Verify(pub PublicKey, domain canonical.Domain, canonicalBytes []byte, sig []byte) error {
	err := pub.Valid()
	if err != nil {
		return fmt.Errorf("%w: verifying signature: %w", ErrSignatureInvalid, err)
	}

	hash := canonical.Hash(domain, canonicalBytes)

	if !ed25519.Verify(ed25519.PublicKey(pub), hash[:], sig) {
		return fmt.Errorf("%w: signature does not verify against the given key and domain", ErrSignatureInvalid)
	}

	return nil
}

// isAllZero reports whether every byte in b is zero. An empty slice is not
// considered all-zero; Valid rejects an empty key on length first.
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
