# identity

Ed25519 identity key generation, fingerprints and domain-separated signatures.
`Generate` must receive `crypto/rand.Reader` outside deterministic test vectors.

## Contract

`Sign(privateKey, domain, body)` signs `canonical.Hash(domain, body)`, not the
raw body. `Verify` must use the same domain; a signature cannot cross claim
purposes. `PublicKey.Fingerprint()` is `sha256:` followed by the lowercase SHA-256
hex of the public key. `PublicKey.Valid()` rejects wrong lengths and all-zero keys.

Private keys redact `String` and `GoString` output and refuse JSON serialization.
Explicit byte conversion can still disclose a key; never log or persist raw
private material through general-purpose serialization. Error messages contain
no private bytes.

## Errors and vectors

`ErrKeyMalformed` identifies invalid key shape. All verification failures wrap
`ErrSignatureInvalid` without distinguishing malformed key, malformed signature
and mismatch. `ErrKeyNotSerialisable` is returned by private-key JSON marshaling.

`testdata/vectors/identity.json` uses a public, all-zero test seed solely for
reproducibility; it is not suitable key-generation input outside tests.
