# envelope

HPKE envelopes for attempt-scoped MPC messages over an untrusted relay.
Routing metadata is visible; plaintext is not.

## Contract

`Seal` uses HPKE base mode with X25519/HKDF-SHA256/ChaCha20-Poly1305 and an
external Ed25519 identity signature. `Open` verifies that signature over the
canonical header, encapsulation and ciphertext **before** attempting decryption.
Signing the header alone would permit replacement with another valid HPKE body.

The header binds protocol version, account ID, exact account-manifest hash,
key epoch, attempt, sender, recipient, round, sequence, message ID and timestamps.
The same canonical header is HPKE info and AAD. Only header layout 1 and signer
protocol 2 are accepted; there is no fallback. `DecodeHeader` rejects malformed
framing, truncation and trailing fields.

`MaxPlaintextSize` is 4 MiB. Transport owners must separately enforce their
message-size limits. The caller checks expiry, routing context and replay state;
`Open` neither reads a clock nor remembers message IDs. Private encryption keys
are redacted in formatting and refuse JSON serialization.

## Errors and vectors

- `ErrMalformed`: malformed header/key or oversized plaintext.
- `ErrUnsupportedVersion`: unknown header layout or signer protocol.
- `ErrSignatureInvalid`: sender signature failure, before decryption.
- `ErrDecryptionFailed`: indistinguishable wrong-key/AAD/ciphertext failure.
- `ErrBackend`: primitive or randomness failure.
- `ErrKeyNotSerialisable`: private-key JSON serialization attempt.

`testdata/vectors/envelope.json` records the header and an HPKE sample.
The envelope proves the sender signed this header and body. Context binding
does not prevent replay. Core has no key rotation or share recovery protocol.
