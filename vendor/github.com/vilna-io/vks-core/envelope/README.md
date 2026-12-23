# envelope

HPKE envelopes for attempt-scoped MPC messages, and for restore parts, over an
untrusted relay. Routing metadata is visible; plaintext is not.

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

`SealRestorePart` and `OpenRestorePart` seal a restore part: one participant's
decryption part of a share backup, sent to the new holder of the seat being
restored. They use the same header, HPKE suite, AAD, size limit and errors, but
sign under `VKS_RESTORE_PART_ENVELOPE_V1` instead of `VKS_RELAY_ENVELOPE_V1`
and use as HPKE info the canonical encoding of that domain followed by the
header. A restore part therefore fails `Open`, and a round message fails
`OpenRestorePart`, at the signature; a ciphertext of one kind also does not
decrypt as the other. The envelope binds the header, recipient key and
ciphertext; the vault, seat and backup are bound by the signed artifact that
carries it (`artifacts.ShareRestorePart`).

`MaxPlaintextSize` is 4 MiB. Transport owners must separately enforce their
message-size limits. The caller checks expiry, routing context and replay state;
`Open` neither reads a clock nor remembers message IDs. Private encryption keys
are redacted in formatting and refuse JSON serialization.

## Errors and vectors

- `ErrMalformed`: no envelope, malformed header/key or oversized plaintext.
- `ErrUnsupportedVersion`: unknown header layout or signer protocol.
- `ErrSignatureInvalid`: sender signature failure, before decryption.
- `ErrDecryptionFailed`: indistinguishable wrong-key/AAD/ciphertext failure.
- `ErrBackend`: primitive or randomness failure.
- `ErrKeyNotSerialisable`: private-key JSON serialization attempt.

`testdata/vectors/envelope.json` records the header and an HPKE sample.
The envelope proves the sender signed this header and body. Context binding
does not prevent replay. Core has no key rotation protocol; it carries the
artifacts of a share restore, not the restore itself.
