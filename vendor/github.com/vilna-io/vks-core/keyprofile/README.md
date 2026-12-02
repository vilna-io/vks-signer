# keyprofile

`For(suite)` selects the curve, public-key validator and signature verifier for
a declared suite. This package neither derives addresses nor signs or holds
private material. Unknown suites return no profile.

## Profiles

| Suite | Public key | Verification |
| --- | --- | --- |
| `cb-mpc/ecdsa-mp-ac/v1` | 65-byte uncompressed secp256k1 SEC1 | low-S DER ECDSA over a 32-byte digest |
| `cb-mpc/schnorr-mp-ac/v1` | same SEC1 form | unsupported; `ErrSchemeUnsupported` |
| `cb-mpc/eddsa-mp-ac/v1` | 32-byte canonical Ed25519 point | 64-byte signature over the message |

Canonical key encoding prevents multiple certificate hashes for one key.
Ed25519 validation rejects zero encoding, noncanonical y, off-curve points and
the sign bit on x=0. It does not generally reject small-order points; profile
availability is not a claim that an EdDSA signing backend is operational.

## Errors and vectors

Use `errors.Is` for `ErrKeyMalformed`, `ErrSignatureInvalid`, `ErrMessageLength`
and `ErrSchemeUnsupported`. Message-length refusal applies to ECDSA digests.
`testdata/vectors/keyprofile.json` includes independently reproduced secp256k1
values and RFC 8032 section 7.1 TEST 2.
