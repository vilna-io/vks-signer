# secp256k1

Strict DER parsing, low-S checks, signature verification and parity recovery.

## API and constraints

`ParseDER` returns 64-byte `R||S` from canonical `SEQUENCE{INTEGER r, INTEGER s}`.
Components must be positive and at most 32 bytes. It does not normalize S or
perform the group-order check; verification rejects out-of-range scalars.

`Verify` and `RecoverParity` require a 65-byte uncompressed SEC1 public key and
a 32-byte digest. Alternative encodings are rejected so a certified key has one
representation. `Verify` rejects high-S signatures. `RecoverParity` deliberately
does not: callers such as EVM assembly check `IsLowS` before recovery.

`RecoverParity` tries only 0 and 1 and compares each recovered public key with
the supplied key. It never guesses a default parity. Recovery IDs 2 and 3 are
not accepted by Ethereum. DER `(r,s)` alone does not determine parity.

The implementation uses dcrd directly, not CGO-switched `go-ethereum/crypto`.
The non-test import graph guard must remain; a CGO build flag is not a substitute.
Verification and recovery give the same result with and without CGO.

## Errors and vectors

`ErrSignatureMalformed` identifies invalid DER; `ErrSignatureInvalid` identifies
verification/recovery failure; `ErrKeyMalformed` identifies invalid public keys.
Use `errors.Is` rather than matching messages.

`testdata/vectors/secp256k1.json` contains independently reproduced signatures
and scalar boundaries. High-S fixtures must bypass serializers that silently
normalize S. Preserve the distinction between parsing and verification failures.
