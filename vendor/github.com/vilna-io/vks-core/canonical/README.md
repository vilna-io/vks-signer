# canonical

The positional codec and domain-separated hashing rule for Core security
artifacts.

## Encoding

```text
canonical = uvarint(field_count) || field_1 || ... || field_n
field_i   = uvarint(len(raw_value)) || raw_value
hash      = SHA-256(domain || 0x00 || canonical)
```

Uvarints use minimal LEB128. `Bytes` preserves bytes; `String` uses UTF-8 bytes.
`Uint64` is eight-byte big-endian; `Int64` uses the same width in two's
complement. `Nested` stores an already encoded body as one field. `Repeated`
stores a count and length-prefixed elements inside one field, preserving their
order. Set-like ordering belongs to the artifact owner and must be applied on a
copy.

`HashString` renders `sha256:<64 hex>`. `Domains()` is the exhaustive domain
registry. Domains distinguish claim purposes; the format version is the first
body field, not a reason to rename the domain. Signed bytes are preserved
exactly: do not round-trip them through JSON or normalize them before
verification or storage. Decoders require minimal prefixes and exact field
counts, and refuse unsupported versions.

Each signed artifact has its own domain.

## Decoding and errors

`Decoder` is positional, not self-describing. Callers must read the declared
fields and call `Finish()`. Truncation, nonminimal uvarints, invalid lengths,
field-count mismatch and trailing bytes wrap `ErrMalformed`, without panicking.
Repeated sub-buffers obey the same count and exact-end rules. Returned bytes are
owned copies; signed bytes must not be normalized or reconstructed before
verification.

`testdata/vectors/canonical.json` fixes the manually derived encoding
`0302686908000000000000000100` for `"hi"`, `uint64(1)` and empty bytes.
