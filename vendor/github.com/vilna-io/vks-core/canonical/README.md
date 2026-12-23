# canonical

The positional codec and domain-separated hashing rule for Core security artifacts.

## Encoding

```text
canonical = uvarint(field_count) || field_1 || ... || field_n
field_i   = uvarint(len(raw_value)) || raw_value
hash      = SHA-256(domain || 0x00 || canonical)
```

Uvarints use minimal LEB128. `Bytes` preserves bytes; `String` uses UTF-8 bytes.
`Uint64` is eight-byte big-endian; `Int64` uses the same width in two's complement.
`Nested` stores an already encoded body as one field. `Repeated` stores a count
and length-prefixed elements inside one field, preserving their order.
Set-like ordering belongs to the artifact owner and must be applied on a copy.

`HashString` renders `sha256:<64 hex>`. `Domains()` is the exhaustive domain
registry. Domains distinguish claim purposes; layout version is the first body
field, not a reason to rename the domain. Signed bytes are preserved exactly:
do not round-trip them through JSON or normalize them before verification or
storage. Decoders require minimal prefixes and exact field counts, and refuse
unsupported layouts.

Each signed artifact has its own domain. The signing domains of key
attestations, recovery keys, share backups, backup attestations, restore parts
and restore attestations are `VKS_KEY_ATTESTATION_V1`, `VKS_RECOVERY_KEY_V1`,
`VKS_SHARE_BACKUP_V1`, `VKS_BACKUP_ATTESTATION_V1`,
`VKS_SHARE_RESTORE_PART_V1` and `VKS_SHARE_RESTORE_ATTESTATION_V1`. Three
domains are used for hashes only: `VKS_RECOVERY_KEY_SET_V1` names a recovery
key set, which is hashed and not signed; `VKS_SHARE_BACKUP_HASH_V1` names a
backup, distinct from the signing domain so a backup's hash is never the
digest its signature covers; and `VKS_SHARE_BACKUP_LABEL_V1` derives the label
a backup's ciphertext is bound to. `VKS_RESTORE_PART_ENVELOPE_V1` signs an
envelope that carries a restore part and is the first field of its HPKE info,
so a restore part and an MPC round message never open as each other.

## Decoding and errors

`Decoder` is positional, not self-describing. Callers must read the declared
fields and call `Finish()`. Truncation, nonminimal uvarints, invalid lengths,
field-count mismatch and trailing bytes wrap `ErrMalformed`, without panicking.
Repeated sub-buffers obey the same count and exact-end rules. Returned bytes are
owned copies; signed bytes must not be normalized or reconstructed before verification.

`testdata/vectors/canonical.json` fixes the manually derived encoding
`0302686908000000000000000100` for `"hi"`, `uint64(1)` and empty bytes.
