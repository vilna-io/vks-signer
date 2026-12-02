# artifacts

Canonical manifests, attestations, certificates, transaction records, enrollment,
hello bodies and append-only audit events. Encoding belongs to
[canonical](../canonical/README.md); no transport DTO defines signed bytes.

## Bindings

A vault binds participants and their identity/encryption fingerprints to an access
rule and invitation window. Labels, roles, protocol and address format are not
vault identity. Participant encoding sorts a copy by SignerID; validation also
requires the input roster to be sorted. Party names derive from signer IDs.

An account binds AccountID, VaultHash, address format, protocol, key epoch and
window. AccountID provides uniqueness; there is no invitation nonce. Format/suite/
curve/scheme must agree. An account is one key and one address format, not one network.

DKG and activation bind account, exact manifest hash, epoch and their own attempt.
Activation challenges require a valid suite key and 32-byte nonce; activation
attempts and challenge hashes cannot be reused. Transaction intents add chain
and nonempty kind; the family validates the closed action set. Approvals bind
intent identity/hash before a signing attempt exists. Results bind the signing
attempt and exact raw bytes/hash; they are immutable outputs, not approvals.
Audit events can name a vault, an account, both or neither; VerifyChain checks
the local append-only signed hash chain offline.

## Certificates

AccountCertificate embeds both manifests and their exact hashes. Acceptances are
outside Canonical() so its hash exists before the first acceptance; EncodeFile
and DecodeAccountCertificateFile carry the full acceptance container.

VerifyDraft runs checks 1–13; Verify runs all 15, without stopping at the first
failure. Both take the caller's chain.Set. Missing address families fail with
chain.ErrFamilyAbsent, never skip verification. Nil records yield named failures,
not panics.

1. certificate version and vault structure.
2. embedded vault hash.
3. account structure and account/vault/epoch linkage.
4. embedded account-manifest hash.
5. DKG account/manifest/epoch/attempt bindings.
6. suite-specific public-key shape.
7. address derivation through the caller-provided chain.Set.
8. complete participant attestation set.
9. attestation identity fingerprints and signatures.
10. agreement between attestations and certificate.
11. authorized activation quorums and unique attempts/challenges.
12. coverage of every minimal quorum.
13. activation signatures under the account key.
14. complete participant acceptance set.
15. acceptance signatures naming this exact certificate hash.

Completeness and signature/agreement checks are separate: empty sets must not
pass vacuously. An internally consistent key/address replacement must still be
compared with participant attestations. Verification proves internal consistency,
not that the roster exists or that identities belong to real operators; trusted
out-of-band comparison is required. See [ADR-008](../docs/adr/008-vault-account-model.md).

## Enrollment, decoding and errors

Enrollment binds protocol version, signer/relay IDs, challenge, both public keys
and time. Signer hello binds the paired relay, its nonce and signer-issued durable
session generation. Relay hello binds the intended signer, identity key, nonce
and time; the relay does not issue signer generations.

Current artifact and certificate-container layouts are version 1; only signer
protocol 1 is supported. Strict positional decoders reject truncation, nonminimal
prefixes, repeated framing errors and tails. There is no dual decoding or fallback.
Preserve canonical bodies, signatures and raw results exactly; returned bytes
are owned copies. Clock-based freshness belongs to the caller.

Use errors.Is with ErrInvalid (shape/content), ErrUnsupported (layout/profile),
ErrSignatureInvalid (signature/attestation/audit chain) and ErrIntentInvalid
(transaction intent). Owning vectors reproduce exact bytes, hashes, signatures
and round trips; the vectors package checks catalog coverage in both directions.
