# Compatibility and security constraints

- Required participants are enforced cryptographically, not merely by approval policy.
- No generic signing endpoint accepts arbitrary bytes or caller-provided digests.
- Secrets, decrypted MPC payloads, enrollment tokens and full ciphertext blobs must not reach logs, traces, errors or test artifacts. Secret-bearing types explicitly redact formatting and reject serialization.
- Losing required key storage permanently loses that participant. Database backups are useful only with the matching existing master key, identity and configuration; they do not recover missing key shares. This holds for the share backup tables too: the recovery private keys in them are sealed under the master key.
- Share backups are encrypted to the holders' recovery keys, and a set of recovery private keys that satisfies a vault's access rule decrypts a copy of a seat's share. A recovery key therefore has the strength of a share: its private key is sealed under the master key, never leaves the worker and never reaches the API, and this build never revokes or replaces the key. No production code path decrypts a copy.
- The native library can write lines to the worker's standard error that no budget of the node limits, and a Hub together with a holder or a participant can cause them without limit. The worker's standard error must be bounded where it is collected: the bundled Compose file bounds it by default; a worker run another way must be bounded by rotation or a size limit at its service manager or container runtime ([first launch](../first-launch.md#2-start-the-node)).
- PostgreSQL is the API/worker coordination boundary. Keep independent identities and privileges. Do not introduce an in-process or broker bypass.
- Generated OpenAPI/protobuf types stay at transport boundaries. Domain and application services own their ports.
- Persist signed artifacts and terminal results byte-for-byte. Retrying reads recorded results rather than signing again. A local participation completion is not a collected signature.
- The master key remains in `<SIGNER_DATA_DIR>/master.key`. Runtime must not silently reset custody or repair missing initialization markers.
- Preserve `RelWithDebInfo`, native validation, the qualified OpenSSL tuple and `gofuzz`. Build provenance and account backend compatibility are separate identities.
- Verify chain identifiers against payloads before computing digests. Only live attempts and active shares may sign.
- Native execution is bounded by the attempt lease, independently of a transient relay connection. Confirmed relay acceptance governs lease extension; reconnect must not reorder sealed per-recipient messages.
- Release, capabilities and the Hub's support policy are compatibility information, never a source of trust or authorization. A Hub refusal is acted on, and a policy stored, only after it verifies with the Hub key pinned at pairing; neither the Hub nor its policy can make the signer update or run code, and a verified refusal never ends the worker process.
- Local API authentication and explicit activation are required. They do not become a new worker-signing gate.
