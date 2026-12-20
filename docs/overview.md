# Overview

VKS Signer is one self-hosted node of a threshold-signing group. It holds one participant's encrypted key shares and signs only what its local managers have approved, together with the other participants.

- **Who calls it.** A local manager, over the management HTTP API (through the hosted or a self-hosted UI). A paired coordinator, over the authenticated outbound gRPC relay connection that the worker opens; nothing dials the node.
- **What it owns.** Node identity and the master key, the encrypted key shares and cryptographic sessions (the signer worker), and local users, sessions, approvals, settings, pairing and the audit trail (the management API). Both processes share one PostgreSQL database and a protected data directory; the API cannot read the key-material table.
- **What it promises.** Required participants are enforced cryptographically, not by approval policy alone. There is no endpoint that signs caller-provided bytes or digests. Approval does not change the bytes the native protocol signs. Persisted results are stored byte for byte and a retry reads them instead of signing again. Secrets never reach logs, traces or errors. A local participation completion is not a signature: only a stored signed result counts as signed. See [compatibility and security constraints](reference/security-constraints.md).
- **What it does not own.** The coordinator and the other participants' nodes, the management UI (a separate project), and any deployment: contributor checks publish and deploy nothing. It does not recover lost key material: losing the master key or the key storage loses that participant.

## How it is built

Two processes share the database and the data directory. Neither applies migrations at startup. Application services depend on domain ports, infrastructure adapters implement those ports, and transport handlers translate validated requests; generated contract types stay at the transport boundary and never become domain models. Chain families own transaction preparation and approval views.

The worker maintains the outbound relay connection. Local owner activation and node naming do not gate worker signing, and database privilege boundaries are compatibility constraints along with the protocol bytes and approval rules.

The API is independently buildable without the native wrapper or CGO. The worker links the qualified cb-mpc/OpenSSL tuple. The `gofuzz` build tag selects go-ethereum's pure-Go secp256k1 implementation to avoid linking two C implementations.

See [PostgreSQL](postgres.md) and [owner recovery](local-auth-operations.md) for operational boundaries.

## Releases and Hub support

The worker speaks signer protocol 2 with the paired Hub. Its hello names the release it runs and what it can do, and the Hub answers whether it still supports that release.

This is an early version with a short support window. The Hub operator sets the window; currently it is about ten days. The Hub announces deadlines in advance in its answer, and mandatory updates are also announced in the release notes. Install updates as [first launch](first-launch.md#updates) describes.

**The release.** It comes from the version stamped into the build. A release tag `vX.Y.Z` and a pre-release tag such as `vX.Y.Z-rc.1` announce `X.Y.Z`. Every other build announces `0.0.0`: a build of a commit past a tag, a build of a modified tree (`-dirty`), and a build with no version.

**The capabilities.** `account.dkg.v1`, `account.activate.v1`, `transaction.sign.v1` and `vault.accept.v1`, plus one per chain family the build serves: `family.evm.v1`, `family.tron.v1` and `family.bitcoin.v1`. Solana is not served yet and is not announced.

**The Hub's answer.** When the Hub accepts the connection, its signed hello carries a support state: `supported`, or `update_available` when a newer release exists. The answer may also carry a deadline, after which the Hub's policy no longer accepts this release, a flag that a mandatory update is pending (this release still connects until the deadline), a reason and a detail. A state this build does not know reads as `unknown`. A Hub hello that does not verify with the Hub identity key pinned at pairing, or that speaks another signer protocol, still ends the process.

**A refusal.** When the Hub no longer accepts this release, it answers the hello with a signed refusal that names the minimum release it accepts, a reason and a detail. The worker acts on a refusal only if it verifies with the pinned Hub key, names this signer and the paired Hub, and answers the hello of this connection attempt. It then records the refusal, logs the minimum release and connects again after `SIGNER_HUB_REFUSED_RETRY` (default `1h`). The process keeps running, so a Hub whose policy changed admits it again without a restart; updating the node is the usual way out. A refusal that does not verify is an ordinary failed attempt, retried at the reconnect backoff.

**The support policy.** After each Hub answer, accepted or refused, the worker fetches the Hub's signed support policy, at most once per `SIGNER_HUB_POLICY_MIN_INTERVAL` (default `10m`). The policy lists the release lines the Hub accepts, with the latest patch, the deadline and any minimum patch of each. The worker keeps a policy only if it verifies with the pinned Hub key, names the paired Hub and was issued later than the stored one. A failed fetch keeps the stored policy. The policy is information for the operator: it never changes what the signer runs, and neither the Hub nor its policy can make the signer update or run code.

**Reading the Hub tolerantly.** Once the session is established, a frame this build does not recognise is answered as unsupported and the session continues, and an error code this build does not know is logged and the session continues. A Hub hello or refusal inside an established session ends that session, not the process, and the worker connects again. Before the handshake completes, anything other than the Hub's hello or refusal ends the attempt. The reconnect backoff starts over only after a session that lasted one heartbeat interval (`SIGNER_HUB_HEARTBEAT_INTERVAL`), so a Hub that accepts the hello and closes the stream at once does not make the worker reconnect every second.

**Where to see it.** `GET /v1/hub-support` on the management API shows the announced release and capabilities, the Hub's last answer with the time it was observed, and the latest verified policy. Owner and operator sessions can read it, as they can `GET /v1/status` ([access](local-auth-operations.md#node-status-access)). Until the Hub has answered, the state is `unknown`. The worker writes this record and the API only reads it; [PostgreSQL](postgres.md) describes the table.
