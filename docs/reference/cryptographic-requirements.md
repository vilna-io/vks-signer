# Cryptographic requirements

Required participants belong in the access structure used during distributed key generation. For example, `owner AND 1-of(limits, manager)` must not be replaced with ordinary 2-of-3 signing plus an application-level owner check.

The negative cryptographic check gives only the limits and manager shares to the backend, bypassing application authorization. They must not produce a valid signature. A UI refusal is not evidence of cryptographic enforcement. `mise run test:quorum` exercises the production adapter with an authorized control quorum.

Never expose a generic digest/arbitrary-byte signing endpoint. Digests are derived from structured intents by the owning chain family. Retain canonical/low-S and public-key recovery checks where required by the chain.
