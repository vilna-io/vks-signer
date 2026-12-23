# Overview

VKS Signer is one self-hosted node of a threshold-signing group. It holds one participant's encrypted key shares and signs only what its local managers have approved, together with the other participants.

- **Who calls it.** A local manager, over the management HTTP API (through the hosted or a self-hosted UI). A paired coordinator, over the authenticated outbound gRPC relay connection that the worker opens; nothing dials the node.
- **What it owns.** Node identity and the master key, the encrypted key shares and cryptographic sessions (the signer worker), and local users, sessions, approvals, settings, pairing and the audit trail (the management API). Both processes share one PostgreSQL database and a protected data directory; the API cannot read the key-material table.
- **What it promises.** Required participants are enforced cryptographically, not by approval policy alone. There is no endpoint that signs caller-provided bytes or digests. The one decision the worker signs without a manager is the node's own rejection of a later vault version whose window closed undecided or whose revision the client stopped, within a bounded number of such rejections per vault and across the node. A version the node first receives after its deadline is rejected the same way at the next expiry sweep; until then the managers see it as expired, and they can never decide it. The node signs no such rejection in a vault marked as restored from a backup, in a vault it gave up its seat in, for a version it already accepted, or when the bound is used up: the invitation is then only shown as expired. Approval does not change the bytes the native protocol signs. Persisted results are stored byte for byte and a retry reads them instead of signing again. Secrets never reach logs, traces or errors. A local participation completion is not a signature: only a stored signed result counts as signed. See [compatibility and security constraints](reference/security-constraints.md).
- **What it does not own.** The coordinator and the other participants' nodes, the management UI (a separate project), and any deployment: contributor checks publish and deploy nothing. It does not recover lost key material: losing the master key or the key storage loses that participant.

## How it is built

Two processes share the database and the data directory. Neither applies migrations at startup. Application services depend on domain ports, infrastructure adapters implement those ports, and transport handlers translate validated requests; generated contract types stay at the transport boundary and never become domain models. Chain families own transaction preparation and approval views.

The worker maintains the outbound relay connection. Local owner activation and node naming do not gate worker signing, and database privilege boundaries are compatibility constraints along with the protocol bytes and approval rules.

The API is independently buildable without the native wrapper or CGO. The worker links the qualified cb-mpc/OpenSSL tuple. The `gofuzz` build tag selects go-ethereum's pure-Go secp256k1 implementation to avoid linking two C implementations.

See [PostgreSQL](postgres.md) and [owner recovery](local-auth-operations.md) for operational boundaries.

## Releases and Hub support

The worker speaks signer protocol 2 with the paired Hub. Its hello names the release it runs and what it can do, and the Hub answers whether it still supports that release.

This is an early version with a short support window, set by the Hub operator. The Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. Install updates as [first launch](first-launch.md#updates) describes.

**The release.** It comes from the version stamped into the build. A release tag `vX.Y.Z` and a pre-release tag such as `vX.Y.Z-rc.1` announce `X.Y.Z`. Every other build announces `0.0.0`: a build of a commit past a tag, a build of a modified tree (`-dirty`), a build with no version, a tag without a patch part such as `v1.2`, and a tag with a number above 999999.

**The capabilities.** `account.dkg.v1`, `account.activate.v1`, `transaction.sign.v1`, `vault.accept.v1` and `vault.revise.v1`, plus one per chain family the build serves: `family.evm.v1`, `family.tron.v1` and `family.bitcoin.v1`. Solana is not served yet and is not announced. With `vault.revise.v1` the Hub may include the node in [later versions of a vault](#later-vault-versions) and send it proposals of later versions, notices of where a version stands, a vault's lineage and the decisions the Hub holds as this node's own. The node in turn asks for a vault's lineage and reports version conflicts. Share backup and share restore are not announced, and their frames, empty or breaking the contract's rules, are answered as unsupported after the handshake.

**The Hub's answer.** When the Hub accepts the connection, its signed hello carries a support state: `supported`, or `update_available` when a newer release exists. The answer may also carry a deadline, after which the Hub's policy no longer accepts this release, a flag that a mandatory update is pending (this release still connects until the deadline), a reason and a detail. A state this build does not know reads as `unknown`. A Hub hello that does not verify with the Hub identity key pinned at pairing, that does not decode, that names another Hub or signer, or that speaks another signer protocol is not trusted: nothing in it is recorded, the attempt ends with an error in the log, and the worker connects again at the reconnect backoff. The process keeps running.

**A refusal.** When the Hub no longer accepts this release, it answers the hello with a signed refusal that names the minimum release it accepts, a reason and a detail. The worker acts on a refusal only if it verifies with the pinned Hub key, names this signer and the paired Hub, and answers the hello of this connection attempt. It then records the refusal, logs the minimum release and connects again after `SIGNER_HUB_REFUSED_RETRY` (default `1h`). The process keeps running, so a Hub whose policy changed admits it again without a restart; updating the node is the usual way out. A verified refusal also starts the reconnect backoff over, since the Hub did answer. A refusal that does not verify is an ordinary failed attempt, retried at the reconnect backoff.

**The support policy.** After each Hub answer, accepted or refused, the worker fetches the Hub's signed support policy. Two fetches start at least `SIGNER_HUB_POLICY_MIN_INTERVAL` (default `10m`) apart, measured between their starts, and no fetch starts while another is running. The policy lists the release lines the Hub accepts, with the latest patch, the deadline and any minimum patch of each. The worker keeps a policy only if it verifies with the pinned Hub key, names the paired Hub and was issued later than the stored one; a policy fetched before any Hub answer was recorded is dropped. A failed fetch keeps the stored policy. The policy is information for the operator: it never changes what the signer runs, and neither the Hub nor its policy can make the signer update or run code.

**Reading the Hub tolerantly.** Nothing the Hub sends after the handshake ends the process. Once the session is established, a frame of a kind this build does not handle (a payload kind a newer contract added, one this build does not implement, or none at all) is answered as unsupported and the session continues, whatever its content. A frame of a kind this build handles that breaks the contract's rules is refused on its own: an envelope is answered as an invalid envelope, every other frame is dropped, and the session continues; refusals are logged within a per-session budget. An error code this build does not know is logged and the session continues. A Hub hello or refusal inside an established session, a heartbeat naming another signer, and the codes that say the Hub does not serve this signer (`UNSUPPORTED_PROTOCOL`, `IDENTITY_MISMATCH`) end that session, not the process, and the worker connects again under its backoff. Before the handshake completes, anything other than the Hub's hello or refusal ends the attempt, including a protocol error and a frame that breaks the contract. The reconnect backoff starts over only after a session that lasted one heartbeat interval (`SIGNER_HUB_HEARTBEAT_INTERVAL`), so a Hub that accepts the hello and closes the stream at once does not make the worker reconnect every second.

**Where to see it.** `GET /v1/hub-support` on the management API shows the announced release and capabilities, the Hub's last answer, the time it was observed whenever the Hub has answered (whatever the state), and the latest verified policy. Owner and operator sessions can read it, as they can `GET /v1/status` ([access](local-auth-operations.md#node-status-access)). Until the Hub has answered, the state is `unknown`. The worker writes this record and the API only reads it; [PostgreSQL](postgres.md) describes the table.

## Later vault versions

A vault's first version names its participants, the seat each one holds and the access rule. A later version keeps the seats and the access rule and changes who holds some seats: it replaces a lost or departing node, or brings this node into a vault that already exists. Each version names the version it follows and is one step deeper (its `sequence`). A version is final, in force, only once every participant of it has accepted it. Key shares do not move: an account's shares stay with the seats of the version it was created under, so a new holder holds no share of an older account and takes part only in accounts created after its version is in force.

The Hub that proposes a version is not trusted. The node decides from its own record of the vault (the versions in force for it, the participants it has seen and those removed) and from decisions whose signatures it verified itself. A version becomes final for the node only when it holds a verified acceptance by every participant of that version, received in a notice or in a lineage.

The management API serves this as invitations of kind `replacement` beside the first-version invitations of kind `vault`: `GET /v1/invitations` and `GET /v1/invitations/{invitation_id}`, and the actions `accept`, `reject` and `revoke` under `/v1/invitations/{invitation_id}/actions/`. A removal is confirmed with `POST /v1/vaults/{vault_id}/actions/confirm-removal`. Reading invitations and every decision on them are for owner sessions only.

### What the node checks before showing a proposal

For a vault it holds, the node shows a proposal to its managers only when all of these hold:

- it is a valid later version of this vault, no deeper than sequence 63;
- the node still holds a seat in the vault, the vault is not marked as restored from a backup, and the node recorded no version conflict in it;
- the version was not withdrawn for the node before;
- it follows the node's current version, exactly one step deeper;
- it keeps the vault's shape: the same seats and the same access rule, so no seat moves between required and optional and the threshold stays;
- every new holder is new to the vault: its signer id and both key fingerprints appear in no version the node has seen and among no participant it recorded as removed. A former participant is never seated again;
- the holders it keeps can satisfy the access rule on their own, at least one seat changes, and fewer seats change than the smallest signing set has members;
- the node keeps its own seat with its own keys;
- its window, from creation to deadline, is at most 30 days, and it was created no more than 5 minutes ahead of the node's clock;
- no other acceptance of this node is live on the same previous version.

A proposal that fails is not shown and not stored, nothing is signed for it and no audit event is written; the worker logs it, within a log budget. A proposal deeper than the node's chain, whose previous version the node does not hold, makes the node ask the Hub for the vault's lineage, at most once a minute per vault in one session. A proposal that passes every check but whose deadline has passed is stored and handled under [the deadline](#the-deadline).

A node not yet in the vault judges a proposal that would bring it in on the vault's lineage: every version from the first, each with an acceptance by every participant. The lineage must verify and end at the version the proposal follows, the node must be named exactly once, with its own signer id and keys, on a seat whose holder changes, and the same checks on shape, new holders and dates apply. A lineage cannot prove that its first version is genuine: comparing the proposal's hash with the other administrators is what anchors it. Such a vault is listed only through its invitation until the proposal is final with the managers' acceptance; from then on it is listed as `accepted`.

### Accepting and rejecting

The invitation shows the version hash, the previous version's hash, every seat with its holder and previous holder, the participants the version removes, the accounts that would lose signing (their holders that keep their seats no longer satisfy the access rule of the account's own version) and warnings, such as a version that keeps a participant a version accepted by these managers removed. An acceptance carries four confirmations, each compared with what the node computes at that moment:

- `version_hash_confirmed`: the version hash. Compare it with the administrators of every other participant: nodes that show the same hash decide on the same version, and the hash covers the whole chain of versions before it;
- `new_holders_confirmed`: the fingerprints of every new holder are the ones those nodes show to their own administrators. The Hub chooses which keys a proposal names; only the new holders' administrators can say whether those keys are theirs;
- `removed_participants_confirmed`: exactly the removed participants. For each, its administrator, or the vault owner when the administrator cannot be reached, confirmed that the node is lost or leaves with this version. A Hub could otherwise remove a working participant;
- `accounts_losing_signing_confirmed`: exactly the accounts that would lose signing. Read the invitation itself before accepting: the list view carries only the count.

A missing or different confirmation is refused with `invitation.marks_missing`, a different account list with `invitation.accounts_unconfirmed`. A later version cannot be accepted while another acceptance of this node is live on the same previous version (`invitation.sibling_live`), or after its deadline (`invitation.expired`). A rejection needs no body; it is refused for a version this node already accepted.

An acceptance cannot be taken back. It is signed and sent to the Hub as the answer to its next invitation of that version, and if every other participant accepts, the version becomes final. A [revocation](#revoking-an-acceptance) adds a rejection beside it and does not remove it.

### The deadline

The node rejects on its own a later version its managers did not decide by the deadline, by the node's clock. The expiry sweep does it, every `SIGNER_EXPIRY_SWEEP_INTERVAL` (default `10s`). A version the node first receives after its deadline is stored and rejected the same way at the next sweep. Until the rejection is stored the invitation shows `expired`, and the managers can no longer decide it; afterwards it shows `rejected`. The node also rejects on its own a version whose revision the client stopped, when the Hub reports the stop.

Those rejections are the only decisions the node signs without its managers, and they are bounded: at most 8 kept per vault and previous version, and at most 16 across the vaults the node is joining whose managers decided nothing. A kept rejection makes room for a new one only once both the deadline and the rejection lie 24 hours in the past. With no room, the node signs nothing: at the deadline the invitation is only shown as expired, and after a stop it stays pending. The node signs no such rejection for a version it accepted, in a vault it gave up its seat in, or in a vault marked as restored from a backup.

### Revoking an acceptance

A participant may never accept, so a version can stay accepted by this node and never become final. A revocation signs a rejection of that version and withdraws it for the node; the invitation then shows `withdrawn`. The acceptance stays signed beside the rejection. If the Hub holds every acceptance, the version can still become final for the participants that never see the rejection, while this node does not follow it.

A revocation is allowed only when all of these hold: the managers accepted the version; it is neither final nor withdrawn for the node; the Hub's expiry notice for it is stored; at least 20 minutes have passed since the version's deadline, by the node's clock (the invitation's `revocable_from`); and the request carries `participants_checked: true`, the managers' confirmation that they checked with the other administrators that at least one participant did not accept this version and will not. A refusal is `invitation.revocation_not_allowed` with one of `final`, `withdrawn`, `no_expiry_notice`, `too_early` or `not_accepted` as its detail, or `invitation.marks_missing` without the confirmation.

The expiry notice is the Hub's statement that the deadline passed before every participant accepted, with the acceptances the Hub holds; the invitation shows it as `expiry_notice`. The node verifies the acceptances listed in it and keeps the first notice that does not prove an acceptance by everyone. It cannot verify what the notice leaves out: a Hub can omit acceptances it holds. A revocation is therefore safe only because the node waits 20 minutes counted from the version's own deadline, not from the notice, and because the administrators check with each other which participants accepted. Never revoke a version that every participant in fact accepted; wait for it to become final instead.

### The node's own removal

A version that gives this node's seat to another holder is never shown as an invitation: the node does not take part in deciding it. When the Hub offers such a version, the node keeps it as a removal offer if it follows the node's current version and passes the node's own rules (it seats no former participant again, the vault is not marked as restored and records no conflict), and the vault lists it under `removal_offers`. The same rules are checked again when the removal is confirmed, and before any version moves the node's chain, whether it arrives in a notice or in a lineage. After confirming the hash with the administrators of the other participants, the owner can record the removal with `POST /v1/vaults/{vault_id}/actions/confirm-removal` and that hash. Nothing is signed. The record commits the node: while it stands the node accepts and considers no other version that follows the same previous version, and never rejects the recorded version on its own. The owner cannot withdraw it; it lapses only when a participant's verified rejection withdraws that version. Refusals are `vault.removal_not_allowed` with one of `unknown_hash`, `not_current`, `withdrawn` or `sibling_live`.

The removing version does not need this node's acceptance to take effect, since this node is not one of its participants. Once it is final, with or without a record, the vault shows `membership: replaced`: the node takes part in no further signing session or later version of that vault, and the other participants refuse signing sessions that include it.

### A node restored from a backup

A vault can carry the mark `restored_from_backup`. A node restored from a backup may have signed decisions after the backup was taken that it no longer remembers, and cannot tell whether a version took effect while it was away. Deciding again could put two opposite signatures of this node on one version, or a second live acceptance on one previous version. While the mark is set the node decides nothing in that vault: accepting, rejecting, revoking and confirming a removal are refused with `vault.restored_from_backup`, proposals are not shown, and the node signs no rejection of its own. It asks the Hub for the vault's lineage in every session and takes back the decisions the Hub returns as its own, keeping only those that verify under its own identity key. This build does not set the mark on its own and has no operation that clears it.

### A version conflict

The node records a conflict when it receives proof, every participant's verified acceptance, that another version became final for the others at a depth where the node has a final version of its own, whether or not the node ever stored that version and in whatever order the proof arrives. It keeps at most 8 conflicts per vault. The vault then shows `version_conflict: true`: the node keeps signing with its own current version, considers no later version of the vault, decides none (a stored invitation there shows `withdrawn`, and accepting, rejecting and confirming a removal are refused), and reports the two versions to the Hub, again in every session. Two final versions at one depth mean the participants no longer agree on who holds the vault's seats. The administrators should compare with each other which version each node follows before anyone decides anything more in the vault. This build has no operation that clears `version_conflict`.

### What an administrator does with a withdrawn invitation

An invitation shows `withdrawn` when its version can no longer become final for this node: a participant's verified rejection arrived, a sibling on the same previous version became final, the node rejected it on its own, the managers revoked their acceptance, or the vault records a conflict. There is nothing to decide on it; it stays in the list as a record.

### When a version this node revoked became final for the others

A revocation adds a rejection beside the acceptance; if the Hub held every acceptance, the other participants can still make the version final. This node is then not on the others' chain: it keeps serving the accounts of its own versions and takes part in no account created under the version it revoked. The administrators should compare with each other which version each node follows. This build has no operation that returns the node to the others' chain.

### What a hostile Hub can and cannot do

A Hub can withhold or delay frames, propose versions nobody asked for, omit acceptances from an expiry notice and fill the node's bounded storage, which can push out undecided proposals. It cannot:

- grow the node's storage without bound: at most 8 undecided versions per vault and previous version (the oldest goes first), 16 vaults being joined without a decision, 16 lineages held for versions not yet received, 8 conflicts per vault and versions no deeper than sequence 63; a frame is at most 4 MiB, and a larger one ends the session at the transport; a frame is checked against the contract's rules when it is read, and every manifest, decision and lineage in it is then held to the largest a genuine one can be before it is hashed or verified; receiving a version writes no audit event;
- make the node sign more than the bounded rejections above, or ask for lineages more than once a minute per vault and session;
- get a version accepted without the managers, make one final without a verified acceptance by every participant, or seat a former participant again.
