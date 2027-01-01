# Overview

VKS Signer is one self-hosted node of a threshold-signing group. It holds one participant's encrypted key shares and signs only what its local managers have approved, together with the other participants.

- **Who calls it.** A local manager, over the management HTTP API (through the hosted or a self-hosted UI). A paired coordinator, over the authenticated outbound gRPC relay connection that the worker opens; nothing dials the node.
- **What it owns.** Node identity and the master key, the encrypted key shares and cryptographic sessions (the signer worker); local users, sessions, approvals, settings, pairing and the audit trail (the management API). Both processes share one PostgreSQL database and a protected data directory; the API cannot read the key-material table.
- **What it promises.** Required participants are enforced cryptographically, not by approval policy alone. There is no endpoint that signs caller-provided bytes or digests. The one decision the worker signs without a manager is the node's own rejection of a later vault version whose window closed undecided or whose revision the client stopped, within a bounded number of such rejections per vault and across the node. A version the node first receives after its deadline is rejected the same way at the next expiry sweep; until then the managers see it as expired, and they can never decide it. The node signs no such rejection in a vault it gave up its seat in, for a version it already accepted, or when the bound is used up: the invitation is then only shown as expired. Approval does not change the bytes the native protocol signs. Persisted results are stored byte for byte and a retry reads them instead of signing again. Secrets never reach logs, traces or errors. A local participation completion is not a signature: only a stored signed result counts as signed. See [compatibility and security constraints](reference/security-constraints.md).
- **What it does not own.** The coordinator and the other participants' nodes, the management UI (a separate project), and any deployment: contributor checks publish and deploy nothing. It does not restore lost key material: losing the master key or the key storage loses that participant's shares on this node.

## How it is built

Two processes share the database and the data directory. Neither applies migrations at startup. Application services depend on domain ports, infrastructure adapters implement those ports, and transport handlers translate validated requests; generated contract types stay at the transport boundary and never become domain models. Chain families own transaction preparation and approval views.

The worker maintains the outbound relay connection. Local owner activation and node naming do not gate worker signing, and database privilege boundaries are compatibility constraints along with the protocol bytes and approval rules.

The API is independently buildable without the native wrapper or CGO. The worker links the qualified cb-mpc/OpenSSL tuple. The `gofuzz` build tag selects go-ethereum's pure-Go secp256k1 implementation to avoid linking two C implementations.

See [PostgreSQL](postgres.md) and [owner recovery](local-auth-operations.md) for operational boundaries.

## Releases and Hub support

The worker speaks signer protocol 1 with the paired Hub. Its hello names the release it runs and what it can do, and the Hub answers whether it still supports that release.

This is an early version with a short support window, set by the Hub operator. The Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. Install updates as [first launch](first-launch.md#updates) describes.

**The release.** It comes from the version stamped into the build. A release tag `vX.Y.Z` and a pre-release tag such as `vX.Y.Z-rc.1` announce `X.Y.Z`. Every other build announces `0.0.0`: a build of a commit past a tag, a build of a modified tree (`-dirty`), a build with no version, a tag without a patch part such as `v1.2`, and a tag with a number above 999999.

**The capabilities.** One per chain family the build serves: `family.evm.v1`, `family.tron.v1` and `family.bitcoin.v1`. Solana is not served and is not announced. Every operation of the protocol, [later versions of a vault](#later-vault-versions) and [changes of access](#changes-of-access) among them, is implied by the protocol number, so the hello names no operation.

**The Hub's answer.** When the Hub accepts the connection, its signed hello carries a support state: `supported`, or `update_available` when a newer release exists. The answer may also carry a deadline, after which the Hub's policy no longer accepts this release, a flag that a mandatory update is pending (this release still connects until the deadline), a reason and a detail. A state this build does not know reads as `unknown`. A Hub hello that does not verify with the Hub identity key pinned at pairing, that does not decode, that names another Hub or signer, or that speaks another signer protocol is not trusted: nothing in it is recorded, the attempt ends with an error in the log, and the worker connects again at the reconnect backoff. The process keeps running.

**A refusal.** When the Hub no longer accepts this release, it answers the hello with a signed refusal that names the minimum release it accepts, a reason and a detail. The worker acts on a refusal only if it verifies with the pinned Hub key, names this signer and the paired Hub, and answers the hello of this connection attempt. It then records the refusal, logs the minimum release and connects again after `SIGNER_HUB_REFUSED_RETRY` (default `1h`). The process keeps running, so a Hub whose policy changed admits it again without a restart; updating the node is the usual way out. A verified refusal also starts the reconnect backoff over, since the Hub did answer. A refusal that does not verify is an ordinary failed attempt, retried at the reconnect backoff.

**The support policy.** After each Hub answer, accepted or refused, the worker fetches the Hub's signed support policy. Two fetches start at least `SIGNER_HUB_POLICY_MIN_INTERVAL` (default `10m`) apart, measured between their starts, and no fetch starts while another is running. The policy lists the release lines the Hub accepts, with the latest patch, the deadline and any minimum patch of each. The worker keeps a policy only if it verifies with the pinned Hub key, names the paired Hub and was issued later than the stored one; a policy fetched before any Hub answer was recorded is dropped. A failed fetch keeps the stored policy. The policy is information for the operator: it never changes what the signer runs, and neither the Hub nor its policy can make the signer update or run code.

**Reading the Hub tolerantly.** Nothing the Hub sends after the handshake ends the process. Once the session is established, a frame of a kind this build does not handle (a payload kind a newer contract added, one this build does not implement, or none at all) is answered as unsupported and the session continues, whatever its content. A frame of a kind this build handles that breaks the contract's rules is refused on its own: an envelope is answered as an invalid envelope, every other frame is dropped, and the session continues; refusals are logged within a per-session budget. An error code this build does not know is logged and the session continues. A Hub hello or refusal inside an established session, a heartbeat naming another signer, and the codes that say the Hub does not serve this signer (`UNSUPPORTED_PROTOCOL`, `IDENTITY_MISMATCH`) end that session, not the process, and the worker connects again under its backoff. Before the handshake completes, anything other than the Hub's hello or refusal ends the attempt, including a protocol error and a frame that breaks the contract. The reconnect backoff starts over only after a session that lasted one heartbeat interval (`SIGNER_HUB_HEARTBEAT_INTERVAL`), so a Hub that accepts the hello and closes the stream at once does not make the worker reconnect every second.

**Where to see it.** `GET /v1/hub-support` on the management API shows the announced release and capabilities, the Hub's last answer, the time it was observed whenever the Hub has answered (whatever the state), and the latest verified policy. Owner and operator sessions can read it, as they can `GET /v1/status` ([access](local-auth-operations.md#node-status-access)). Until the Hub has answered, the state is `unknown`. The worker writes this record and the API only reads it; [PostgreSQL](postgres.md) describes the table.

## Later vault versions

A vault's first version names its participants, the access rule and the seat each participant holds. A later version keeps the seats and the access rule and changes who holds some seats: it replaces a lost or departing node, or brings this node into a vault that already exists. Each version names the version it follows and is one step deeper (its `sequence`). A later version is final, in force, only once every participant of it has accepted it. An account stands on the version it was created under until a [change of access](#changes-of-access) moves it to a later one; a new holder signs for an existing account only once the change has moved it.

The Hub that proposes a version is not trusted. The node decides from its own record of the vault (the versions in force for it, the participants it has seen and those removed) and from decisions whose signatures it verified itself. A later version becomes final for the node only when it holds a verified acceptance by every participant of that version, received in a notice or in a lineage. A first version is in force for the node once its managers accepted it. Every participant of a first version accepts it as well, and the node stores those acceptances when a lineage it verified brings them; it needs them only where it rebuilds the vault's lineage, such as for a version that forks off its chain. A node that does not hold them asks the Hub for the vault's lineage when a notice shows such a fork, and records the fork from that lineage.

The management API serves this as invitations of kind `replacement` beside the first-version invitations of kind `vault`: `GET /v1/invitations` and `GET /v1/invitations/{invitation_id}`, and the actions `accept`, `reject` and `revoke` under `/v1/invitations/{invitation_id}/actions/`. A removal is confirmed with `POST /v1/vaults/{vault_id}/actions/confirm-removal`. Reading invitations and every decision on them are for owner sessions only.

### What the node checks before showing a proposal

For a vault it holds, the node shows a proposal to its managers only when all of these hold:

- it is a valid later version of this vault, no deeper than sequence 63;
- the node still holds a seat in the vault, and the node recorded no version conflict in it;
- the version was not withdrawn for the node before;
- it follows the node's current version, exactly one step deeper;
- it keeps the vault's shape: the same seats and the same access rule, so no seat moves between required and optional and the threshold stays;
- every new holder is new to the vault: its signer id and both key fingerprints appear in no version the node has seen and among no participant it recorded as removed. A former participant is never seated again;
- the holders it keeps can satisfy the access rule on their own, at least one seat changes, and fewer seats change than the smallest signing set has members;
- the node keeps its own seat with its own keys;
- its window, from creation to deadline, is at most 30 days, and it was created no more than 5 minutes ahead of the node's clock;
- no other acceptance of this node is live on the same previous version.

A proposal that fails is not shown and not stored, nothing is signed for it and no audit event is written; the worker logs it, within a log budget. A proposal deeper than the node's chain, whose previous version the node does not hold, makes the node ask the Hub for the vault's lineage, at most once a minute per vault in one session. A proposal that passes every check but whose deadline has passed is stored and handled under [the deadline](#the-deadline).

A node not yet in the vault judges a proposal that would bring it in on the vault's lineage: every version from the first, each with an acceptance by every participant of it. The lineage must verify and end at the version the proposal follows, the node must be named exactly once, with its own signer id and keys, on a seat whose holder changes, and the same checks on shape, new holders and dates apply. A lineage cannot prove that its first version is genuine: comparing the proposal's hash with the other administrators is what anchors it. Such a vault is listed only through its invitation until the proposal is final with the managers' acceptance; from then on it is listed as `accepted`.

### Accepting and rejecting

The invitation shows the version hash, the previous version's hash, every seat with its holder and previous holder, the participants the version removes, the accounts at risk and warnings, such as a version that keeps a participant a version accepted by these managers removed. The accounts at risk are `accounts_at_risk`: the accounts of the vault the node holds that could not be brought to the version, because their holders that keep their seats would not satisfy the access rule of the account's own version; such an account keeps signing only with the signers of its own version ([what the at-risk list counts](#what-the-at-risk-list-counts)).

`accounts_at_risk_hash` is the hash of that list. The list view carries the count (`accounts_at_risk_count`) and the hash, not the ids. An acceptance carries four confirmations, each compared with what the node computes at that moment:

- `version_hash_confirmed`: the version hash. Compare it with the administrators of every other participant: nodes that show the same hash decide on the same version, and the hash covers the whole chain of versions before it;
- `new_holders_confirmed`: the fingerprints of every new holder are the ones those nodes show to their own administrators. The Hub chooses which keys a proposal names; only the new holders' administrators can say whether those keys are theirs;
- `removed_participants_confirmed`: exactly the removed participants. For each, its administrator, or the vault owner when the administrator cannot be reached, confirmed that the node is lost or leaves with this version. A Hub could otherwise remove a working participant;
- `accounts_at_risk_hash`: the invitation's `accounts_at_risk_hash`, the hash of the empty list when nothing is at risk. Read the invitation itself before accepting, so that the accounts you confirm are the ones you saw.

A missing or different version hash, new holders confirmation or list of removed participants is refused with `invitation.marks_missing`, and so is a missing `accounts_at_risk_hash`. An `accounts_at_risk_hash` other than the hash of the at-risk list the node computes when it commits the acceptance is refused with `invitation.accounts_unconfirmed`: the list changed, for example because the node holds another account of the vault meanwhile, so read the invitation again and accept with its new hash. An acceptance needs the list: if the node cannot compute it, nothing is recorded and the request answers an internal error. A rejection and a [revocation](#revoking-an-acceptance) do not depend on that list: if the node cannot compute it, the decision is still recorded and the request answers `backend.failure` for the read that answers it. A retry answers the same error, and the decision shows in the audit log. A later version cannot be accepted while another acceptance of this node is live on the same previous version (`invitation.sibling_live`), or after its deadline (`invitation.expired`). A rejection needs no body; it is refused for a version this node already accepted.

An acceptance cannot be taken back. It is signed and sent to the Hub as the answer to its next invitation of that version, and if every other participant accepts, the version becomes final. A [revocation](#revoking-an-acceptance) adds a rejection beside it and does not remove it.

### What the at-risk list counts

The node computes the at-risk list from what it holds at the time of each read: its active accounts of the vault, the vault version each stands on, the proposed version and the participants it knows were removed from the vault. A holder of an account's own version counts only when the proposed version still seats it on the same seat, with the same signer id and the same identity and encryption key fingerprints, and it is not among the removed participants, matched by signer id. An account is listed when its counting holders no longer satisfy the access rule of the account's own version, the rule its key was generated under.

- The list and its hash are computed for every invitation of a later version, decided ones included. The list of an invitation already decided can change later; what an acceptance confirmed is recorded in its audit event, as a digest of its confirmations, the at-risk hash among them.
- A read of an invitation, and the list of invitations, fails as a whole when the stored facts of a vault are inconsistent, for example an account whose vault version the node does not store. The request answers an internal error (`backend.failure` or `storage.failure`) instead of a shorter list.

### The deadline

The node rejects on its own a later version its managers did not decide by the deadline, by the node's clock. The expiry sweep does it, every `SIGNER_EXPIRY_SWEEP_INTERVAL` (default `10s`). A version the node first receives after its deadline is stored and rejected the same way at the next sweep. Until the rejection is stored the invitation shows `expired`, and the managers can no longer decide it; afterwards it shows `rejected`. The node also rejects on its own a version whose revision the client stopped, when the Hub reports the stop.

Those rejections are the only decisions the node signs without its managers, and they are bounded: at most 8 kept per vault and previous version, and at most 16 across the vaults the node is joining whose managers decided nothing. A kept rejection makes room for a new one only once both the deadline and the rejection lie 24 hours in the past. With no room, the node signs nothing: at the deadline the invitation is only shown as expired, and after a stop it stays pending. The node signs no such rejection for a version it accepted, or in a vault it gave up its seat in.

### Revoking an acceptance

A participant may never accept, so a version can stay accepted by this node and never become final. A revocation signs a rejection of that version and withdraws it for the node; the invitation then shows `withdrawn`. The acceptance stays signed beside the rejection. If the Hub holds every acceptance, the version can still become final for the participants that never see the rejection, while this node does not follow it.

A revocation is allowed only when all of these hold: the managers accepted the version; it is neither final nor withdrawn for the node; the Hub's expiry notice for it is stored; at least 20 minutes have passed since the version's deadline, by the node's clock (the invitation's `revocable_from`); and the request carries `participants_checked: true`, the managers' confirmation that they checked with the other administrators that at least one participant did not accept this version and will not. A refusal is `invitation.revocation_not_allowed` with one of `final`, `withdrawn`, `no_expiry_notice`, `too_early` or `not_accepted` as its detail, or `invitation.marks_missing` without the confirmation.

The expiry notice is the Hub's statement that the deadline passed before every participant accepted, with the acceptances the Hub holds; the invitation shows it as `expiry_notice`. The node verifies the acceptances listed in it and keeps the first notice that does not prove an acceptance by everyone. It cannot verify what the notice leaves out: a Hub can omit acceptances it holds. A revocation is therefore safe only because the node waits 20 minutes counted from the version's own deadline, not from the notice, and because the administrators check with each other which participants accepted. Never revoke a version that every participant in fact accepted; wait for it to become final instead.

### The node's own removal

A version that gives this node's seat to another holder is never shown as an invitation: the node does not take part in deciding it. When the Hub offers such a version, the node keeps it as a removal offer if it follows the node's current version and passes the node's own rules (it seats no former participant again and the vault records no conflict), and the vault lists it under `removal_offers`. The same rules are checked again when the removal is confirmed. The rules about the version itself, that it follows the node's current version validly and seats no former participant again, are also checked before any version moves the node's chain, whether it arrives in a notice or in a lineage. After confirming the hash with the administrators of the other participants, the owner can record the removal with `POST /v1/vaults/{vault_id}/actions/confirm-removal` and that hash. Nothing is signed. The record commits the node: while it stands the node accepts and considers no other version that follows the same previous version, and never rejects the recorded version on its own. The owner cannot withdraw it; it lapses only when that version is withdrawn for the node, by a participant's verified rejection or because another version on the same previous version became final. Refusals are `vault.removal_not_allowed` with one of `unknown_hash`, `not_current`, `withdrawn` or `sibling_live`.

The removing version does not need this node's acceptance to take effect, since this node is not one of its participants. Once it is final, with or without a record, the vault shows `membership: replaced`: the node takes part in no later version, key generation or change of access of that vault, and keeps signing only for the accounts that stand on a version in which it holds a seat ([a removed node](#a-removed-node)).

### A version conflict

The node records a conflict when it receives proof, every participant's verified acceptance, that another version became final for the others at a depth where the node has a final version of its own, whether or not the node ever stored that version and in whatever order the proof arrives. A notice of such a version is enough when the node can rebuild the vault's lineage from its own chain. When the node does not hold the acceptances of the vault's first version, it asks the Hub for the vault's lineage instead, at most once a minute per vault in a session, and records the conflict, the holders the other version removed and any seat it took from this node once the lineage arrives; a Hub that does not answer leaves the fork unrecorded on this node. It keeps at most 8 conflicts per vault. The vault then shows `version_conflict: true`: the node keeps signing with its own current version, considers no later version of the vault, and reports the two versions to the Hub, again in every session. The managers can no longer accept or reject a version there, or confirm a removal: an undecided invitation there shows `withdrawn`. An acceptance they gave before keeps showing `accepted`, and can still be revoked under the usual conditions. At its deadline the node still rejects on its own a pending version it holds there. Two final versions at one depth mean the participants no longer agree on who holds the vault's seats. The administrators should compare with each other which version each node follows before anyone decides anything more in the vault. The node has no operation that clears `version_conflict`.

### What an administrator does with a withdrawn invitation

An invitation shows `withdrawn` when its version can no longer become final for this node and nobody rejected it: a participant's verified rejection arrived, a sibling on the same previous version became final, or the managers revoked their acceptance; an undecided invitation also shows `withdrawn` once its version no longer follows the node's current version, once the node gave up its seat in the vault, or once the vault records a conflict. A version the managers or the node itself rejected shows `rejected` instead, and one in force shows `final`. There is nothing to decide on a withdrawn invitation; it stays in the list as a record.

### When a version this node revoked became final for the others

A revocation adds a rejection beside the acceptance; if the Hub held every acceptance, the other participants can still make the version final. This node is then not on the others' chain: it keeps serving the accounts of its own versions and takes part in no account created under the version it revoked. The administrators should compare with each other which version each node follows. There is no operation that returns the node to the others' chain.

### What a hostile Hub can and cannot do

A Hub can withhold or delay frames, propose versions nobody asked for, omit acceptances from an expiry notice and fill the node's bounded storage, which can push out undecided proposals. It cannot:

- grow the node's storage without bound: at most 8 undecided versions per vault and previous version (the oldest goes first), 16 vaults being joined without a decision, 16 lineages held for versions not yet received, 8 conflicts per vault and versions no deeper than sequence 63; a frame is at most 4 MiB, and a larger one ends the session at the transport; a frame is checked against the contract's rules when it is read, and every manifest, decision and lineage in it is then held to the largest a genuine one can be before it is hashed or verified; receiving a version writes no audit event;
- make the node sign more than the bounded rejections above, or ask for lineages more than once a minute per vault and session;
- get a version accepted without the managers, make one final without a verified acceptance by every participant, or seat a former participant again.

## Accounts

An account is one key of a vault, generated by the holders of a vault version together. The Hub announces the account's manifest, the node admits it and takes part in the key generation, and the account becomes active once the node accepted its certificate, first as a draft and then complete with every holder's acceptance.

### Where a new account can be created

The node admits a new account only under its own current final version of the vault: the first version while no later version is final, otherwise the deepest later version it made final. The vault must be one its managers accepted or one it joined through a later version, the node must still hold its seat in it, and the version may name no participant the node knows was removed from the vault. An account under an earlier version of the vault is refused: its key would go to holders the vault no longer has. A recorded [version conflict](#a-version-conflict) does not stop new accounts, since the node keeps working by its own chain, but an account is refused when its version names a participant the conflicting version removed. When the key generation starts, the node checks these rules again before it contacts any peer.

An account manifest above key epoch 0 names a later key of an existing account, which the node never generates: it judges such a manifest as a [change of access](#admitting-a-run) of the account. A manifest at key epoch 0 of an account of which the node stores a certificate is refused: that account exists elsewhere, so the manifest is not a key generation. A key generation and a change that makes the node a holder share [the account limit](#the-account-limit).

### The key attestation

When the key generation completes, the node signs a key attestation with its identity key. It names the account, its manifest hash and key epoch, the attempt, the account's public key and address, the node's signer id, its seat in the vault version, the public part of its own share and the library's session id, and carries the node's identity public key, so that a certificate can be verified without the node. The node reads that public part from its share before it seals the share. It stores the attestation with the attempt, writes a `key_attestation_emitted` audit event and answers it in the `key_attestation` frame. A repeated announcement of the attempt is answered with the stored attestation, byte for byte.

Every holder of a [change of access](#the-run) signs a key attestation of its new share in the same way, naming the base certificate as well.

### The account certificate

A certificate collects every holder's key attestation, one for every seat of the version, and the activation self-tests, and carries the vault's lineage from its first version to the version the account is made under; the complete certificate adds every holder's acceptance. Beside the library's checks, the node accepts a certificate only when all of these hold:

- it names this account, the account manifest the node admitted, key epoch 0, and the vault version the account was admitted under, byte for byte;
- its public key and address are the ones the node's own key generation produced, read from the attestation the node stored for it;
- the attestation for the node's seat is, byte for byte, the key attestation the node signed and stored;
- its lineage is the node's chain of final versions of the vault, or a start of it, version by version from the first.

The other holders' attestations are verified under their identity keys, but the public share each one names stays its holder's signed claim: at an account's first certificate the node holds nothing to compare it with. As the certificate of a key generation, a certificate that continues an earlier certificate, by naming one or by a key epoch above 0, is refused. A certificate above key epoch 0 never takes this path: it is judged against the certificate it continues, its draft by [accepting the next certificate](#accepting-the-next-certificate) and its complete form by [the switch](#the-switch). The node signs no acceptance of a certificate it refuses.

The node keeps its acceptance of a certificate in the account's certificate row at that key epoch, with the certificate's hash. A certificate the node already accepted at its key epoch is answered with the stored acceptance, byte for byte, and another certificate at that epoch is refused. Otherwise the node signs an acceptance only above the greatest key epoch at which it accepted a certificate of the account, so at most one per account and key epoch. It signs outside any database transaction, then, in one transaction under the locks of the account's vault and the account, judges the stored rows again, stores the acceptance, writes the `certificate_accepted` audit event, and only then answers. The final certificate is stored on the same row with the node's signed statement that it stored it ([the switch](#the-switch)).

## The native library's standard error

The native library can write a line to the worker's standard error for a call that fails, such as a step of a key generation, signing or self-test session. These lines reach the stream the worker writes its log to, but they are not lines of that log, and no budget of the node limits them. A Hub together with a participant of a session can cause such lines without limit. The worker's standard error must therefore be bounded where it is collected: the bundled Compose file bounds it by default, and a worker run another way must be bounded by rotation or a size limit at its service manager or container runtime ([first launch](first-launch.md#2-start-the-node)).

## Changes of access

A [later vault version](#later-vault-versions) gives at least one seat to a holder new to the vault. A change of access moves an existing account onto such a version: the holders of the new version run the library's change of access together, each comes out with a new share of the same account key, and once every holder accepted the account's next certificate each node switches to its new share and erases the old ones. The account keeps its key and its address. No manager decides anything about a change: the managers decided when they accepted the vault version.

Until its switch, every holder keeps its new share beside its active one and goes on signing with the active share only. A holder new to the account holds no share until its run ends and signs nothing for the account before its switch.

The management API shows a change through the account list and the audit log. An account the node is becoming a holder of is listed `provisioning`, with the address of the account and the key epoch of the run, until the switch makes it `active`. The audit log records each run and self-test as a ceremony (`ceremony_started`, `ceremony_failed`), the new share a run stored (`material_persisted`, `key_attestation_emitted`), the acceptance of the next certificate (`transfer_certificate_accepted`) and the switch (`account_switched`).

### What the Hub sends

The Hub drives a change in this order:

1. To a holder new to the account, the base: the latest final certificate of the account, as an `account_certificate` control. The node stores it and answers `stored` with its signed statement that it stored it.
2. The account manifest of the change, at a key epoch above 0 under the new version. The frame names the base key epoch, the set T of holders of the base's version whose shares carry the key into the run (one to five, ascending by id), a deadline and up to five proofs of a spent key epoch. Each holder of the new version admits a run of its own.
3. The rounds of the run, over the relay. A holder of the base's version outside T takes part with its share as well; a holder new to the account takes part without one. When the run ends, each holder stores its new share as pending and answers with its key attestation.
4. Activation requests: self-tests of the new shares by the minimal quorums of the new version, one at a time.
5. The draft of the account's next certificate, which each holder answers with its signed acceptance.
6. The final certificate, the draft with every holder's acceptance. Each holder stores it, switches to its new share and answers `stored`.

Every frame of a change is answered from the node's own records. A frame the node cannot judge yet is answered "not yet" (`vault_version_behind`, `account_state_behind` or `window_limit`), stores nothing, and the Hub sends it again. A refusal is one of `not_participant`, `no_share`, `account_limit`, `version_left`, `attempt_failed` or `check_failed`. A repeat of work the node did is answered from what it stored, byte for byte.

### Admitting a run

The node admits a change manifest only when all of these hold, in this order; the first that fails decides the answer:

- the frame's key epoch and account are the manifest's, T is one to five ids in ascending order, the manifest is at most 2,048 bytes and validates, declares a window of at most 30 days, was created no more than 5 minutes ahead of the node's clock, and its expiry is not before the frame's deadline, and the node runs the manifest's suite (`check_failed`);
- the attempt id names no other run of the node (`check_failed`); the same request under the same attempt is a repeat, answered from its run;
- neither the deadline nor the manifest's expiry has passed (`attempt_failed`);
- the manifest names the node's current final version of the vault: a version not final for the node yet is "not yet" (`vault_version_behind`), one the node left behind `version_left`, one off its chain `check_failed`; and that version seats the node (`not_participant`);
- the node stores the final certificate at the base key epoch ("not yet", `account_state_behind`), it is the latest final certificate the node holds of the account, the manifest keeps its account, address format and suite, and its version is a final version of the node's chain below the new one, by any number of versions (`check_failed`);
- every member of T holds a seat in the base's version and in the new version, and T is a set the base version's access rule authorises (`check_failed`);
- a holder of the base's version holds its active share at the base key epoch (`no_share`);
- every proof of a spent key epoch is a holder's signed acceptance of the account that verifies under the identity key the node's record of the new version holds for that holder, one per holder (`check_failed`);
- the key epoch lies above the floor and at most 16 above it (`check_failed`). The floor is the greater of the base key epoch and the greatest key epoch at which the node accepted a certificate of the account, raised by the proofs: one holder's proof raises it by at most 2^32, and proofs by a set of holders the new version's access rule authorises raise it without that bound;
- the account's run count is below 32 ("not yet", `window_limit`);
- for a holder new to the account, the [account limit](#the-account-limit) leaves room (`account_limit`).

The node judges the frame on one consistent read and again under the locks of the unit that stores the run. The unit takes one from the run count, ends the account's live run, if any, erases the account's pending share, never an accepted or active one, and, for a holder new to the account, stores the account `provisioning`. A refusal stores nothing.

An account has one live run at a time. A new manifest of the account ends the live run and replaces it; envelopes of the ended run reach no other run.

### The run

The run takes every input from the node's own records except T and the attempt id: the base certificate, both versions, the node's own share and the order of the parties, which the node sorts by signer id bytes. A holder of the base's version passes its active share at the base key epoch; a holder new to the account passes none. The node checks the session's peers against the new version before it opens its share and zeroes the opened share however the run ends.

The new share must hold the base certificate's public key, at every holder; a run whose key differs ends with nothing stored. The node seals the new share under its master key and signs a key attestation: the account, the manifest, the key epoch, the attempt, the account's key and address, the node's seat in the new version, the public part of its new share, the library's session id and the hash of the base certificate. It then stores the share as pending and the attestation with the run, in one unit that checks again that the run is still live, that the new version is still the node's current final version and seats it, and that the base is still the latest final certificate of the account. A run that fails any of these stores nothing. A restart ends every live run, and a repeat of its manifest is answered `attempt_failed`.

### The self-tests

A self-test proves that the new shares of one minimal quorum of the new version sign together. The Hub sends each member of the quorum an `activation_request` whose challenge names the account, the run's manifest, its key epoch, the account's public key and a nonce. The node signs with its pending or accepted share of the run, under the new version; the member with the smallest id receives the quorum's signature over the challenge's digest. The challenge is at most 1,024 bytes, and the self-test lasts until the frame's deadline, capped at the run manifest's expiry.

The node refuses a self-test whose challenge does not match the account's key or names another attempt than the frame, whose quorum is not a minimal quorum of the new version containing the node, or whose attempt id another attempt holds (`check_failed`). Without a succeeded run of the account at that key epoch and manifest it answers "not yet" (`account_state_behind`); without the run's share, `no_share`; when the new version is no longer its current final version, `version_left`; when that version gives the node no seat, `not_participant`; and once the frame's deadline, capped at the run manifest's expiry, has passed, `attempt_failed`.

For one run the node takes part in one self-test at a time. A minimal quorum whose self-test succeeded is not tested again in that run (`check_failed`). A self-test that ended without success may be asked again under a new attempt. Each self-test the node adopts takes one from the account's self-test count: its minimal quorums that contain the node times 32, at most 320, within 30 days ("not yet", `window_limit`). One process runs one self-test of a change at a time, and at most 64 requests reach the admission in 30 seconds; a request past either bound is left unanswered, and the Hub sends it again.

### Accepting the next certificate

The Hub sends each holder of the new version the draft of the certificate that continues the account at the run's key epoch: an `account_certificate` control above key epoch 0 without acceptances. The node signs its acceptance only when all of these hold:

- it stores no other row of the account at the draft's key epoch; a draft it already accepted is answered with the stored acceptance (`check_failed` otherwise);
- the node knows the vault and the draft's version seats it (`not_participant`), the version is final for the node ("not yet", `vault_version_behind`), on its chain (`check_failed`) and not left behind (`version_left`);
- the node stores the final certificate the draft continues ("not yet", `account_state_behind`);
- the node holds the pending share its run of the draft produced (`no_share`);
- the key epoch lies above the greatest key epoch at which the node accepted a certificate of the account (`check_failed`);
- the account's acceptance count is below 16 within 30 days ("not yet", `window_limit`);
- the draft verifies as the successor of the certificate the node stores at the key epoch its run started from: the same account, key and address, the run's manifest, key epoch and version, a lineage that is the node's chain of the vault, the node's own key attestation byte for byte, and for its seat the public part of the share the node holds (`check_failed`).

The node signs outside any database transaction, then stores the acceptance and marks its new share accepted in one unit that judges the draft again. An accepted share is kept through every later run of the account: a switch at its key epoch makes it active, and only a switch above its key epoch erases it.

### The switch

The final certificate is the draft with every holder's acceptance. The node verifies it against the certificate it continues, on its own chain of the vault, and stores it with its signed statement that it did (`stored`). A final at or below the account's active key epoch is stored and changes nothing else, and so is the base a holder new to the account receives: a final whose version does not seat the node, of an account it holds no active state of, in a vault whose current version seats it.

The node switches to a final above its active key epoch when the final's version seats it, it carries the node's own acceptance, verified under the node's identity key, and the node holds the share the final records for its seat: produced by the final's run, holding the final's key, opening under its own binding and holding the public share the final's attestation names. Otherwise the final is refused: `not_participant` for a version that gives the node no seat, `no_share` without the share, `check_failed` without the node's acceptance. These refusals of a final above the active key epoch come before the node asks for its predecessor: a final whose version gives the node no seat is `not_participant` and one that seats it without the share is `no_share`, whether or not the node stores the final it continues. A final whose predecessor the node does not store is "not yet" (`account_state_behind`) only when its version seats the node and the node holds the share it records, so neither a removed node nor a node several key epochs behind is told to wait.

The switch is one database transaction. It deletes every share of the account below the final's key epoch, the previous active share among them, makes the new share active, moves the account onto the final's manifest, key epoch and certificate (`provisioning` becomes `active` for a holder new to the account), ends the account's live run, closes the node's transactions bound to another key epoch and records `account_switched`. An accepted share above the final's key epoch is kept. The transaction commits whole or not at all.

From the switch on, the account signs only with the new share and the holders of the new version. A transaction awaiting a decision, approved, or in signing with an attempt that ended without success becomes `failed` with `account.key_epoch_changed`. A signing attempt of the previous key epoch that opened its share before the switch may still finish within its deadline.

Two final certificates end on the greater key epoch in either order: taken first, the greater one makes the lower one a stored final that changes nothing; taken second, it switches from the lower one.

### Erasure

The switch erases a share by deleting its row. PostgreSQL keeps the deleted bytes in dead rows until they are vacuumed, and database backups, WAL archives and replicas made before the switch still hold the sealed shares. Together with the node's master key they open the previous shares.

A replacement is a [later vault version](#later-vault-versions) that gives a seat to a holder new to the vault, together with the changes of access that move the vault's accounts onto it. **Destroy every backup of the node's database made before a replacement once the replacement is complete**, that is once every account the Hub moves has switched on this node. The node does not know which accounts the Hub moves, and its account list does not name the vault version an account stands on: the Hub shows which accounts it moves. On the node, an account that switched is listed `active` at a key epoch above the one it had before the replacement, and the audit log holds its `account_switched` event. Destroy the WAL archives and copies of the database from the same period as well. The Hub cannot verify that a node erased anything.

### A removed node

A node that a later version removes from the vault takes part in no key generation, change of access or self-test of the vault from then on, and the other holders refuse such sessions that include it. It keeps signing for the accounts that stand on a version in which it holds a seat, with the holders that version names, until they are moved: an account the change cannot move, because too few of its holders remain, signs only that way. A final certificate above the account's active key epoch of a version that does not seat it is refused (`not_participant`), whether or not the node stores the final it continues, so a removed node never switches and erases nothing itself.

Wipe a removed node's machine only when the Hub shows that the node holds no account any more. Never bring a machine that held a seat back into a vault: a node for the vault starts with a new identity and an empty database.

### The account limit

The account limit (`max_accounts` in the settings, 1 to 1,000,000) counts the node's `provisioning` and `active` accounts, including accounts the node is becoming a holder of through a change. A holder that keeps its seat counts its account once. At the limit, a change that would make the node a holder of an account new to it is refused (`account_limit`) and nothing is stored; raise the limit and the node admits the change when the Hub sends it again. A key generation at the limit is refused the same way.

An account the node is becoming a holder of stays `provisioning`, and counted, until the switch, also when the Hub never completes the change or the node leaves the vault first. The Hub's `account_closed` retires only an account whose key generation has not finished; it never touches an account above key epoch 0.

### A node raised from an older copy of its database

A node started from a database copy taken before a switch holds none of the shares it made after the copy. It answers the frames of the states it lost from the rows it holds: `no_share` for a draft or a final certificate whose share it lacks, and "not yet" (`account_state_behind`) for a self-test of a run it has no record of. It answers only when the Hub sends a frame of the account: an account the Hub sends nothing about stays as the Hub last recorded it. It cannot sign with the shares it holds, since the other holders moved to the new ones, and a pending share the copy held stays until the admission of a later run of the account erases it, a switch at its key epoch makes it active, or a switch above its key epoch erases it.

Such a node must be replaced as a lost node, with a new identity and an empty database. The Hub accepts its hello: the session generation it announces is the greater of the stored one plus one and the current time in milliseconds. A node whose clock once ran far ahead is refused its hello until its clock passes the generation the Hub recorded.

### Bounds

| Bound | Value |
| --- | --- |
| Members of T | one to five, ascending by id |
| Change manifest | 2,048 bytes, a window of at most 30 days, created at most 5 minutes ahead of the node's clock |
| Key epoch of a change | above the floor and at most 16 above it; one holder's proof raises the floor by at most 2^32 |
| Proofs of a spent key epoch | five per frame, one per holder |
| Live runs | one per account; a new manifest ends the live one |
| Runs | 32 per account within 30 days |
| Self-tests | one at a time per run; a quorum that succeeded is not tested again; the node's minimal quorums times 32, at most 320, per account within 30 days |
| Self-tests per process | one at a time, 64 requests per 30 seconds |
| Self-test challenge | 1,024 bytes |
| Acceptances | 16 per account above key epoch 0 within 30 days |

Each count lasts 30 days from the first item it counts and is never extended; past its end it counts as none, and nothing the Hub sends ends it early. The administrator has nothing to reset. Rows of change runs are kept, so the Hub can add at most 32 of them per account in 30 days; the node refuses a reused attempt id from them.

### What a hostile Hub can and cannot do with changes

A Hub can withhold or delay frames, end a run by sending a new manifest, and make the node run sessions within the bounds above. A Hub that withholds a final certificate from a node leaves that node signing on the account's previous state while the holders it delivered to have moved on.

It cannot:

- choose the node's inputs to the library beyond T and the attempt id: the base, the versions, the node's share and the order of the parties come from the node's records;
- make the node attest a share of another key, accept a draft that does not continue the base its run started from or that lacks its own key attestation, or accept two certificates of an account at one key epoch;
- move an account to a state the node did not accept, or back to a lower key epoch;
- make a removed node switch or erase anything;
- grow the node's storage without the bounds above, or end the process.
