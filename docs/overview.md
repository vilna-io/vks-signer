# Overview

VKS Signer is one self-hosted node of a threshold-signing group. It holds one participant's encrypted key shares and signs only what its local managers have approved, together with the other participants.

- **Who calls it.** A local manager, over the management HTTP API (through the hosted or a self-hosted UI). A paired coordinator, over the authenticated outbound gRPC relay connection that the worker opens; nothing dials the node.
- **What it owns.** Node identity and the master key, the encrypted key shares, the node's recovery keys, the share backup copies it verified and cryptographic sessions (the signer worker); local users, sessions, approvals, settings, pairing and the audit trail (the management API). Both processes share one PostgreSQL database and a protected data directory; the API cannot read the key-material table.
- **What it promises.** Required participants are enforced cryptographically, not by approval policy alone. There is no endpoint that signs caller-provided bytes or digests. The one decision the worker signs without a manager is the node's own rejection of a later vault version whose window closed undecided or whose revision the client stopped, within a bounded number of such rejections per vault and across the node. A version the node first receives after its deadline is rejected the same way at the next expiry sweep; until then the managers see it as expired, and they can never decide it. The node signs no such rejection in a vault marked as restored from a backup, in a vault it gave up its seat in, for a version it already accepted, or when the bound is used up: the invitation is then only shown as expired. Approval does not change the bytes the native protocol signs. Persisted results are stored byte for byte and a retry reads them instead of signing again. Secrets never reach logs, traces or errors. A local participation completion is not a signature: only a stored signed result counts as signed. See [compatibility and security constraints](reference/security-constraints.md).
- **What it does not own.** The coordinator and the other participants' nodes, the management UI (a separate project), and any deployment: contributor checks publish and deploy nothing. It does not restore lost key material: losing the master key or the key storage loses that participant's shares on this node. The holders of a vault keep verified encrypted copies of each other's shares (see [share backups](#share-backups)); this build never decrypts a copy and has no operation that restores a share.

## How it is built

Two processes share the database and the data directory. Neither applies migrations at startup. Application services depend on domain ports, infrastructure adapters implement those ports, and transport handlers translate validated requests; generated contract types stay at the transport boundary and never become domain models. Chain families own transaction preparation and approval views.

The worker maintains the outbound relay connection. Local owner activation and node naming do not gate worker signing, and database privilege boundaries are compatibility constraints along with the protocol bytes and approval rules.

The API is independently buildable without the native wrapper or CGO. The worker links the qualified cb-mpc/OpenSSL tuple. The `gofuzz` build tag selects go-ethereum's pure-Go secp256k1 implementation to avoid linking two C implementations.

See [PostgreSQL](postgres.md) and [owner recovery](local-auth-operations.md) for operational boundaries.

## Releases and Hub support

The worker speaks signer protocol 2 with the paired Hub. Its hello names the release it runs and what it can do, and the Hub answers whether it still supports that release.

This is an early version with a short support window, set by the Hub operator. The Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. Install updates as [first launch](first-launch.md#updates) describes.

**The release.** It comes from the version stamped into the build. A release tag `vX.Y.Z` and a pre-release tag such as `vX.Y.Z-rc.1` announce `X.Y.Z`. Every other build announces `0.0.0`: a build of a commit past a tag, a build of a modified tree (`-dirty`), a build with no version, a tag without a patch part such as `v1.2`, and a tag with a number above 999999.

**The capabilities.** `account.dkg.v1`, `account.activate.v1`, `transaction.sign.v1`, `vault.accept.v1`, `vault.revise.v1`, `account.backup.v1` and `account.restore.v1`, plus one per chain family the build serves: `family.evm.v1`, `family.tron.v1` and `family.bitcoin.v1`. Solana is not served yet and is not announced. With `vault.revise.v1` the Hub may include the node in [later versions of a vault](#later-vault-versions) and send it proposals of later versions, notices of where a version stands, a vault's lineage and the decisions the Hub holds as this node's own. The node in turn asks for a vault's lineage and reports version conflicts. With `account.backup.v1` the Hub may send backup round starts, copies and results (`backup_round_start`, `share_backups`, `backup_round_result`) and ask which copies the node holds of an account (`backup_inventory_request`, see [inventories](#inventories)); the node announces a recovery key for each vault it holds a seat in, publishes an encrypted copy of its own share for each round it takes part in, and attests the copies it verified. With `account.restore.v1`, beside `account.backup.v1`, the Hub may move an existing account to a later version of its vault that gives a lost seat to a new holder: it may send the account manifest of such a transfer (key epoch above 0), the certificate of an account the node holds no state of, requests for the node's part of a seat's restore and the bundle of a restore (`share_restore_request`, `share_restore_bundle`). The node keeps such a certificate as the account's history and admits the transfer as a try of its own, without key generation. A holder of a copy of the seat answers a request with a part signed with its identity key, or with a signed refusal. The seat's new holder answers the bundle with a signed restore attestation after it verified the copy, the parts and the restored share against the share the account's certificate records for the seat; it keeps the restored share sealed beside the try and does not sign with it. The holders that keep their seats go on signing with the shares they hold.

**The Hub's answer.** When the Hub accepts the connection, its signed hello carries a support state: `supported`, or `update_available` when a newer release exists. The answer may also carry a deadline, after which the Hub's policy no longer accepts this release, a flag that a mandatory update is pending (this release still connects until the deadline), a reason and a detail. A state this build does not know reads as `unknown`. A Hub hello that does not verify with the Hub identity key pinned at pairing, that does not decode, that names another Hub or signer, or that speaks another signer protocol is not trusted: nothing in it is recorded, the attempt ends with an error in the log, and the worker connects again at the reconnect backoff. The process keeps running.

**A refusal.** When the Hub no longer accepts this release, it answers the hello with a signed refusal that names the minimum release it accepts, a reason and a detail. The worker acts on a refusal only if it verifies with the pinned Hub key, names this signer and the paired Hub, and answers the hello of this connection attempt. It then records the refusal, logs the minimum release and connects again after `SIGNER_HUB_REFUSED_RETRY` (default `1h`). The process keeps running, so a Hub whose policy changed admits it again without a restart; updating the node is the usual way out. A verified refusal also starts the reconnect backoff over, since the Hub did answer. A refusal that does not verify is an ordinary failed attempt, retried at the reconnect backoff.

**The support policy.** After each Hub answer, accepted or refused, the worker fetches the Hub's signed support policy. Two fetches start at least `SIGNER_HUB_POLICY_MIN_INTERVAL` (default `10m`) apart, measured between their starts, and no fetch starts while another is running. The policy lists the release lines the Hub accepts, with the latest patch, the deadline and any minimum patch of each. The worker keeps a policy only if it verifies with the pinned Hub key, names the paired Hub and was issued later than the stored one; a policy fetched before any Hub answer was recorded is dropped. A failed fetch keeps the stored policy. The policy is information for the operator: it never changes what the signer runs, and neither the Hub nor its policy can make the signer update or run code.

**Reading the Hub tolerantly.** Nothing the Hub sends after the handshake ends the process. Once the session is established, a frame of a kind this build does not handle (a payload kind a newer contract added, one this build does not implement, or none at all) is answered as unsupported and the session continues, whatever its content. A frame of a kind this build handles that breaks the contract's rules is refused on its own: an envelope is answered as an invalid envelope, every other frame is dropped, and the session continues; refusals are logged within a per-session budget. An error code this build does not know is logged and the session continues. A Hub hello or refusal inside an established session, a heartbeat naming another signer, and the codes that say the Hub does not serve this signer (`UNSUPPORTED_PROTOCOL`, `IDENTITY_MISMATCH`) end that session, not the process, and the worker connects again under its backoff. Before the handshake completes, anything other than the Hub's hello or refusal ends the attempt, including a protocol error and a frame that breaks the contract. The reconnect backoff starts over only after a session that lasted one heartbeat interval (`SIGNER_HUB_HEARTBEAT_INTERVAL`), so a Hub that accepts the hello and closes the stream at once does not make the worker reconnect every second.

**Where to see it.** `GET /v1/hub-support` on the management API shows the announced release and capabilities, the Hub's last answer, the time it was observed whenever the Hub has answered (whatever the state), and the latest verified policy. Owner and operator sessions can read it, as they can `GET /v1/status` ([access](local-auth-operations.md#node-status-access)). Until the Hub has answered, the state is `unknown`. The worker writes this record and the API only reads it; [PostgreSQL](postgres.md) describes the table.

## Later vault versions

A vault's first version names its participants, the access rule and the seat each participant holds; a first version of the first manifest layout names no seats, and each participant holds the seat its signer id names. A later version keeps the seats and the access rule and changes who holds some seats: it replaces a lost or departing node, or brings this node into a vault that already exists. Each version names the version it follows and is one step deeper (its `sequence`). A later version is final, in force, only once every participant of it has accepted it. Key shares do not move: an account's shares stay with the seats of the version it was created under, so a new holder holds no share of an older account and takes part only in accounts created after its version is in force.

The Hub that proposes a version is not trusted. The node decides from its own record of the vault (the versions in force for it, the participants it has seen and those removed) and from decisions whose signatures it verified itself. A later version becomes final for the node only when it holds a verified acceptance by every participant of that version, received in a notice or in a lineage. A first version is in force for the node once its managers accepted it, whichever its layout. A first version that names seats is accepted by every participant as well, and the node stores those acceptances when a lineage it verified brings them; it needs them only where it rebuilds the vault's lineage, such as for a version that forks off its chain. A node that does not hold them asks the Hub for the vault's lineage when a notice shows such a fork, and records the fork from that lineage.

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

A node not yet in the vault judges a proposal that would bring it in on the vault's lineage: every version from the first, each later one with an acceptance by every participant of it, and a first version that names seats with an acceptance by every participant too; a first version of the first layout carries none. The lineage must verify and end at the version the proposal follows, the node must be named exactly once, with its own signer id and keys, on a seat whose holder changes, and the same checks on shape, new holders and dates apply. A lineage cannot prove that its first version is genuine: comparing the proposal's hash with the other administrators is what anchors it. Such a vault is listed only through its invitation until the proposal is final with the managers' acceptance; from then on it is listed as `accepted`.

### Accepting and rejecting

The invitation shows the version hash, the previous version's hash, every seat with its holder and previous holder, the participants the version removes, the accounts at risk and warnings, such as a version that keeps a participant a version accepted by these managers removed. The accounts at risk are listed in two parts, an account in one part only:

- `accounts_losing_signing`: the holders that keep their seats no longer satisfy the access rule of the account's own version;
- `accounts_losing_restorability`: the account keeps signing, but the version changes a seat of it and no backup copy this node holds can restore that seat without its holder.

`accounts_at_risk_hash` is the hash of the whole list. The node computes it from the vault versions, accounts and backup copies it holds, so it is never shorter than the truth for the accounts it knows; a node that joined the vault with a later version knows only the accounts it confirmed backup rounds for. [What the at-risk list counts](#what-the-at-risk-list-counts) explains how. The list view carries the counts and the hash, not the ids. An acceptance carries four confirmations, each compared with what the node computes at that moment:

- `version_hash_confirmed`: the version hash. Compare it with the administrators of every other participant: nodes that show the same hash decide on the same version, and the hash covers the whole chain of versions before it;
- `new_holders_confirmed`: the fingerprints of every new holder are the ones those nodes show to their own administrators. The Hub chooses which keys a proposal names; only the new holders' administrators can say whether those keys are theirs;
- `removed_participants_confirmed`: exactly the removed participants. For each, its administrator, or the vault owner when the administrator cannot be reached, confirmed that the node is lost or leaves with this version. A Hub could otherwise remove a working participant;
- `accounts_at_risk_hash`: the invitation's `accounts_at_risk_hash`, the hash of the empty list when nothing is at risk. Read the invitation itself before accepting, so that the accounts you confirm are the ones you saw.

A missing or different version hash, new holders confirmation or list of removed participants is refused with `invitation.marks_missing`, and so is a missing `accounts_at_risk_hash`. An `accounts_at_risk_hash` other than the hash of the at-risk list the node computes when it commits the acceptance is refused with `invitation.accounts_unconfirmed`: the list changed, for example because a backup round was confirmed meanwhile, so read the invitation again and accept with its new hash. An acceptance needs the list: if the node cannot compute it, nothing is recorded and the request answers an internal error. A rejection and a [revocation](#revoking-an-acceptance) do not depend on that list: if the node cannot compute it, the decision is still recorded and the request answers `backend.failure` for the read that answers it. A retry answers the same error, and the decision shows in the audit log. A later version cannot be accepted while another acceptance of this node is live on the same previous version (`invitation.sibling_live`), or after its deadline (`invitation.expired`). A rejection needs no body; it is refused for a version this node already accepted.

An acceptance cannot be taken back. It is signed and sent to the Hub as the answer to its next invitation of that version, and if every other participant accepts, the version becomes final. A [revocation](#revoking-an-acceptance) adds a rejection beside it and does not remove it.

### The deadline

The node rejects on its own a later version its managers did not decide by the deadline, by the node's clock. The expiry sweep does it, every `SIGNER_EXPIRY_SWEEP_INTERVAL` (default `10s`). A version the node first receives after its deadline is stored and rejected the same way at the next sweep. Until the rejection is stored the invitation shows `expired`, and the managers can no longer decide it; afterwards it shows `rejected`. The node also rejects on its own a version whose revision the client stopped, when the Hub reports the stop.

Those rejections are the only decisions the node signs without its managers, and they are bounded: at most 8 kept per vault and previous version, and at most 16 across the vaults the node is joining whose managers decided nothing. A kept rejection makes room for a new one only once both the deadline and the rejection lie 24 hours in the past. With no room, the node signs nothing: at the deadline the invitation is only shown as expired, and after a stop it stays pending. The node signs no such rejection for a version it accepted, in a vault it gave up its seat in, or in a vault marked as restored from a backup.

### Revoking an acceptance

A participant may never accept, so a version can stay accepted by this node and never become final. A revocation signs a rejection of that version and withdraws it for the node; the invitation then shows `withdrawn`. The acceptance stays signed beside the rejection. If the Hub holds every acceptance, the version can still become final for the participants that never see the rejection, while this node does not follow it.

A revocation is allowed only when all of these hold: the managers accepted the version; it is neither final nor withdrawn for the node; the Hub's expiry notice for it is stored; at least 20 minutes have passed since the version's deadline, by the node's clock (the invitation's `revocable_from`); and the request carries `participants_checked: true`, the managers' confirmation that they checked with the other administrators that at least one participant did not accept this version and will not. A refusal is `invitation.revocation_not_allowed` with one of `final`, `withdrawn`, `no_expiry_notice`, `too_early` or `not_accepted` as its detail, or `invitation.marks_missing` without the confirmation.

The expiry notice is the Hub's statement that the deadline passed before every participant accepted, with the acceptances the Hub holds; the invitation shows it as `expiry_notice`. The node verifies the acceptances listed in it and keeps the first notice that does not prove an acceptance by everyone. It cannot verify what the notice leaves out: a Hub can omit acceptances it holds. A revocation is therefore safe only because the node waits 20 minutes counted from the version's own deadline, not from the notice, and because the administrators check with each other which participants accepted. Never revoke a version that every participant in fact accepted; wait for it to become final instead.

### The node's own removal

A version that gives this node's seat to another holder is never shown as an invitation: the node does not take part in deciding it. When the Hub offers such a version, the node keeps it as a removal offer if it follows the node's current version and passes the node's own rules (it seats no former participant again, the vault is not marked as restored and records no conflict), and the vault lists it under `removal_offers`. The same rules are checked again when the removal is confirmed. The rules about the version itself, that it follows the node's current version validly and seats no former participant again, are also checked before any version moves the node's chain, whether it arrives in a notice or in a lineage. After confirming the hash with the administrators of the other participants, the owner can record the removal with `POST /v1/vaults/{vault_id}/actions/confirm-removal` and that hash. Nothing is signed. The record commits the node: while it stands the node accepts and considers no other version that follows the same previous version, and never rejects the recorded version on its own. The owner cannot withdraw it; it lapses only when that version is withdrawn for the node, by a participant's verified rejection or because another version on the same previous version became final. Refusals are `vault.removal_not_allowed` with one of `unknown_hash`, `not_current`, `withdrawn` or `sibling_live`.

The removing version does not need this node's acceptance to take effect, since this node is not one of its participants. Once it is final, with or without a record, the vault shows `membership: replaced`: the node takes part in no further signing session or later version of that vault, and the other participants refuse signing sessions that include it.

### A node restored from a backup

A vault can carry the mark `restored_from_backup`. A node restored from a backup may have signed decisions after the backup was taken that it no longer remembers, and cannot tell whether a version took effect while it was away. Deciding again could put two opposite signatures of this node on one version, or a second live acceptance on one previous version. While the mark is set the node decides nothing in that vault: accepting, rejecting, revoking and confirming a removal are refused with `vault.restored_from_backup`, proposals are not shown, and the node signs no rejection of its own. It asks the Hub for the vault's lineage in every session and takes back the decisions the Hub returns as its own, keeping only those that verify under its own identity key. This build does not set the mark on its own and has no operation that clears it.

### A version conflict

The node records a conflict when it receives proof, every participant's verified acceptance, that another version became final for the others at a depth where the node has a final version of its own, whether or not the node ever stored that version and in whatever order the proof arrives. A notice of such a version is enough when the node can rebuild the vault's lineage from its own chain. When the vault's first version names seats and the node does not hold that version's acceptances, it asks the Hub for the vault's lineage instead, at most once a minute per vault in a session, and records the conflict, the holders the other version removed and any seat it took from this node once the lineage arrives; a Hub that does not answer leaves the fork unrecorded on this node. It keeps at most 8 conflicts per vault. The vault then shows `version_conflict: true`: the node keeps signing with its own current version, considers no later version of the vault, and reports the two versions to the Hub, again in every session. The managers can no longer accept or reject a version there, or confirm a removal: an undecided invitation there shows `withdrawn`. An acceptance they gave before keeps showing `accepted`, and can still be revoked under the usual conditions. At its deadline the node still rejects on its own a pending version it holds there. Two final versions at one depth mean the participants no longer agree on who holds the vault's seats. The administrators should compare with each other which version each node follows before anyone decides anything more in the vault. This build has no operation that clears `version_conflict`.

### What an administrator does with a withdrawn invitation

An invitation shows `withdrawn` when its version can no longer become final for this node and nobody rejected it: a participant's verified rejection arrived, a sibling on the same previous version became final, or the managers revoked their acceptance; an undecided invitation also shows `withdrawn` once its version no longer follows the node's current version, once the node gave up its seat in the vault, or once the vault records a conflict. A version the managers or the node itself rejected shows `rejected` instead, and one in force shows `final`. There is nothing to decide on a withdrawn invitation; it stays in the list as a record.

### When a version this node revoked became final for the others

A revocation adds a rejection beside the acceptance; if the Hub held every acceptance, the other participants can still make the version final. This node is then not on the others' chain: it keeps serving the accounts of its own versions and takes part in no account created under the version it revoked. The administrators should compare with each other which version each node follows. This build has no operation that returns the node to the others' chain.

### What a hostile Hub can and cannot do

A Hub can withhold or delay frames, propose versions nobody asked for, omit acceptances from an expiry notice and fill the node's bounded storage, which can push out undecided proposals. It cannot:

- grow the node's storage without bound: at most 8 undecided versions per vault and previous version (the oldest goes first), 16 vaults being joined without a decision, 16 lineages held for versions not yet received, 8 conflicts per vault and versions no deeper than sequence 63; a frame is at most 4 MiB, and a larger one ends the session at the transport; a frame is checked against the contract's rules when it is read, and every manifest, decision and lineage in it is then held to the largest a genuine one can be before it is hashed or verified; receiving a version writes no audit event;
- make the node sign more than the bounded rejections above, or ask for lineages more than once a minute per vault and session;
- get a version accepted without the managers, make one final without a verified acceptance by every participant, or seat a former participant again.

## Accounts

An account is one key of a vault, generated by the holders of a vault version together. The Hub announces the account's manifest, the node admits it and takes part in the key generation, and the account becomes active once the node accepted its certificate, first as a draft and then complete with every holder's acceptance.

### Where a new account can be created

The node admits a new account only under its own current final version of the vault: the first version while no later version is final, otherwise the deepest later version it made final, of either manifest layout. The vault must be one its managers accepted or one it joined through a later version, the node must still hold its seat in it, and the version may name no participant the node knows was removed from the vault. An account under an earlier version of the vault is refused: its key would go to holders the vault no longer has. A recorded [version conflict](#a-version-conflict) does not stop new accounts, since the node keeps working by its own chain, but an account is refused when its version names a participant the conflicting version removed. When the key generation starts, the node checks these rules again before it contacts any peer.

An account manifest above key epoch 0 names a later key of an account, which this build never generates. It is answered with the stale-attempt error naming the attempt, and nothing is stored or recorded, whether or not the node knows the account.

### The key attestation

When the key generation completes, the node signs a key attestation with its identity key. It names the account, its manifest hash and key epoch, the attempt, the account's public key and address, the node's signer id, its seat in the vault version and the public part of its own share, with the key generation as the key's origin, and carries the node's identity public key, so that a certificate can be verified without the node. The node reads that public part from its share before it seals the share. It stores the attestation with the attempt, writes a `key_attestation_emitted` audit event and answers it in the `key_attestation` frame. A repeated announcement of the attempt is answered with the stored attestation, byte for byte.

### The account certificate

A certificate of the second layout collects every holder's key attestation, one for every seat of the version, and the activation self-tests, and carries the vault's lineage from its first version to the version the account is made under; the complete certificate adds every holder's acceptance. Beside the library's checks, the node accepts a certificate only when all of these hold:

- it names this account, the account manifest the node admitted, key epoch 0, and the vault version the account was admitted under, byte for byte;
- its public key and address are the ones the node's own key generation produced, read from the attestation the node stored for it;
- for a certificate of the second layout, the attestation for the node's seat is, byte for byte, the key attestation the node signed and stored;
- for a certificate of the second layout, its lineage is the node's chain of final versions of the vault, or a start of it, version by version from the first.

A certificate of the first layout carries key generation attestations and no lineage; for it the node compares the public key and address with its own stored key generation attestation, and the library checks every holder's attestation.

The other holders' attestations are verified under their identity keys, but the public share each one names stays its holder's signed claim: at an account's first certificate the node holds nothing to compare it with. A certificate that continues an earlier certificate, by naming one or by a key epoch above 0, is refused in either layout: this build does not check a certificate against the one it continues. The node signs no acceptance of a certificate it refuses.

An account whose key generation an earlier build answered with a key generation attestation keeps its certificate of the first layout, and works as before: it signs, and its holders back it up. A certificate of the first layout is refused for an account the node attested with a key attestation, and a certificate of the second layout for an account it attested with a key generation attestation.

## Share backups

Share backups keep each seat's key share recoverable by the other holders of a vault when its participant is lost. Each holder encrypts its own share of an account so that only a set of the vault's holders that satisfies the vault's access rule can decrypt it together, and signs the result, a copy. Every holder checks every copy and keeps the ones that pass. This build makes, checks and keeps copies; it never decrypts one and has no operation that restores a share. The node takes part once it announces `account.backup.v1` ([capabilities](#releases-and-hub-support)); no manager decides anything about backups.

The management API shows no recovery key, round or copy. What the operator sees is the audit trail, the worker log and the [at-risk list](#what-the-at-risk-list-counts) of an invitation.

### Recovery keys

A recovery key is a key pair the node makes for one vault so that the holders can encrypt copies to it. Each key carries an issue, a number that tells a holder's keys of one vault apart. The node issues one for each vault whose current final version seats it, while it still holds that seat and the vault is not marked as restored from a backup. A vault the node is still joining, has left or gave its seat up in gets none, and nothing the Hub sends changes that. The private key is sealed under the master key and never leaves the worker. This build issues one recovery key per vault, issue 1, and never replaces or revokes it. Each issue writes a `recovery_key_issued` audit event.

The node signs an announcement of each key with its identity key and sends it to the Hub. A key pass runs when a session starts and then every `SIGNER_BACKUP_KEY_PASS_INTERVAL` (default `60s`): it issues the keys that are due, for at most 16 vaults per pass, and announces every key the session has not announced yet, so each new session announces them all again. A failed pass is logged and the next one tries again.

### Taking part in a round

A round is one backup of one account: the Hub starts it (`backup_round_start`) with the recovery key announcements of the vault's holders, and names the account, the vault version and a round id. The round's key set is the recovery key of each holder of that version, the keys every copy of the round is encrypted to. The node takes part only when all of these hold:

- the round names the node's own current final version of the vault, the node holds a seat in it and has not given that seat up, and the vault is not marked as restored from a backup. A recorded [version conflict](#a-version-conflict) does not stop backups;
- the round id is a UUIDv7 whose time is at most 24 hours ahead of the node's clock, and it is greater than the id of every round of the account the node took part in;
- the node stores fewer than 8 attested rounds of the account and version, whatever their order against the rounds it confirmed. A round is attested once the node signed an attestation of its copies ([below](#checking-copies-and-attesting)); see [limits](#limits-and-storage);
- the account certificate is in order: for an account the node holds, its own active certificate, which must still be its active one when the node stores the round; for one it does not hold, the certificate the start carries, which must verify under the chain families the node serves, name this account and a version of the node's own chain, carry a lineage that is the node's chain or a start of it when it is of the second layout, and not continue an earlier certificate ([the account certificate](#the-account-certificate));
- the node builds the key set itself from the announcements in the start. It verifies each under the identity key it already holds for that holder: from the verified acceptances of its current version, or for a first version from the account certificate, its key attestations or, for a certificate of the first layout, its key generation attestations. The set needs exactly one key per participant of the version, and the node's own entry must be its own recovery key;
- every other holder's announcement passes the replay rule below.

When the node holds the account with an active share and its seat has the same holder, with the same keys, as when the account was created, it encrypts its share to the key set, checks the result, signs the copy and answers with it. Otherwise it takes part without a copy of its own; a node that joined the vault with a later version holds no share of the accounts created before it. The node stores the round as started. A start it refuses is not answered and stores nothing beyond the evidence of a conflicting key; a repeated start is answered with the stored copy, if the node made one.

**The replay rule.** The node keeps the newest announcement it verified from each other holder of a vault. It admits an announcement when it keeps none from that holder yet, when it is the same key again, or when it is a higher issue at least 12 hours after the node accepted the one it keeps. An older issue, a higher issue sooner than that, or another public key under the same issue refuses the whole start. Another key under the same issue is a conflict its holder signed: the node records the first one per vault and holder with a `recovery_key_conflict_recorded` audit event. The node changes the announcement it keeps only when it takes part in a round.

### Checking copies and attesting

The Hub then relays the holders' copies of the round (`share_backups`). The node checks them only for a round it started, while the round's version is still its current final version, the node holds a seat in that version and has not given it up, the vault is not marked as restored from a backup and, for an account the node holds, its active account certificate is still the one the round started under. It judges these conditions again when it stores the attestation, and when one no longer holds it discards the attestation it signed and stores no copy and no pin. It checks each copy on its own:

- it is signed by its holder under the identity key the node holds for that holder;
- it is made for this round, account certificate, version and key set;
- its signer holds the copy's seat, and no version removed that signer;
- its ciphertext passes the library's check under the node's own version and key set, against the account's public key;
- a copy of the node's own seat carries the public share of the share the node holds;
- it agrees with the seat's pin. The first copy of a seat the node attests pins the public share it carries for that account and seat. A later validly signed copy that carries another one is not attested, and the first such copy per account and seat is recorded with a `backup_share_mismatch_recorded` audit event.

Two validly signed copies of one seat in one frame leave that seat out. The library reports some failures of its own, such as a failed allocation, the same way as a refused copy, so such a failure leaves a valid copy out of that one attestation.

An attestation is the node's signed list, by seat and hash, of the copies that passed. Before it signs one, the node checks that it still holds the recovery key its entry in the key set names. It stores the copies that passed with the attestation and answers with it; a repeated frame is answered with the stored attestation. When no copy passes, nothing is stored or signed beyond the evidence of a mismatch, and the round stays started. A failure of the node's own, such as a database error, is not a verdict on the copies: nothing but the evidence of a mismatch is stored, the failure is logged, and the node handles the frame again when the Hub sends it again.

### Confirming a round and keeping copies

The round's result (`backup_round_result`) carries every holder's attestation. A result is never answered. The node confirms the round when all of these hold:

- the round still runs under the node's current final version;
- the node holds a seat in that version and has not given it up, and the vault is not marked as restored from a backup;
- every attestation verifies under the identity key that version records for its holder;
- the attestations all list the same copies;
- that list is exactly the one the node attested;
- the node holds every copy the list names.

The list need not name every seat. When the confirmed round becomes the account's newest confirmed round and its target, the version, key set and certificate it ran under, differs from the one the node recorded for the account, the node writes a `backup_round_confirmed` audit event. A result for a round older than the newest confirmed one confirms that round and writes no event. No event records a start, a copy or an attestation.

A confirmation deletes, in the account's older rounds, the copies of the seats its list names, and nothing else. That holds for a late result too: a result for an older round of the current version confirms it and deletes the copies of its listed seats in rounds older than it. Nothing else deletes a copy: not an attestation, not a new start, and not a result for a round whose version is no longer the node's current final version, which confirms nothing. A round left without a copy is deleted when a round is confirmed, unless it is the account's started round or its newest confirmed one.

When the vault moves to a new version, the attested and confirmed rounds of the earlier version stay; an attested one can no longer be confirmed. A confirmation under the new version deletes the older copies of the seats it lists, whichever version they were made under. A seat whose holder changed gets no new copies for the accounts created before the change, since the new holder holds no share of them, so the copies of that seat stay: in the attested rounds of each earlier version, up to the limit per version, and in its confirmed round.

### Limits and storage

- At most 8 attested rounds of an account and vault version, older or newer than the newest round the node confirmed. Once 8 hold copies, the node takes no further round of that version for the account until one of them is confirmed or left without a copy.
- One started round per account: a new start the node takes part in replaces the account's earlier started round.
- At most one copy per seat in a round, and at most five seats in a vault. Across the account's confirmed rounds the node holds at most one copy of each seat: a confirmation deletes the older copies of the seats it lists, and an older round whose listed copy is gone can no longer be confirmed, since the node must hold every copy the list names. A confirmed round left without a copy is deleted unless it is the newest one.
- One pin per account and seat, one kept announcement per vault and holder.
- The backup frames of a session wait in one queue of at most `SIGNER_BACKUP_QUEUE_CAPACITY` frames (default `16`, at most `256`), each at most 4 MiB, the frame being handled included. A frame the full queue cannot take is dropped, as is a frame for the round being handled; the Hub must send it again. A frame for a round, account and kind already waiting replaces the waiting one. One backup strand, a single worker task, handles the frames one at a time, serving the vaults in turn.

A Hub that confirms lists naming only some seats can bring an account to that limit. An older attested round keeps the copies of the seats a newer confirmed list does not name, so it still counts. A late result cannot confirm it once a newer confirmation deleted a copy its list names. Such an account then takes part in no further round of that version. Nothing is lost by that: the copies the node holds stay.

A generation is the set of copies of one round, one per seat. With every round confirmed with a full list, the node keeps one generation per account, plus its own copy on that round's row. At most, per account and vault version with five seats, the node stores:

- 8 attested rounds with up to 5 copies each, 40 copies;
- confirmed rounds holding at most 5 copies in all, one per seat, so at most 5 such rounds;
- 1 started round, which holds no copy but its own;
- so at most 14 round rows, and the node's own copy, when it made one, on each of them: 14 more.

That is at most 59 copies per account and version. A copy the library makes for five holders under a 3-of-5 rule is about 90 KB; its size grows with the number of holders and depends on the access rule. The contract admits at most 264 KiB. As an estimate for 1000 accounts of five seats: one generation is about 450 MB at that size and at most about 1.35 GB at the contract's bound; the most the node stores for one version is about 5.3 GB at that size and at most about 16 GB. Each earlier version can leave its own attested rounds on top, up to 8 per account.

### Inventories

The Hub can ask the node which copies it holds of one account in one vault (`backup_inventory_request`). The node answers with one `backup_inventory`, read at one moment, that names the vault and the account and lists each copy by its seat and backup hash, nothing else. The list is unsigned and states only what the node holds; it is not evidence that a copy is valid.

- The node lists only a vault in which it is a member holding a seat in its current final version. For any other vault, including one it does not know, it sends nothing.
- An account the node holds no copy of in that vault, whether it does not know the account or the account belongs to another vault, gets an empty list.
- A list carries at most 1,024 copies. When the node holds more copies of the account, it sends nothing rather than a list cut short.
- A vault marked as restored from a backup is listed like any other: the list states what the node holds now.
- The node answers at most 128 inventory requests per 30 seconds, whatever session they arrive on; the rest are dropped without an answer, and the Hub repeats a request it still needs. A repeat of the request being handled is dropped by the backup queue, and one that is still waiting replaces the waiting one.

An inventory stores nothing and writes no audit event. A request it does not answer is logged within the session's log budget for inventories, which a flood of round or restore frames does not use up, nor the reverse.

### What the at-risk list counts

The [at-risk list](#accepting-and-rejecting) of an invitation names in `accounts_losing_restorability` the accounts that keep signing under the proposed version but have a seat whose holder the version changes and that no copy this node holds could restore. A seat is restorable when the node holds a copy of it from a round the node confirmed. The other seats of that round count toward opening the copy when they are not held by the seat's own holder, keep the same holder from the round's version up to the proposed version, and that holder still holds the recovery key the round encrypted to. Together they must satisfy the access rule of the round's version. Where the node's facts leave a case open, the account is listed.

- Only rounds the node confirmed count; a round it attested and never saw confirmed does not. A round that ran under a final version later than the one the proposal follows does not count either.
- For an account the node does not hold, it knows only what the rounds it confirmed tell it, including the version the account was created under, taken from the round's certificate. An account it neither holds nor confirmed a round for is not in the list.
- The list is therefore never shorter than the truth for the accounts the node knows, and it can be longer than what the Hub or another participant shows: while a holder attests nothing, no round is confirmed.
- The list and its hash are computed from what the node holds at the time of each read, for every invitation of a later version, decided ones included. The list of an invitation already decided can change later; what an acceptance confirmed is recorded in its audit event, as a digest of its confirmations, the at-risk hash among them.
- A read of an invitation, and the list of invitations, fails as a whole when the stored facts of a vault are inconsistent, for example a vault version or an account certificate the node cannot resolve. The request answers an internal error (`backend.failure` or `storage.failure`) instead of a shorter list.

### What a hostile Hub can do with backups

A Hub can withhold or delay starts, copies and results, relay only some copies, never send a result, or confirm partial lists, so that rounds stay unconfirmed, accounts stay listed as losing restorability, and an account reaches the [limit](#limits-and-storage) and takes part in no further round of its version. A Hub can also keep the backup strand busy: every start with a fresh round id within the 24-hour lead is admitted and, when the node publishes a copy, costs it one encryption and check of its share. The node stores one started round per account, replacing the earlier one. A frame of copies of which none passes leaves the round started, so it can be sent again, each time costing the node its checks. That work runs on the one backup strand, one frame at a time; a signing ceremony waits at each of its computing steps for at most one backup library call.

The native library can write a line to the worker's standard error for a call that fails, including a copy it refuses. These lines reach the stream the worker writes its log to, but they are not lines of that log, and no budget of the node limits them. A Hub together with one holder that signs copies the library refuses can cause such lines without limit. A ceremony step that fails can write such a line too, and a Hub together with a participant of the ceremony can cause those. The worker's standard error must therefore be bounded where it is collected: the bundled Compose file bounds it by default, and a worker run another way must be bounded by rotation or a size limit at its service manager or container runtime ([first launch](first-launch.md#2-start-the-node)).

A Hub cannot:

- choose who can decrypt a copy: the node builds the key set from its own current final version and announcements it verified, its own entry must be its own key, and a replayed or fast-raised key is refused;
- make the node encrypt its share under another version, in a vault it gave its seat up in, or in a vault marked as restored from a backup;
- make the node attest a copy it did not verify, or confirm a round other than the way the node attested it;
- make the node delete a copy other than by a confirmation the node itself makes of a newer round that holds the same seat;
- grow the node's storage or memory without bound: per account and version the limits above hold, a vault has at most 64 versions (sequence 0 to 63), and the queue holds at most its capacity. The worker's standard error is not covered: the library's lines there are bounded only where they are collected (above). The audit events are written once per issued key, once per vault and holder for a conflict, once per account and seat for a mismatch, and when an account's confirmed target changes; none is written for a start, a copy, an attestation or a replayed key;
- end the process: a refused frame is dropped and logged within the session's log budget, a failure of the backup work is logged and the session goes on, and a panic on the backup strand ends that session only;
- read a share: copies are encrypted to the holders' recovery keys, and this build never decrypts one.
