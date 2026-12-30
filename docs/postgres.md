# PostgreSQL

Signer is a standalone, client-operated installation. Provision a database and
credentials, apply migrations, then start the API and signer processes.
Neither process migrates at startup. The bundled Compose deployment runs a
one-shot migrator before starting the worker and API.

## Access profiles

| Connection | Stable NOLOGIN capability | Operations |
| --- | --- | --- |
| Management API | `vks_signer_api` | Read public signer state; write manager verdicts, local settings and pairing; append audit events; own local auth settings, users, sessions and encrypted TOTP. Reads the public columns of recovery keys and verified announcements, backup accounts, rounds and their key sets, and which copies are held by hash. Cannot read `key_material`, a sealed recovery key, an announcement's bytes, a copy's bytes or the backup pins, and has no privilege on the transfer tables (`account_history`, `transfer_tries`, `transfer_answers`, `restored_shares`, `own_public_shares`, `transfer_self_tests`, `transfer_self_test_counts`) or on `account_acceptances` and `account_acceptance_counts`. |
| Signer | `vks_signer_signer` | Read key material; write announcements, ceremony state, signing results and the Hub support record. For later vault versions it stores and moves versions, inserts their invitations and writes the node's own rejection, the expiry and the expiry notice on them, records how far a vault's chain reaches, the node's seat and the restore mark, creates, replaces the first version of and deletes undecided joining vaults, stores once the acceptances of a vault's first version, records known and removed participants, conflicts and acceptances known only by hash, holds lineages, and deletes the removal records and own rejections it may clear or evict. Stores the node's recovery keys and the announcements it verified, backup accounts, rounds with their key sets, the verified copies and the pins, and deletes rounds and copies it no longer keeps. Stores and raises the node's acceptance row of each account, and takes and starts again the count of its acceptances of each account above key epoch 0. For transfers it stores the history of accounts it verified, held or not, stores, replaces and deletes transfer tries and writes their restore and key attestations, which nothing clears from a stored try, stores the issuer's answers, stores and deletes restored shares, caches its own public share of an account and key epoch, adopts the self-tests of tries and moves them through their lifecycle, and takes, starts again and deletes their counts, setting a count's key epoch when it starts again. When it switches an account to a later certificate it inserts the account row of a seat's new holder active, rewrites an existing account row onto the certificate's state, its manifest columns (`manifest_canonical`, `account_manifest_hash`) included, retires the previous epoch and key material, closes the node's own transactions of the account's other key epochs, and deletes the restored share it sealed again as key material. Its update of a restored share is a grant on `attempt_id` alone, which lets it set any attempt the foreign key admits; the service only ever sets it to null, detaching the share from its try. Cannot insert or update manager verdicts or revocations, delete an acceptance row or move it to another vault, delete a count of acceptances, update or delete a recovery key, delete a history row, an answer or a self-test on its own, update an answer, update any other column of a restored share, or rewrite or delete a cached own public share. |
| Migrator | None | DDL and migration ledger, with ownership of the application objects it creates. Never supplied to runtime. |

The [owning migrations](https://github.com/vilna-io/vks-signer/blob/main/database/postgres/migrations/000001_initialize_postgres_baseline.up.sql)
and subsequent per-table migrations own schema usage and precise table/column grants. In particular, the
API owns the manager verdict columns, local name and admission limit; the signer
owns the paired coordinator's response fields and pairing session generation. Shared lifecycle columns
retain their existing grants. PostgreSQL enforces these grants on each operation;
startup does not audit catalogs, ownership, memberships or server settings.

Local auth migration 000015 adds four tables. Only API has auth privileges:
`auth_settings` SELECT/UPDATE; `auth_users` SELECT/INSERT/UPDATE;
`auth_sessions` and `auth_totp` SELECT/INSERT/UPDATE/DELETE. The signer capability
has no privileges on any auth table. Neither runtime can TRUNCATE these tables;
API cannot recreate/delete the settings marker or physically delete users.
Sessions are revoked by physical deletion, cascading their drafts. Users retain
historical identity through terminal soft deletion. Audit remains append-only.

The migration seeds exactly one initialization marker: `legacy_pending` when
signer identity already exists, otherwise `fresh_pending`. Provisioning changes
that durable marker to `provisioned`; a missing marker is a storage error and
runtime never repairs it with an upsert. Auth locks and mutations require the
existing application transaction. Lock order is settings, users sorted by UUID,
session, business rows, then audit. Lists and count share a consistent read.

Migration 000021 adds API-only `rpc_sources`, with exactly `chain_gid`,
`source_id` and `config_ciphertext`. The worker receives no grants. The API
derives a separate `vks-signer/rpc-source/v1` key before destroying root custody;
versioned ciphertext binds signer identity, chain and source UUID. Shutdown
zeroizes the narrow key. This protects a database-only leak, not a compromised
running API.

Migration 000024 adds `hub_support`, the worker's record of the paired Hub's
support for this build: the release and capabilities the signer last
announced, the Hub's last answer and the latest verified support policy. The
signer capability has SELECT/INSERT and UPDATE on every column but `hub_id`;
the API capability has SELECT; neither may delete or truncate it. The row is keyed by `hub_id` with a
foreign key to `hub_pairing` and is deleted with the pairing (`ON DELETE
CASCADE`), so one Hub's answer is never shown as another's. The answer columns
describe exactly the last answer: an admission (`supported`,
`update_available`, or `unknown` for a state this build does not name) sets
the Hub's release, the latest release, the deadline
(`0` for none), the pending-update flag, reason and detail and clears
`minimum_release`; a verified refusal (`update_required`) sets
`minimum_release`, reason and detail and clears the admission-only columns.
The state `update_required` means the Hub refused this release; the boolean
column `update_required` belongs to an admission and means an update is
mandatory while this release still connects, possibly until a deadline. Every
answer the signer accepted is stored: a negative deadline is stored as `0`
(none), and U+0000 in reason or detail, which PostgreSQL text cannot hold, as
U+FFFD, cut back to the byte limit at a character boundary.
Recording an answer never touches the policy. The worker verifies the policy
against the pinned Hub key before it stores it, and stores it as received
(canonical bytes and the Hub's signature) with its issue time; the API decodes
the stored bytes to render them and does not verify them again. A policy is
replaced only by one issued strictly later, in a single statement. Times are Unix milliseconds. Its down drops the
table: the worker records all of it again on its next handshake and policy
fetch.

Migrations 000025 to 000028 keep the later versions of a vault. The `vaults`
row stays the vault's record and its first version; nothing a previous release
wrote is rewritten.

Migration 000025 adds three `vaults` columns with defaults, so that the
previous release's insert keeps working: `final_sequence` (how far the node's
chain of the vault reaches, `0` while the first version is the current final
one), `membership` (`member` or `replaced`) and `restored_from_backup`. It adds
the states `joining`, for a vault this node takes part in only from a later
version on, and `joined`, once that version is final; neither carries a
decision on the first version, and a `joined` vault always has a later final
version (`final_sequence` of 1 or more). Because the signer's insert names
neither `final_sequence` nor a decision column and the API inserts no vault,
these constraints alone keep the runtime roles from creating a decided or
`joined` vault. It defines the `vaults_guard` function, which the next
migrations attach. Its down refuses while any vault uses what it adds.

Migration 000026 adds `vault_versions`, the later versions with their status
(`provisional`, `pending`, `removal_offer`, `final`, `withdrawn`). A version
whose deadline passes undecided stays `pending` until the node rejects it,
and an expiry the node signs nothing for is recorded on its invitation. The signer capability inserts, moves and deletes them; the API
reads them. At most one version per vault and depth is `final`, and a final
version cannot be deleted by any role. `final` and `withdrawn` are terminal:
no role moves a version out of either, and a final version keeps the entry it
was made final with. A vault's `final_sequence` never goes back. Every row that refers to a version
references the version together with its vault, so a version is never filed
under another vault.

Migration 000027 adds `vault_invitations`, one per later version. The API
capability writes only the managers' decision and revocation columns; the
signer capability inserts an invitation without them and writes only the
node's own rejection, the expiry and the expiry notice. The invitation's
`state` is generated from those columns and nobody writes it. Each decision is
written once: the managers' decision, their revocation and the node's
rejection keep their values once set. An invitation with a manager decision or
a revocation cannot be deleted, so neither can its version.

The same migration attaches `vaults_guard` to `vaults` and only then grants the
signer capability UPDATE on the three new columns and on the first version's
columns, and DELETE, so no schema version holds those grants without the
guard. The guard runs on update and delete. A vault becomes `joining` only when
created and leaves `joining` only to become `joined`, which it does only while
an invitation of the vault carries the managers' acceptance and no revocation;
a `joined` vault stays `joined`, and a seat given up is not taken back. Only a
`joining` vault whose managers decided nothing may be deleted or have its
first version replaced; every other first version is immutable to every role.
The down revokes those grants before it detaches the guard.

Migration 000028 adds what the node remembers about a vault: known and
removed participants, conflicts between final versions, the managers'
removal records, the node's acceptances of versions it knows only by hash,
and lineages held until their version arrives. The API capability reads them
(held lineages excepted), and inserts known participants and removal records;
no role updates or deletes a known or removed participant or a conflict.

The downs of 000026 to 000028 refuse while their tables hold rows.

Migrations 000029 to 000031 keep the node's share backups. They add tables
only; nothing a previous release reads or writes changes.

Migration 000029 adds `recovery_keys`, the node's own recovery key per vault
and issue with its sealed private key and its signed announcement, and
`recovery_keys_seen`, the newest announcement the node verified from each
other holder of a vault. The signer capability inserts recovery keys and
neither role updates or deletes one; it inserts and updates the verified
announcements. The API capability reads the vault, issue, public key and
creation time of a recovery key and the vault, signer, issue and held issues
of an announcement, never a sealed key or an announcement's bytes.

Migration 000030 adds `backup_accounts`, the greatest round and the newest
confirmed round of each account the node backs up, `backup_rounds`, one row
per account and round with its vault version, key set hash, certificate and
state (`started`, `attested`, `confirmed`), and `backup_round_keys`, the
recovery key set of a round by seat, deleted with its round. An account has at
most one `started` round, and a round's state fixes which of its attestation
and result columns are set. The signer capability inserts, moves forward and
deletes rounds; the API capability reads the accounts, the key sets and the
round columns that identify a round, its hashes, certificate and state, never
the node's own copy, an attestation or a result.

Migration 000031 adds `backup_copies`, the verified signed copies the node
holds by account, round and seat, and `backup_pins`, the public share first
verified for each account and seat. A round cannot be deleted while it holds
a copy. The signer capability inserts and deletes copies, inserts pins and
updates only their mismatch time; the API capability reads which
copies are held and their hashes, never a copy's bytes, and nothing of the
pins.

A named check bounds every byte string these tables store but two: recovery
public keys, in `recovery_keys`, `recovery_keys_seen` and
`backup_round_keys`, to 1 to 1024 bytes; announcements and attestations to 1
to 2048 bytes; copies, the node's own on its round row included, to 1 to
270336 bytes (264 KiB); results to 1 to 16384 bytes; signatures to exactly
64 bytes and public shares to exactly 33 bytes. Two columns have no upper
bound in the schema. `backup_rounds.certificate_file` is checked only to be
non-empty: it is the node's own encoding of an account certificate it
verified. `recovery_keys.sealed_private_key` has no check: the node produces
it when it seals its own recovery private key.

The downs of 000029 to 000031 refuse while their tables hold rows.

Migration 000032 adds `vaults.root_entry_canonical`, the vault's first
version together with every participant's acceptance of it, as the lineage
entry a verified lineage carries it in (later versions keep theirs in
`vault_versions.entry_canonical`). Only a first version that names seats has
acceptances: the column stays empty for every vault whose first version uses
the first manifest layout, and for one of the second layout until a lineage
the node verified brings them. The node stores the entry only for the first
version the row holds, and keeps the first entry it stored. It stores one
from a lineage only in a vault it takes part in (accepted, or joined through a
later version), never for an invitation still open, rejected or expired; a
joining row takes the entry with its first version. The signer
capability may insert and update the column; the API capability may not
write it. `vaults_guard` admits two changes of it: from empty to a value, and
any change made together with the first version of a joining vault whose
managers decided nothing, which takes the entry of the first version it
takes, or none. Every other change, emptying the column included, is refused
to every role. Its down revokes the grants, restores the previous guard and
drops the column; it loses only acceptances that the lineages a hub relays
carry again.

Two restores are supported: a full restore of a dump into a new database, as
described under coordinated backup and restore, and a data-only restore run by
the migration owner into a database migrated to the same version. The guards
run on update and delete, not on insert, so restored rows are admitted as they
were stored, subject to the constraints and foreign keys. The guards do not
check restored rows against the rules they apply to later changes: restore
only a dump of this installation.

Where the bundled update script is not used, upgrade to migrations 000025 to
000032 in this order: stop the API and the signer, apply the migrations, start
the signer, then the API.

Migrations 000033 to 000035 keep the node's side of transfers of accounts
to a later version of their vault ([transfers and share
restore](overview.md#transfers-and-share-restore)). They add four tables
with their grants, indexes and foreign keys to `vaults` and to
`transfer_tries`; on an existing table they add one index on `audit_events`
and nothing else, so nothing a previous release reads or writes changes. None
of the tables references `accounts`, since a seat's new holder has no account
row. The API capability has no privilege on any of them: the management API
shows a transfer only through the `restore_part_issued`, `share_restored` and
`account_refused_max_accounts` events it lists from `audit_events`.

Migration 000033 adds `account_history`, the final certificates of accounts
the node verified on its own chain, whether or not it holds them, one row per account and key epoch with the
vault, the version hash and the certificate with every holder's acceptance.
Its primary key `(account_id, key_epoch)` serves the read of an account's
row of the greatest key epoch, and a certificate hash is stored once. The
signer capability has SELECT and INSERT: a row is never rewritten or deleted.
Its down drops the table: every row is a certificate the Hub sent, which
it can send again.

Migration 000034 adds `transfer_tries`, one try per account and key epoch
with its attempt, manifest, target version, base certificate, the node's
role and seat, the end of the manifest's window and, for a try of role
`new`, the restore attestation the node signed; and `transfer_answers`, the
node's answer as an issuer for one seat of a try, a signed part or a signed
refusal, deleted with its try (`ON DELETE CASCADE`). An attempt id names one
try. The signer capability has SELECT, INSERT and DELETE on
`transfer_tries` and UPDATE on its three attestation columns only, and
SELECT and INSERT on `transfer_answers`, with no DELETE: an answer goes only
with its try. The index `transfer_tries_expiry_idx` serves the expiry sweep,
the unique attempt id the lookup of a try by attempt, and the primary keys
the lookups by account and key epoch and by try and seat. The migration
also adds `audit_events_transfer_payload_idx`, a partial index over the
type and payload hash of the `restore_part_issued`, `share_restored` and
`account_refused_max_accounts` events, which serves the check that appends
each of these facts once. Its down drops the index and both tables: a try
is disposable, the Hub opens another, and no share is stored in them.

Migration 000035 adds `restored_shares`, the share the node rebuilt as a
seat's new holder, sealed under the master key, with the suite and backend
version it is sealed under and its own public share: at most one per
account (the primary key), referencing its try and deleted with it (`ON
DELETE CASCADE`). A restored share is never stored in `key_material`. The
signer capability has SELECT, INSERT and DELETE; a share is never rewritten.
Its down refuses while any restored share is stored, since such a share
exists nowhere else on the node. A refused down leaves the ledger dirty one
version below the schema; [the release
notes](release.md#upgrading-to-share-restore) give the recovery.

Named checks bound what these tables store: a manifest to 1 to 2048 bytes,
a part or a refusal to 1 to 8192 bytes, an attestation to at most 2048
bytes, signatures to exactly 64 bytes, an own public share to exactly 33
bytes, a seat to 1 to 256 characters and a try's key epoch to 1 or more,
above its base key epoch. The certificate of a history row and the sealed
bytes of a restored share are checked only to be non-empty: the node writes
the first only for a certificate it verified, and produces the second when
it seals its own rebuilt share. A refusal names one of the issuer's seven
refusal codes.

Migration 000036 adds the key attestation of a try to `transfer_tries`:
three columns for its canonical bytes (at most 2048), its signature (64
bytes) and the time it was stored. The check
`transfer_tries_key_attestation_shape_check` holds that all three are set or
none, and that a try of role `new` holds one only beside its restore
attestation. The signer capability has UPDATE on the three columns. Its down
refuses while any try holds a key attestation, since the Hub holds its bytes
and a signature made again would differ from them. A refused down leaves the
ledger dirty one version below the schema; [the release
notes](release.md#upgrading-to-share-restore) give the recovery.

Migration 000037 adds `own_public_shares`, the public part of the node's own
share of an account at a key epoch (33 bytes), one row per account and key
epoch, referencing `key_material` (`ON DELETE RESTRICT`). The signer
capability has SELECT and INSERT: a row is never rewritten or deleted. Its
down drops the table: the node reads the value from its share again when it
needs it.

Migration 000038 adds `transfer_self_tests`, the self-tests of transfer tries
with the lifecycle of a ceremony attempt of kind activation, and
`transfer_self_test_counts`, the count of self-tests per account and key
epoch. A self-test references its try and is deleted with it (`ON DELETE
CASCADE`). Its primary key is its attempt id; `transfer_self_tests_quorum_key`
keeps one self-test per try and quorum, and the partial unique index
`transfer_self_tests_one_live_per_try` at most one `pending` or `running` per
try. Named checks hold the quorum to one to five ids, the challenge to 1 to
1024 bytes, the response to at most 4096 bytes, the lifecycle's shape, and
the deadline to at most `parent_expires_at`. A count is at most 320, has no
reference to tries or accounts, and outlives the tries it counted; the index
`transfer_self_test_counts_expiry_idx` serves the expiry sweep. The signer
capability has SELECT and INSERT on `transfer_self_tests` and UPDATE on its
lifecycle columns only, with no DELETE, and SELECT, INSERT, DELETE and UPDATE
of `started`, `expires_at` and `updated_at` on `transfer_self_test_counts`.
Its down drops both tables: a self-test is disposable, and the Hub mints
another.

Migration 000039 replaces `audit_events_transfer_payload_idx` with
`audit_events_once_payload_idx`, a partial index over the type and payload
hash of the `restore_part_issued`, `share_restored`,
`account_refused_max_accounts` and `transfer_key_attested` events, which
serves the check that appends each of these facts once. Its down restores
the earlier index; an index holds no data.

Migration 000040 adds `account_acceptances`, the node's acceptance of each
account at its mark ([the account
certificate](overview.md#the-account-certificate)): one row per account (the
primary key) with the account's vault, the key epoch of the mark, the hash of
the certificate the node accepted there, the signed acceptance it answers for
it (1 to 2048 bytes) and that acceptance's hash. The row references `vaults`
(`ON DELETE RESTRICT`) and not `accounts`, so that the vault can be locked
without an account row. Named checks hold the key epoch to 0 or more and both
hashes to the `sha256:` form. The migration fills one row for each account
that has an `account_certificates` row, from its row of the greatest key
epoch; an account without one is not certified yet, so the node has accepted
nothing for it, and its row is written with its first acceptance. The signer
capability has SELECT, INSERT and UPDATE of every column but `account_id` and
`vault_id`, with no DELETE; the API capability has no privilege on the table.
Every writer of a certificate row stores its acceptance row with it, so the
node answers a certificate row without one as its own storage failure; only a
previous build run on this schema, which [going
back](release.md#upgrading-to-share-restore) rules out and gives the recovery
for, could leave one. Its down refuses while an acceptance row is not a copy
of an `account_certificates` row of the same account, key epoch and certificate
hash, as the node's acceptance of a successor's draft never is, and otherwise
drops the table. A refused down leaves the ledger dirty
one version below the schema; [the release
notes](release.md#upgrading-to-share-restore) give the recovery.

Migration 000041 keeps one transfer try per account, whatever its key
epoch. It deletes every try of an account but the one of its greatest key
epoch, with that try's answers, self-tests and restored share, and adds the
unique index `transfer_tries_one_per_account_key`; the Hub can open a
deleted try again. It keys `transfer_self_test_counts` by account: counts
whose end has passed are deleted, and the rest of an account merge into one
row that holds their sum (at most 320), ends at the earliest of their ends
and records the greatest of their key epochs; from then on `key_epoch` is the
key epoch of the try that started the count, and the signer capability may
update it. `restored_shares.attempt_id` becomes nullable: a share the node's
signed acceptance attests is detached from its try, so that no abort,
replacement or expiry sweep of the try removes it, and the signer capability
may update that column. `transfer_tries_key_attestation_shape_check` holds
only that the three key attestation columns are set together, so that a try
of role `new` can hold a key attestation signed from such a share without a
restore attestation of its own. `audit_events_once_fact_idx` replaces
`audit_events_once_payload_idx` and also covers the
`transfer_certificate_accepted` and `account_switched` events; the partial
index `account_acceptances_successor_idx` serves the account count's read of
acceptances above key epoch 0. It adds `account_acceptance_counts`, the
count of the node's acceptances of each account above key epoch 0: one row
per account (the primary key), with no reference to accounts, holding 1 to
16 acceptances and the end of the count's life, 30 days after the first
acceptance it counts. The signer capability has SELECT, INSERT and UPDATE
of the count, its end and `updated_at`, with no DELETE; nothing deletes a
count, which past its end counts as none and starts again at the next
acceptance. Its down refuses while a share is detached from its try, or
while a try of role `new` holds a key attestation without a restore
attestation; otherwise it drops `account_acceptance_counts`, restores the
earlier keys, check, grants and index, and leaves the merged counts and the
remaining tries as they are. A refused down leaves the ledger dirty one version below the schema;
[the release notes](release.md#upgrading-to-share-restore) give the
recovery.

Migration 000042 lets the signer switch an account to a later certificate.
`accounts_active_certificate_fkey` becomes deferrable, initially deferred, as
the reference to the active epoch already is: a seat's new holder inserts its
account row active before the certificate row it stands on, since that row
references the account's epoch and the epoch the account. The signer
capability gains UPDATE of `manifest_canonical` and `account_manifest_hash`
on `accounts`, which signing reads the key epoch and vault of; the API
capability gains nothing. `transactions_lifecycle_shape_check` admits one more
`failed` shape, the one `approved` leaves: an approved decision by a manager
with its artifact and time and no signing attempt, for a transaction closed
because its account moved to another key epoch. The comments of
`accounts.key_epoch` and `accounts.active_certificate_hash` name the switch as
their writer. The partial index `transactions_switch_closure_idx` holds the
undecided, approved and signing transactions by account: the switch's closures
of an account's open transactions read through it while the switch holds the
vault and account locks, so they read none of the account's ended history.
The down of 000042 refuses while an account is above key epoch 0 or a `failed`
transaction carries a decision and no signing attempt, before it changes
anything; otherwise it drops the index and restores the earlier check, grants,
comments and constraint. A refused down leaves the ledger dirty one version
below the schema; [the release notes](release.md#upgrading-to-completed-transfers) give
the recovery.

Where the bundled update script is not used, upgrade to migrations 000033 to
000042 the same way: stop the API and the signer, apply the migrations,
start the signer, then the API.

Migrations 000043 to 000047 change indexes and constraints only; no row is
written. Migration 000043 adds `audit_events_account_sequence_idx`, a
partial index over the account and sequence of the events that name an
account, and 000044 comments it. It serves the read of an account's newest
event, which the audit chain makes under its lock before an append that may
repeat that event. Migration 000045 drops `audit_events_canonical_hash_key`:
no statement reads an event by its canonical hash, and the canonical bytes
carry the event's identifier, signer and sequence, which the primary key
and `audit_events_signer_sequence_key` keep unique. Migration 000046 drops
`account_certificates_hash_key`: a certificate row is found by its account
and key epoch, and the account's active certificate references
`account_certificates_identity_key`. Migration 000047 drops
`account_epochs_account_fkey_idx`, whose column leads `account_epochs_pkey`,
which serves the same reads and the checks of `account_epochs_account_fkey`.
Each down restores its object. The downs of 000045 and 000046 build their
unique index again within the 60 seconds a migration allows a statement; on
a long audit chain the down of 000045 can take longer, and then it is
rolled back and the ledger reads `44 (dirty)`.

Migration 000043 builds its index with `CREATE INDEX CONCURRENTLY`, alone in
its file, because a concurrent build cannot run inside a transaction block.
Writers are not blocked while it runs, but it waits for the transactions
open when it starts, and its time grows with the audit chain. It runs
without the statement bound the other migrations set. golang-migrate adds
no timeout of its own unless the migration URL carries
`x-statement-timeout`; a `statement_timeout` set on the migration LOGIN, its
database or the server still applies, so leave room for the build or apply
000043 with none. If the build fails, times out or is interrupted, migrate
reports the error, the ledger reads `43 (dirty)`, and PostgreSQL leaves the
index behind marked invalid: it serves no read but every write still
maintains it. Running the migration again does not repair it, since the
name is taken. With the API and the signer stopped, drop the invalid index
as the migration LOGIN, record the version the schema holds and apply the
migrations again:

```sql
DROP INDEX CONCURRENTLY IF EXISTS public.audit_events_account_sequence_idx;
```

then `mise run migrate -- force 42` and `mise run migrate -- up`, or
`/app/migrate` with the same `force 42` and `up` from the image.

Owners use `GET /v1/settings/rpc-sources` and full replacement/idempotent deletion
at `/v1/settings/rpc-sources/{chain_gid}`. Any valid CAIP-2 identifier is accepted,
without enabling signing support. Endpoint and headers are write-only, encrypted
together and never returned in metadata, errors or audit. Every replacement
rotates the UUID; omitted headers mean empty, not retained credentials. Saves do
not probe a source. Mutations emit `rpc_source_replaced`/`rpc_source_deleted`
through the existing atomic management audit path without configuration values.

`GET /v1/transactions/{transaction_id}/context` independently reads accepted
Bitcoin transfer/transaction outpoints. Authorization and local source-version
capture finish before network IO. The bounded, non-redirecting consumer checks
`getblockhash(0)` against the bip122 reference, then uses a checked
`gettxout(txid,vout,true)` batch with exact satoshi conversion. Results distinguish
available, null/not-found and sanitized unavailable reasons; unsupported consumers
return no items. Observations are not persisted, an atomic snapshot, prevout proof,
confirmed fee or approval gate. Source replacement cannot relabel an in-flight
observation.

Infrastructure owns LOGIN names, credentials, database creation, CONNECT,
membership, TLS, server policy and database/schema ownership setup. Runtime LOGINs
must not own application objects, be superusers, or have a path to the owner role.
API and signer require distinct backend identities: neither direct nor indirect
membership nor available `SET ROLE` may reach the other capability. Never configure
PgBouncer with a forced backend user that combines both profiles.

## Example operator setup

Names below are examples; choose your own LOGIN names. On a new installation,
provision the stable NOLOGIN capabilities and separate LOGINs through your
infrastructure tooling or PostgreSQL client:

```sql
CREATE ROLE vks_signer_api NOLOGIN;
CREATE ROLE vks_signer_signer NOLOGIN;
CREATE ROLE customer_schema LOGIN;
CREATE ROLE customer_manager LOGIN INHERIT;
CREATE ROLE customer_signing LOGIN INHERIT;
GRANT vks_signer_api TO customer_manager;
GRANT vks_signer_signer TO customer_signing;
CREATE DATABASE customer_signer OWNER customer_schema;
```

Set independent passwords with `psql \password` or your secret provisioning system.

The capability roles `vks_signer_api` and `vks_signer_signer` have fixed
names, and PostgreSQL roles belong to the cluster, not to a database: every
signer database on one cluster grants its objects to the same two roles.
Membership in a capability grants nothing beyond the privileges each
database gives it on its own objects, so what separates two installations
on one cluster is `CONNECT`. Revoking `CONNECT` from `PUBLIC` on each signer
database and granting it only to that installation's LOGINs is required.
Otherwise a LOGIN of another installation that is a member of a capability
role can connect to this database and use everything the capability may do
there.

Connect as the operator to the new database, revoke the rights of `PUBLIC`
on it, grant `CONNECT` to the three LOGINs, and give the migration LOGIN
CREATE/ownership on the target schema. Migration DDL and native permission
errors describe missing access; there is no admission validator. For
example:

```sql
REVOKE ALL ON DATABASE customer_signer FROM PUBLIC;
GRANT CONNECT ON DATABASE customer_signer TO customer_schema, customer_manager, customer_signing;
ALTER SCHEMA public OWNER TO customer_schema;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
```

Server limits are optional additional bounds, set on the actual backend LOGIN,
not on the NOLOGIN capability (role settings do not inherit). For example:

```sql
ALTER ROLE customer_manager IN DATABASE customer_signer SET statement_timeout = '30s';
ALTER ROLE customer_signing IN DATABASE customer_signer SET statement_timeout = '30s';
```

Leave `plan_cache_mode` at its default for the runtime LOGINs; do not set it
to `force_generic_plan`. The manager lists take their sort order as a
statement parameter and rely on the plan PostgreSQL builds for each
request's values. A generic plan cannot choose the sort, so it sorts the
whole table for every page.

The node names its isolation level itself: each read-write unit begins at READ
COMMITTED and each consistent read at REPEATABLE READ, whatever a LOGIN's
`default_transaction_isolation`.

Neither signer runtime profile needs BYPASSRLS. Request SQL may use a transaction
pooler; no PostgreSQL listener endpoint is required by this service.

Apply `mise run migrate` with the direct migration DSN. Set `API_DATABASE_URL` and
`SIGNER_DATABASE_URL` to the respective unprivileged LOGINs. The immutable image
contains `/app/migrate` and `/app/db/migrations`. Capability and LOGIN provisioning
belongs to infrastructure, using the example above or its equivalent; then invoke
`/app/migrate` separately. Executable provisioning SQL is not shipped in the image.

The [Docker Compose bundle](https://github.com/vilna-io/vks-signer/blob/main/deploy/compose.yaml) supplies
[initialization SQL](https://github.com/vilna-io/vks-signer/blob/main/deploy/postgres-init.sql) outside the runtime image for a
new, dedicated PostgreSQL volume. Its `migrate` service is still an explicit
one-off operation; see [first launch](first-launch.md).

Existing migrations describe clean installation. They do not upgrade retained
legacy databases or authorize resetting custody data. Native golang-migrate
version, dirty-state and locking behavior remains in place. Do not adopt or reset
an existing signer database as part of this setup. Full down/up checks belong only
in disposable databases.

### Sponsor projection cutover (000019)

Stop API and signer writers and finish or explicitly settle active signing
ceremonies before applying 000019 with the coordinated Core / signer API 0.13.0
release. The migration removes only saved EVM sponsor `event.inner`; intent,
approval, manifest, epoch and result artifacts and all other projections remain
unchanged. It validates sponsor-like discriminators before updating any row and
refuses malformed or contradictory history atomically. Such history requires a
separately agreed repair, not an automatic fallback or migration bypass.

Sponsor candidates must also carry exactly one 32-byte digest in the existing
padded standard-base64 storage encoding. Missing, mistyped, malformed or
wrong-length digest data refuses the entire migration before any row changes;
the migration never repairs or replaces cryptographic artifacts.

000019 refuses reversal whenever sponsor-envelope history exists: carried business
views cannot be reconstructed safely. Empty or non-sponsor disposable databases
can still round-trip; qualify sponsor history with forward and refusal fixtures.

### Generic action cutover (000020)

Coordinate the Core generic-action families and signer API 0.14.0 with the API
and signer writers stopped. Bitcoin Views now carry a nested `action`; Tron
Views include the exact signed reference bytes/hash, timestamp and expiration.
Migration 000020 atomically refuses retained Bitcoin or Tron projections missing
this required shape. It does not invent headers, reconstruct history or delete
rows. Use the agreed clean VKS installation when incompatible history exists;
this is not permission to reset an existing custody database or bypass a dirty
migration. Downgrade likewise refuses unsupported generic-action kinds.

## Runtime and transaction pooling

Use `default_query_exec_mode=exec` for transaction pooling. Runtime performs no
session `SET ROLE`, session advisory locking or automatic migration. TLS and
PgBouncer authentication are infrastructure configuration. Keep the two backend
identities separate even if both clients use one database alias.

Client budgets remain local: `POSTGRES_CONNECT_TIMEOUT`,
`POSTGRES_ACQUIRE_TIMEOUT`, `POSTGRES_QUERY_TIMEOUT` and
`POSTGRES_STARTUP_TIMEOUT` must be positive. Earlier caller cancellation/deadlines
still win. Startup pings within its budget, timestamps decode in UTC at the repository boundary, pool metrics
remain registered, and shutdown is bounded. The service does not send its own
`statement_timeout` startup setting and does not require a server timeout. Operators
may provision server timeouts independently; query timeout no longer needs to
exceed a configured server maximum. Startup options explicitly supplied in a DSN
or environment remain subject to the endpoint's own support.

## Local development

`mise run db:create` provisions public toy credentials from
`build/development-logins.sql`: `signer_dev_ddl`, `signer_dev_api` and
`signer_dev_worker`. It is a development helper, never a retained-installation
upgrade command. The stable capabilities stay NOLOGIN. `mise run migrate` is a
separate step. No shared-library `pg` dependency is needed: the existing pgx
client deadline hooks remain local.

SQL tests start a PostgreSQL container for their package, then create and
remove their own `test_sgn_*` databases in it. They verify allowed writes and actual permission
errors, including key-material access and forged manager decisions. Structural
baseline and up/down/up checks remain. They never reset the persistent signer
custody database.

## Coordinated backup and restore

Stop both API and signer, confirm they have exited, and keep them stopped while
capturing the backup. Use an operator connection, not either runtime identity.
Save a consistent PostgreSQL backup together with the existing signer data
directory (master key and identity), configuration, migration version/dirty state,
and the exact software/native tuple. Store this material encrypted with access
restricted to the custody operator. A database dump alone is not a key backup.

For example, with a protected PostgreSQL service definition already configured:

```sh
umask 077
backup="$(mktemp -d)"
PGSERVICE=vks_backup pg_dump --format=custom --file="$backup/database.dump"
cp -a /var/lib/vks/signer "$backup/signer"
```

Run the filesystem copy with the required storage privileges. Record configuration
and version inputs through the operator's protected backup mechanism; do not copy
secrets into the repository or ordinary logs. Encrypt and transfer the resulting
backup before restarting either process.

For the bundled Compose deployment, run from its configuration directory:

```sh
docker compose stop api signer
umask 077
backup="$(mktemp -d)"
docker compose exec -T postgres pg_dump -U postgres -d vks_signer --format=custom > "$backup/database.dump"
sudo cp -a data "$backup/data"
cp -p compose.yaml postgres-init.sql Caddyfile .env "$backup/"
docker compose exec -T postgres psql -U postgres -d vks_signer -c 'TABLE schema_migrations;' > "$backup/migrations.txt"
docker compose images --format json > "$backup/images.json"
```

Use `SIGNER_DATA_PATH` instead of `data` if customized. Keep both runtimes stopped
until the complete backup has been encrypted and transferred to protected storage.
The copied `.env` contains database passwords. Never attach this backup to an
issue or support request.

For a Compose recovery, prepare a separate host with the saved configuration and
original data directory. Start only PostgreSQL with a new volume, allowing the
saved initialization SQL to provision the roles, then restore the dump with
`docker compose exec -T postgres pg_restore -U postgres -d vks_signer --exit-on-error < database.dump`.
Do not run migrations before restoring the dump. Retain the same image and
check the migration ledger before the ordered runtime startup below.

Restore only into an isolated installation with both processes stopped. Provision
the separate database roles and memberships first, restore the matching database
and original data directory, preserve owner UID 65532 and directory mode 0700,
and check the retained migration ledger before starting the worker and then API.
Do not create a replacement master key or initialize a new identity over restored
encrypted material. Reapply migrations only through the supported upgrade path;
a dirty ledger requires investigation rather than forcing a version. The
exceptions are a down step that refused and an up of 000042 that did not
finish: the ledger is forced to the version the schema still holds, as the
release notes for [share restore](release.md#upgrading-to-share-restore) and
[completed transfers](release.md#upgrading-to-completed-transfers) describe.

Keep the original installation fenced during recovery so two copies cannot run
with the same identity. Validate readiness and authenticated management access
before reconnecting the recovered node. A lost required key share is not repaired
by database restoration; coordinated backup does not add protocol-level recovery.
