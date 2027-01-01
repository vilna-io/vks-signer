# PostgreSQL

Signer is a standalone, client-operated installation. Provision a database and
credentials, apply migrations, then start the API and signer processes.
Neither process migrates at startup. The bundled Compose deployment runs a
one-shot migrator before starting the worker and API.

## Access profiles

| Connection | Stable NOLOGIN capability | Operations |
| --- | --- | --- |
| Management API | `vks_signer_api` | Reads the node's identity, pairing, Hub support record, settings, vaults with their versions and memory, accounts, transactions and the audit chain. Writes the managers' decisions on vaults, invitations and transactions, the local name and account limit, the pairing, known participants and removal records, and appends audit events. Owns local authentication and the RPC sources. Has no privilege on `key_material`, `account_epochs`, `account_certificates`, `ceremony_attempts`, `account_counts` or `vault_pending_lineages`. |
| Signer | `vks_signer_signer` | Creates the node's identity, reads, writes and erases key shares, reads and writes ceremony attempts, accounts, certificates, the account counts, transaction results, vault versions, the vault memory and the Hub support record, and appends audit events. Has no privilege on the local authentication tables or `rpc_sources`, and cannot write a manager decision, a revocation or the account limit. |
| Migrator | None | DDL and migration ledger, with ownership of the application objects it creates. Never supplied to runtime. |

The [owning migrations](https://github.com/vilna-io/vks-signer/blob/main/database/postgres/migrations/000001_initialize_postgres_baseline.up.sql)
own schema usage and precise table and column grants: each table's grants are
written in the file that creates it, and nothing is granted to `PUBLIC`.
PostgreSQL enforces these grants on each operation; startup does not audit
catalogs, ownership, memberships or server settings. Neither runtime role may
truncate a table, neither may delete or rewrite an audit event or the
node's identity, and neither may delete an account certificate: the signer
sets a certificate's final file and statement once, on a row that holds
neither.

## The schema

The schema is thirteen migrations. The first gives the two runtime roles usage of
the schema; each of the others creates one group of tables that belong
together. What follows names each group, what each role may do with it and the
guards that hold it.

**Identity, pairing and settings** (000002 to 000004). `signer_identity` is
one row: the node's signer id, its public identity and
encryption keys with their fingerprints, and both private keys sealed under
the master key. The signer inserts it once; both roles read it, and neither
updates or deletes it. `hub_pairing` is the paired Hub, one row: the API
inserts it, the signer reads it and advances its session generation, and
neither deletes it; the API's privilege to update the row's time lets it
lock the row while it pairs. `hub_support` is the worker's record of
the paired Hub's support for the running release: the release and
capabilities the signer last announced, the Hub's last answer and the latest
verified support policy. It is keyed by `hub_id` with a foreign key to
`hub_pairing` and is deleted with the pairing (`ON DELETE CASCADE`), so one
Hub's answer is never shown as another's. The signer inserts it and updates
every column but `hub_id`; the API reads it; neither deletes it. The answer
columns describe exactly the last answer: an admission (`supported`,
`update_available`, or `unknown` for a state the node does not name) sets the
Hub's release, the latest release, the deadline (`0` for none), the
pending-update flag, reason and detail and clears `minimum_release`; a
verified refusal (`update_required`) sets `minimum_release`, reason and
detail and clears the admission-only columns. The state `update_required`
means the Hub refused this release; the boolean column `update_required`
belongs to an admission and means an update is mandatory while this release
still connects, possibly until a deadline. Every answer the signer accepted
is stored: a negative deadline is stored as `0` (none), and U+0000 in reason
or detail, which PostgreSQL text cannot hold, as U+FFFD, cut back to the byte
limit at a character boundary. Recording an answer never touches the policy.
The worker verifies the policy against the pinned Hub key before it stores
it, and stores it as received (canonical bytes and the Hub's signature) with
its issue time; the API decodes the stored bytes to render them and does not
verify them again. A policy is replaced only by one issued strictly later, in
a single statement. Times are Unix milliseconds. `settings` is one row: the
API inserts it and owns the local name and the account limit
(`max_accounts`, 1 to 1000000); the signer reads it and records what the Hub
answered about the name.

**Local authentication** (000005). `auth_users`, `auth_settings`,
`auth_sessions` and `auth_totp`. Only the API has privileges on them:
`auth_settings` SELECT/UPDATE; `auth_users` SELECT/INSERT/UPDATE;
`auth_sessions` and `auth_totp` SELECT/INSERT/UPDATE/DELETE. The signer
capability has no privileges on any auth table. The API cannot recreate or
delete the settings marker or physically delete users. Sessions are revoked
by physical deletion, cascading their drafts. Users retain historical
identity through terminal soft deletion. The migration seeds exactly one
initialization marker, `fresh_pending`. Provisioning changes that durable
marker to `provisioned`; a missing marker is a storage error and runtime
never repairs it with an upsert. Auth locks and mutations require the
existing application transaction. Lock order is settings, users sorted by
UUID, session, business rows, then audit. Lists and count share a consistent
read.

**RPC sources** (000006). `rpc_sources`, with exactly `chain_gid`,
`source_id` and `config_ciphertext`, belongs to the API alone; the worker
receives no grants. The API derives a separate `vks-signer/rpc-source/v1` key
before destroying root custody; versioned ciphertext binds signer identity,
chain and source UUID. Shutdown zeroizes the narrow key. This protects a
database-only leak, not a compromised running API.

**Vaults and their versions** (000007). `vaults` is a vault the node was
invited to or joins, with its first version and the managers' decision on
it; `final_sequence` says how far the node's chain of the vault reaches (`0`
while the first version is the current final one) and `membership`
(`member` or `replaced`) whether the node still holds a seat. A vault the
node joins through a later version is created in state `joining` and becomes
`joined` once that version is final; neither state carries a decision on the
first version, and a `joined` vault always has a later final version.
`root_entry_canonical` is the first version together with every
participant's acceptance of it, written once from a lineage the node
verified. `vault_versions` holds the later versions with their status
(`provisional`, `pending`, `removal_offer`, `final`, `withdrawn`).
`vault_invitations` holds one invitation per later version, with the
columns split by who writes them: the API writes only the managers' decision
and revocation, and the signer inserts an invitation without them and writes
only the node's own rejection, the expiry and the expiry notice. The
invitation's `state` is generated from those columns and nobody writes it.
The API writes the managers' decision on a vault's first version and reads
everything else here; the signer inserts and moves vaults and versions.
Every row that refers to a version references the version together with its
vault, so a version is never filed under another vault. Three guards run on
update and delete:

- `vaults_guard`: a vault becomes `joining` only when created and leaves
  `joining` only to become `joined`, which it does only while an invitation of
  the vault carries the managers' acceptance and no revocation; a `joined`
  vault stays `joined`; an `accepted`, `rejected` or `expired` vault keeps
  its state, and the managers' decision on a first version (the decision, its
  artifact, its hash and its time) keeps its values once set; a seat given up
  is not taken back; `final_sequence` never goes back; only a `joining` vault
  whose managers decided nothing may be deleted or have its first version
  replaced, and every other first version is immutable to every role; the
  root entry is written once;
- `vault_versions_guard`: a final version cannot be deleted; `final` and
  `withdrawn` are terminal; a final version keeps the entry it was made final
  with;
- `vault_invitations_guard`: an invitation with a manager decision or a
  revocation cannot be deleted, so neither can its version; the managers'
  decision, their revocation and the node's rejection each keep their values
  once set.

At most one version per vault and depth is `final`.

**What the node remembers about a vault** (000008). Known and removed
participants, conflicts between final versions, the managers' removal
records and lineages held until their version arrives. The API reads them
(held lineages excepted) and inserts known participants and removal records;
the signer inserts known and removed participants and conflicts, deletes
removal records it may clear, and holds, replaces and deletes held lineages. No role updates or deletes a known or
removed participant or a conflict.

**Accounts** (000009 to 000011). `accounts`, `account_epochs`,
`key_material` and `account_certificates`; `ceremony_attempts`, the runs of
an account epoch: key generations, self-tests (kind `activation`), signing
attempts and changes of access (kind `change`); `transactions`, the intents
the node received with the managers' decision, the signing attempt and its
result.

- `key_material` holds every key share the node holds of an account, one
  per key epoch, sealed under the master key, with the run that produced it
  and the public part of the share: at most one `pending` and one `active`
  share per account, and any number of `accepted` and `quarantined` ones. Only the signer may
  read it; the API has no privilege on it. Only the signer deletes a share,
  and a share is erased by deleting its row. An accepted or active share is
  deleted only by a [switch](overview.md#the-switch), which deletes every
  share of the account below the key epoch it moves to. A pending share is
  also deleted by the admission of a new change run of the account and by
  the closure of an account whose key generation did not finish.
- `account_certificates` is the node's record of each account's certificate
  per key epoch: the certificate hash with the vault version it stands in,
  the node's own acceptance, the final certificate file once the node holds
  it and the node's signed statement that it stored it. A certificate hash
  is stored once. The signer inserts rows and sets the final file and the
  statement once, on a row that holds neither; the API has no privilege on
  the table; neither deletes a row.
- `ceremony_attempts` keeps every run: a change run, with its request (the
  account, the key epoch, the manifest, the base key epoch, T and every proof
  of a spent key epoch with its signature) and its key attestation, is never
  deleted, and its attempt id is never taken again. An account has at most
  one live change run. The signer inserts runs and updates their lifecycle
  columns; the API has no privilege on them.

An account has at most one active epoch and, at key epoch 0, a vault at most
one provisioning account; an account the node is becoming a holder of
through a change of access is provisioning above key epoch 0. The signer
inserts accounts, epochs, shares, certificates, attempts and transactions,
and updates their lifecycle columns, an account's key epoch and manifest
among them; the manifest and key epoch of an account row are rewritten only
by the switch to a later certificate and by the move of a new holder's
provisioning row onto a replacing run. It
cannot change an account's vault, address format, chain family or suite.
Of these tables the API reads `accounts` and `transactions`, and writes only
the managers' decision on a transaction and its state; the signer cannot write
that decision. An account's references to its active epoch and certificate
are checked at commit.

**The audit chain** (000012). `audit_events`, each event signed by the
node's identity key, with its sequence, the hash of the event before it, the
vault and account it is about and who caused it. Both roles may read and
append; neither may update or delete an event. The partial index
`audit_events_once_fact_idx` covers the `account_refused_max_accounts`,
`transfer_certificate_accepted` and `account_switched` events, which the
chain records once per fact.

**Account counts** (000013). `account_counts`, one row per account: the
change-of-access runs the node admitted (at most 32), the self-tests it
adopted (at most 320) and the acceptances it signed (at most 16), each with
the end of its window. A count lasts 30 days from the first item it counts
and is never extended; past its end it counts as none. The signer inserts
and updates the row; neither role deletes it, and the API has no privilege
on it.

**Restored rows.** The guards run on update and delete, not on insert, so
rows restored by the migration owner are admitted as they were stored,
subject to the constraints and foreign keys. They are not checked against
the rules the guards apply to later changes: restore only a dump of this
installation ([coordinated backup and restore](#coordinated-backup-and-restore)).

## Operations of the management API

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

## Roles and logins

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

The node names its isolation level itself: each read-write unit begins at READ
COMMITTED and each consistent read at REPEATABLE READ, whatever a LOGIN's
`default_transaction_isolation`.

Neither signer runtime profile needs BYPASSRLS. Request SQL may use a transaction
pooler; no PostgreSQL listener endpoint is required by this service.

The migrations create the whole schema and assume an empty database; they
do not check it. A database that another build of the node migrated is
refused when its migration ledger is at a version this build has no file
for; any other existing schema is not recognised at all, so the result of
migrating a database that is not empty is undefined. Start from an empty
database.

Apply `mise run migrate` with the direct migration DSN. Set `API_DATABASE_URL` and
`SIGNER_DATABASE_URL` to the respective unprivileged LOGINs. The immutable image
contains `/app/migrate` and `/app/db/migrations`. Capability and LOGIN provisioning
belongs to infrastructure, using the example above or its equivalent; then invoke
`/app/migrate` separately. Executable provisioning SQL is not shipped in the image.

The [Docker Compose bundle](https://github.com/vilna-io/vks-signer/blob/main/deploy/compose.yaml) supplies
[initialization SQL](https://github.com/vilna-io/vks-signer/blob/main/deploy/postgres-init.sql) outside the runtime image for a
new, dedicated PostgreSQL volume. Its `migrate` service is still an explicit
one-off operation; see [first launch](first-launch.md).

Golang-migrate keeps its own version, dirty state and locking. Full down and up
checks belong only in disposable databases.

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
may provision server timeouts independently; the query timeout need not
exceed a configured server maximum. Startup options explicitly supplied in a DSN
or environment remain subject to the endpoint's own support.

## Local development

`mise run db:create` provisions public toy credentials from
`build/development-logins.sql`: `signer_dev_ddl`, `signer_dev_api` and
`signer_dev_worker`. It is a development helper, never an installation
command. The stable capabilities stay NOLOGIN. `mise run migrate` is a
separate step. No shared-library `pg` dependency is needed: the pgx client
deadline hooks are local.

SQL tests start a PostgreSQL container for their package, then create and
remove their own `test_sgn_*` databases in it. They verify allowed writes and actual permission
errors, including key-material access and forged manager decisions. A schema
test applies every migration down and up again. They never reset the persistent signer
custody database.

## Coordinated backup and restore

Stop both API and signer, confirm they have exited, and keep them stopped while
capturing the backup. Use an operator connection, not either runtime identity.
Save a consistent PostgreSQL backup together with the existing signer data
directory (master key and identity), configuration, migration version/dirty state,
and the exact software/native tuple. Store this material encrypted with access
restricted to the custody operator. A database dump alone is not a key backup.

A backup holds the sealed key shares of its time. A change of access erases
the previous shares only from the live database, so **destroy every backup
of the node's database made before a replacement once the replacement is
complete** ([erasure](overview.md#erasure)).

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
encrypted material. A dirty ledger requires investigation rather than forcing a
version.

The node does not detect that its database was restored from a copy, older or
not. It works from the rows the restored database holds: whatever it stored after
the copy was taken is not on record, while the Hub and the other participants may
still hold what it signed then. Its once-only rules and bounds are judged against
those rows alone: one acceptance per account and key epoch, the counts of change
runs, self-tests and acceptances, the bounded rejections it signs on its own,
and the audit chain, which continues from the restored chain's last event. A
copy taken before a change of access holds none of the shares the node made
after it: such a node must be replaced as a lost node
([a node raised from an older copy](overview.md#a-node-raised-from-an-older-copy-of-its-database)).

Keep the original installation fenced during recovery so two copies cannot run
with the same identity. Validate readiness and authenticated management access
before reconnecting the recovered node. A lost required key share is not repaired
by database restoration; coordinated backup does not add protocol-level recovery.
