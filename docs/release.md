# Release requirements

Contributor checks do not publish images, tags or packages and do not deploy. A release requires reviewed immutable owner pins, regenerated bindings/vendor, security scanning, source/generated/native/database checks and actual API/worker startup smoke evidence on the claimed platform.

Preserve separate operator provisioning, migrator credentials and API/worker identities. Migrations are explicit and precede process restart; runtime never migrates on startup. Stop both processes and retain a coherent database, master-key directory and configuration backup before upgrades. Existing installations must follow the migration sequence rather than reset custody state. Downgrade is not a general rollback strategy after newer participation/auth state has been written.

The native compatibility identity stored with accounts is distinct from build provenance. Updating the wrapper commit must not silently change account compatibility, protocol bytes or supported signing policies. Linux amd64/arm64 and macOS amd64/arm64 remain the native targets; claiming qualification requires testing the actual target, not cross-compilation alone.

## Upgrading to key attestations

This build answers a key generation with a key attestation and accepts new accounts only with a certificate of the second layout ([accounts](overview.md#accounts)).

**Before the upgrade.** A new account needs a paired Hub that accepts the `key_attestation` frame and certifies accounts with key attestations, and every signer of the vault running a build that attests keys the same way: a certificate of the second layout needs a key attestation for every seat, and this build refuses a certificate of the first layout for an account it attested with a key attestation. With a Hub that does not accept the frame, no account this build takes part in creating can be certified; a Hub that answers the frame as unsupported shows in the worker log as "the Hub did not recognise a frame this signer sent".

**The order.** Upgrade the Hub together with the signers or before them. Create no vault and no account until the Hub and every signer of the vault run a build with key attestations.

**After the upgrade.** Vaults and accounts made before keep signing and backing up, whichever build each signer runs. For an account whose key generation the earlier build answered and whose certificate was not complete at the upgrade, the node:

- answers a repeat of the account's manifest with the stale-attempt error, and never puts the earlier attestation in a `key_attestation` frame;
- verifies a certificate of the first layout as before and, once it accepts the complete one, makes the account active;
- refuses a certificate of the second layout.

Such an account completes only if the Hub certifies it in the first layout. Otherwise it stays unfinished, and nothing on the node ends it: only the Hub's closure of the account does. While it stays unfinished, the vault takes no new account, since a vault has one unfinished account at a time: the earlier account shows as `provisioning` in `GET /v1/accounts`, and a new account's manifest stays unanswered. Each time the Hub announces that manifest, the worker logs "control reaction failed, leaving it due" and writes an `account_refused_in_progress` audit event for the vault. Create the account again once the Hub has closed the first one.

**Going back.** Once this build has answered a key generation, returning to the previous image needs the database dump taken before the upgrade, restored together with the master-key directory and configuration backed up with it: the stored answer of such an attempt is a key attestation, which the previous build does not know.

## Upgrading to share restore

This build announces `account.restore.v1` and takes part in [transfers of accounts](overview.md#transfers-and-share-restore) to a later version of their vault: it keeps the history of accounts it holds no state of, issues restore parts from the copies it holds, rebuilds a seat's share as the seat's new holder, signs the key attestation of the share it brings into the later version, runs the self-test of the try with each minimal quorum of that version that contains it, and signs its acceptance of the draft of the certificate that continues the account with the try.

**The schema.** Migrations 000033 to 000041 add nine tables with their grants, indexes and foreign keys, three columns of one of them, and one index on the existing `audit_events`; 000040 fills `account_acceptances` with one row for each account that has a certificate, from that certificate; an account without one is not certified yet and has nothing accepted, and its row is written with its first acceptance. 000041 changes the tables these migrations add and replaces their index on `audit_events`: it keeps one try per account, the one of its greatest key epoch, and deletes the others with their answers, self-tests and restored shares, it merges the self-test counts of each account into one, and it adds the count of the node's acceptances of each account. They change nothing else in an existing table ([PostgreSQL](postgres.md)), so every row an earlier build reads keeps its shape; the previous build still must not run on this schema (see **Going back** below). The upgrade costs nothing more: no certificate of an existing account is verified or stored again. Apply them before starting this build, as for every release.

**A signer of the previous build.** It does not announce `account.restore.v1`. It answers an account manifest above key epoch 0 with the stale-attempt error, answers `share_restore_request`, `share_restore_bundle` and `backup_inventory_request` as unsupported (`UNSUPPORTED_MESSAGE`), and refuses the certificate of an account it holds no state of as one of an account it never admitted. Such a signer therefore takes no part in a transfer: as an issuer it gives no part, and as a seat's new holder it admits no try and rebuilds no share. It sends no key attestation of a try and runs no self-test of one, so a transfer to a version that seats such a holder cannot complete: it stops before the self-test, for want of that holder's key attestation. This build names `account.restore.v1` in its hello and a signer of the previous build does not, so the hello is where the capability of each signer shows.

**The order.** Upgrade every signer of a vault before the Hub transfers the vault's accounts to a later version. Vaults and accounts made before keep signing and backing up as they do, whichever build each signer runs, and an account certified in the first layout can be transferred like any other.

**After the upgrade.** An account the node holds no provisioning or active row of counts against `max_accounts` while a transfer try of it is stored, and for good once the node accepted it above key epoch 0 ([the account limit](overview.md#the-account-limit)). The management API has no privilege on the transfer tables; it shows a transfer only through the audit events it lists, `restore_part_issued`, `share_restored`, `transfer_key_attested`, `transfer_certificate_accepted`, `account_switched` and, for a try refused at the limit, `account_refused_max_accounts`.

**Going back.** The previous build reads and writes none of the transfer tables or `account_acceptances`, and for that reason it must not run on a schema that holds 000040: an account it certifies there gets a certificate row with no acceptance row, and this build answers that account's certificate as its own storage failure, so the account never becomes active on the node and, while it stays `provisioning`, its vault takes no further account. Before the previous build runs, step 000041 and 000040 down, after the down of 000042 on a schema that holds it ([completed transfers](#upgrading-to-completed-transfers)). The down migrations run from the latest back, each on its own, and four of them refuse:

- the down of 000041 while a restored share is detached from its try, since an acceptance the node signed attests it and it exists nowhere else on the node, and while a try of role `new` holds a key attestation without a restore attestation, since the Hub holds its bytes and the earlier schema cannot hold such a row;
- the down of 000040 while an acceptance row is not a copy of a certificate row of the same account, key epoch and certificate hash. This build leaves such a row each time it signs its acceptance of a successor's draft, until it takes that draft's final certificate, which writes the certificate row the acceptance row copies ([completed transfers](#upgrading-to-completed-transfers));
- the down of 000036 while a try holds a key attestation, since the Hub holds its bytes and a signature made again would differ from them;
- the down of 000035 while a restored share is stored, since such a share exists nowhere else on the node.

The downs between them, 000039 to 000037, refuse nothing: they restore the earlier index and drop the self-tests, their counts and the cached own public shares. A downgrade that passes 000041 and 000040 while a key attestation or a restored share is stored therefore drops the acceptance rows and those tables and then stops at 000036 or 000035. Before stepping down, stop the signer and run these checks. The down of 000041 needs the first two to return 0, the down of 000040 the third, the down of 000036 the fourth and the down of 000035 the fifth; stepping 000041 and 000040 down needs only the first three:

```sql
SELECT count(*) FROM restored_shares WHERE attempt_id IS NULL;
SELECT count(*) FROM transfer_tries WHERE role = 'new' AND key_attestation_canonical IS NOT NULL AND attestation_canonical IS NULL;
SELECT count(*) FROM account_acceptances AS a WHERE NOT EXISTS (SELECT 1 FROM account_certificates AS c WHERE c.account_id = a.account_id AND c.key_epoch = a.key_epoch AND c.certificate_hash = a.certificate_hash);
SELECT count(*) FROM transfer_tries WHERE key_attestation_canonical IS NOT NULL;
SELECT count(*) FROM restored_shares;
```

A key attestation and a restored share that belongs to its try go with that try: the try is deleted at an abort that names it, when another try of the account replaces it, and by the expiry sweep once its manifest's window has ended. An acceptance row above key epoch 0 stays: nothing the node does removes it. A restored share the node's acceptance attests stays until the switch seals it again as the account's key material and deletes it ([completed transfers](#upgrading-to-completed-transfers)). Once this node has signed its acceptance of a successor's draft, the down of 000040 refuses until the node takes that draft's final certificate, and from then on the down of 000042 refuses first; either way the only way back is the database dump taken before this upgrade (below). Before the switch, for a seat's new holder the down of 000041 refuses first. For a holder that keeps its seat the down of 000041 runs, so it has already been applied when the down of 000040 refuses. Otherwise, once no try holds a key attestation or a restored share, every down runs. The downs of 000034 and 000033 drop the tries, their answers and the history, which the Hub can open and send again.

If a down step refuses anyway, its transaction is rolled back and the schema still holds that migration, but the migration ledger already reads the version below it as dirty: `40 (dirty)` after a refusal of 000041, `39 (dirty)` after a refusal of 000040, `35 (dirty)` after a refusal of 000036, `34 (dirty)` after a refusal of 000035; a refusal of 000042, which runs before them, leaves `41 (dirty)` ([completed transfers](#upgrading-to-completed-transfers)). Before a refusal of 000041 only the down of 000042 can have run, on a schema that holds it; after a later refusal, the downs that ran before it stay done. Every later `up` or `down` refuses while the ledger is dirty. Do not force the number the dirty ledger shows: the schema would keep the refused migration under a ledger that says it is gone, and a later `up` would fail on it.

After a refusal of 000036 or 000035, end the cause of the refusal first: the try goes as described above. Then record the version the schema really holds, `mise run migrate -- force 36` (or `force 35`), or `/app/migrate` with the same `force` from the image, run the check queries again, and step down again once they return 0.

After a refusal of 000041 or 000040, no step of the node ends the cause: a try of role `new` holds a key attestation without a restore attestation only beside a share an acceptance attests, nothing deletes an acceptance row, and only the switch, which leaves the down of 000042 refusing, deletes such a share. Record the version the schema really holds, `mise run migrate -- force 41` (or `force 40`) or `/app/migrate` with the same `force` from the image. After `force 40` the schema lacks 000041, whose down already ran: apply the migrations again (`mise run migrate -- up`, or `/app/migrate` with `up` from the image) before this build runs. The down of 000041 dropped the count of acceptances, so the count starts again. Then keep running this build. Do not delete the row or the share: the acceptance row is the node's signed acceptance of the account, and its key epoch is the mark at or below which the node signs nothing for the account; the share exists nowhere else on the node. While either stands, this database cannot be stepped down. The only other way back is the one the [key attestation upgrade](#upgrading-to-key-attestations) gives for returning to the previous image: the database dump taken before this upgrade, restored together with the master-key directory and configuration backed up with it, which loses everything the node stored since that dump.

If the previous build ran on a schema that holds 000040 anyway, stop the API and the signer, step 000041 and 000040 down (`mise run migrate -- down 2`, or `/app/migrate` with the same `down 2` from the image of this build, since the image of the previous build carries neither; on a schema that holds 000042, `down 3` from the image of this build, whose first step is the down of 000042 and refuses while the checks of [completed transfers](#upgrading-to-completed-transfers) return more than 0), apply them again (`up`), and start this build. The previous build gives neither down a cause to refuse: it writes no acceptance row, no try and no restored share, and the signer can neither update nor delete a certificate row. They refuse only on what this build stored before, as above; after such a refusal, record the version and apply the migrations again as above, and the dump is the way back. Applied again, 000040 fills an acceptance row for every account that has a certificate, from that certificate, the accounts the previous build certified among them, and this build then answers their certificates.

## Upgrading to completed transfers

This build completes [transfers of accounts](overview.md#transfers-and-share-restore): it takes the final certificate of a transfer as the account's state on the node and signs on that state afterwards ([taking the final certificate](overview.md#taking-the-final-certificate), [signing after a transfer](overview.md#signing-after-a-transfer)). It announces the same capabilities as the previous build, `account.restore.v1` included, so the release its hello names is what tells the two builds apart.

**The schema.** Migration 000042 makes the account's reference to its active certificate deferrable, lets the signer rewrite an account's manifest, admits a transaction closed after its approval without a signing attempt, and adds an index over the open transactions by account ([PostgreSQL](postgres.md)). It changes no row. Apply it before starting this build, as for every release.

**An up that does not finish.** The up reads `transactions` whole twice, once to check every row against the rebuilt lifecycle check and once to build the index, and each of these statements must finish within the 60 seconds the migration allows a statement, so its time grows with the transactions the node has stored. If the up fails, its transaction is rolled back and the schema still holds 000041, but the migration ledger already reads `42 (dirty)`: golang-migrate marks the version a step goes to as dirty before it runs the step. Every later `up` or `down` refuses while the ledger is dirty. With the API and the signer still stopped, record the version the schema really holds, `mise run migrate -- force 41`, or `/app/migrate` with the same `force` from the image of this build, and run the up again (`mise run migrate -- up`, or `/app/migrate` with `up`).

**The order.** Upgrade every signer of a vault before the Hub transfers the vault's accounts to a later version, as for [share restore](#upgrading-to-share-restore). A signer of the previous build signs its acceptance of a successor's draft but never takes the final certificate, so it stays on the account's previous state, and the account cannot sign on the later state with it.

**What the previous build does on this schema.** Its image carries no migration 000042, so its own migrate step, which the bundled Compose file runs before it starts the signer, refuses a schema whose ledger reads 42 (golang-migrate finds no migration for that version), and the signer does not start. The previous build therefore runs only after 000042 has been stepped down (**Going back** below). Started another way, it would find, before any account moved, nothing it reads or writes changed in shape: 000042 relaxes a reference, adds a grant and an index, rewrites two column comments and widens a check, and nothing that build writes breaks any of them. Once an account moved, it would refuse the account's later final certificates with the stale-attempt error, and it would attest backup rounds of the account under its stored certificate whatever certificate the round names. An attestation is the node's signed statement about a round under a certificate, and that build would sign one for a round under a certificate it does not stand on. It must therefore not run on a schema where an account moved, however it is started.

**After the upgrade.** A switch is recorded with an `account_switched` audit event, filed under the account in the vault, and the node's own transactions it closes show the failure code `account.key_epoch_changed` ([signing after a transfer](overview.md#signing-after-a-transfer)).

**Going back.** The down of 000042 refuses while an account is above key epoch 0, or while a transaction was closed after its approval, by its own check before it changes anything, so no step down loses the state a switch wrote. The downs of 000041 and 000040 keep their rules ([share restore](#upgrading-to-share-restore)). A switch deletes the attested share it seals again and writes the certificate row that the acceptance row copies, so on an account switched to the certificate of its acceptance row neither of them would refuse: the down of 000042 refuses first. The migration files of 000042 exist only in the image of this build, so every step down from it runs with this build's migrate, before the image is changed back. To return to the previous build:

1. Stop the API and the signer.
2. Run these checks; both must return 0:

   ```sql
   SELECT count(*) FROM accounts WHERE key_epoch > 0;
   SELECT count(*) FROM transactions WHERE state = 'failed' AND decision IS NOT NULL AND signing_attempt_id IS NULL;
   ```

3. Step 000042 down with this build: `mise run migrate -- down 1`, or `/app/migrate` with the same `down 1` from the image of this build.
4. Confirm the ledger: `mise run migrate -- version`, or `/app/migrate` with `version` from the same image, reads `41`.
5. Change the image back and start the previous build.

To go back further than the previous build, follow the checks and downs of [share restore](#upgrading-to-share-restore) after step 4, still with this build's image, before step 5.

When a check returns more than 0, no step down exists: the down of 000042 would refuse, and nothing the node does moves an account back to key epoch 0 or opens a closed transaction again. If the down of 000042 was run and refused anyway, its transaction is rolled back and the migration ledger reads `41 (dirty)`: record the version the schema really holds, `mise run migrate -- force 42`, or `/app/migrate` with the same `force` from the image, and keep running this build. Once this node has taken a final certificate, the only way back is the database dump taken before this upgrade, restored together with the master-key directory and configuration backed up with it, which loses everything the node stored since that dump, the accounts' later states and its acceptances among them. Its mark of each account goes back to the dump's, and it signs acceptances again above that mark, so it can sign an acceptance at a key epoch where it already signed one of another certificate. An account whose share the dump holds stands on the dump's state, which the other holders may have left, until the Hub delivers a final certificate the switch takes. As a seat's new holder restored from a dump that lacks the restored share its acceptance attests, the node holds no share the switch can carry: it files the account's final certificate as history and takes no part in the account until the transfer is run again or the node is replaced.

## Manual image release

Run the **Release image** workflow manually with a candidate version such as
`v0.2.0-rc.1`. `publish` defaults to false. Qualification has read-only repository
permissions and uses the dispatch commit (`github.sha`), one UTC timestamp and
the supplied version in both binaries and OCI labels. The worker announces that
version to the Hub without its `v` and pre-release suffix, so `v0.2.0-rc.1`
announces `0.2.0`; a build without a release or pre-release tag announces
`0.0.0`.

Linux amd64 and arm64 qualify on separate native Linux runners. Each runs native
adapter tests, provenance corruption checks and ten authorized/forbidden quorum
runs, then builds one runtime image archive. That exact image runs migrations and
API/worker readiness and graceful-stop smokes against disposable PostgreSQL with
separate migrator/API/worker identities. The smoke also checks bundled legal texts
and migrations. No deployment or retained database is involved.

Only a successful default-branch dispatch with `publish: true` enables the separate
package-write job. It verifies archive checksums and image IDs, loads rather than
rebuilds each qualified image, refuses existing version tags, pushes
`ghcr.io/<owner>/<repository>:<version>-amd64` and `:<version>-arm64`, and creates
`:<version>` from their registry digests. Docker metadata preserves the exact
`v`-prefixed version and also tags normal releases (including `v0.x.y`) as `latest`;
prereleases receive only their exact version tag. No extra version aliases or Git
tags are created.

The same job then checks that the index lists exactly the two architecture
digests it pushed and signs the index by its digest with Sigstore keyless
signing: `cosign sign --yes ghcr.io/<owner>/<repository>@<digest>`, using the job's
GitHub OIDC token (`id-token: write`). The certificate names the workflow file and
ref, so the job verifies its own signature with the identity operators check, and
writes the version, the index digest and that verify command to the job summary:

```sh
cosign verify ghcr.io/vilna-io/vks-signer@sha256:<digest> \
  --certificate-identity https://github.com/vilna-io/vks-signer/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Operators install and update by that digest: [first launch](first-launch.md)
verifies it by hand, and `deploy/update.sh` resolves a release tag, verifies the
signature and the image's version label, and pins the digest in `.env`. Renaming
the workflow file or signing from another branch changes the identity and breaks
both, so either is a change to the operator instructions as well. Images published
before the first signed release carry no signature: `cosign verify` and
`update.sh` refuse them. A node running one can still move to a signed release
with `update.sh`, which reads its running release from the image label.

Treat partial publication, including an index that was pushed but not signed, as
a failed release: choose a new version rather than overwrite an architecture tag.
Keep package writes restricted to this path; the preflight cannot prevent an
external writer racing the workflow.

The default path must acquire independently reachable immutable native inputs from
`build/versions.env`. A local reviewed candidate can be selected explicitly with
`--source-context /path/to/bounded-source` on both `docker:test` and `docker:build`;
this is preparation evidence, not public pinned-input qualification. Never
silently substitute a candidate checkout for inaccessible public inputs.

See [Development](development.md) for local commands. Legal attribution and a
secure vulnerability-reporting channel require owner confirmation before public
publication.
