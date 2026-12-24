# Release requirements

Contributor checks do not publish images, tags or packages and do not deploy. A release requires reviewed immutable owner pins, regenerated bindings/vendor, security scanning, source/generated/native/database checks and actual API/worker startup smoke evidence on the claimed platform.

Preserve separate operator provisioning, migrator credentials and API/worker identities. Migrations are explicit and precede process restart; runtime never migrates on startup. Stop both processes and retain a coherent database, master-key directory and configuration backup before upgrades. Existing installations must follow the migration sequence rather than reset custody state. Downgrade is not a general rollback strategy after newer participation/auth state has been written.

The native compatibility identity stored with accounts is distinct from build provenance. Updating the wrapper commit must not silently change account compatibility, protocol bytes or supported signing policies. Linux amd64/arm64 and macOS amd64/arm64 remain the native targets; claiming qualification requires testing the actual target, not cross-compilation alone.

## Accounts across an upgrade to key attestations

A build that answers a key generation with a key attestation ([accounts](overview.md#accounts)) needs a paired Hub that accepts the `key_attestation` frame and certifies accounts with key attestations. Accounts the earlier build certified keep their certificates and keep working. An account whose creation was in progress across the upgrade, its key generation answered by the earlier build with a key generation attestation and its certificate not yet complete, does not complete: the node answers a repeat of its manifest with the stale-attempt error and does not put the earlier attestation in a `key_attestation` frame, and the account is created again.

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
