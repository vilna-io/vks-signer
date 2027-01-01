# First launch

The [deployment bundle](https://github.com/vilna-io/vks-signer/blob/main/deploy/compose.yaml) runs one node on Linux amd64 or arm64 with Docker Engine and the Compose plugin. It includes PostgreSQL, the signing worker and the management API. The host does not need Go, native build tools or mise.

Every published release is signed with Sigstore keyless signing by the project's release workflow. Pick a release tag from the [package page](https://github.com/vilna-io/vks-signer/pkgs/container/vks-signer), resolve it to its image index digest and verify that digest before running it. This needs the Docker buildx plugin and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later:

```sh
VERSION=vX.Y.Z
REPOSITORY=ghcr.io/vilna-io/vks-signer
DIGEST="$(docker buildx imagetools inspect "$REPOSITORY:$VERSION" --format '{{.Manifest.Digest}}')"
cosign verify "$REPOSITORY@$DIGEST" \
  --certificate-identity https://github.com/vilna-io/vks-signer/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
IMAGE="$REPOSITORY@$DIGEST"
docker pull "$IMAGE"
test "$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$VERSION"
echo "SIGNER_IMAGE=$IMAGE"
```

Stop if `cosign verify` or the label check fails. Then download the deployment files of that image's source revision into a new directory:

```sh
mkdir -m 0700 vks-signer
cd vks-signer
REVISION="$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
curl --fail --fail-early --location --remote-name-all \
  "https://raw.githubusercontent.com/vilna-io/vks-signer/${REVISION}/deploy/{compose.yaml,.env.example,postgres-init.sql,Caddyfile,update.sh}"
chmod 0755 update.sh
cp .env.example .env
chmod 0600 .env
```

## 1. Configure a new node

- Set `SIGNER_IMAGE` to the verified `repository@digest` printed above. API, worker and migrator use the same image. A digest names one image for good; a tag such as `latest` can move.
- `COMPOSE_PROFILES` lists the optional services Compose starts: `https` for the bundled proxy, `ui` for the self-hosted UI. Set it here rather than passing `--profile` by hand: the [update script](#updates) starts the profiles named in `.env`.
- Generate four independent passwords with `openssl rand -hex 32`. Hex values work in the supplied database URLs without additional encoding. Protect `.env` with mode `0600`; it contains credentials.
- Set `API_AUTH_ALLOWED_ORIGINS` to the exact management UI origin. The default is `https://signer.vilna.io`. Origins contain a scheme and host, optionally a port, but no path or trailing slash.
- Set `SIGNER_DOMAIN` to your API hostname, point DNS to this server and allow inbound TCP ports 80 and 443 for the bundled HTTPS proxy.
- Create `data` with UID/GID `65532` and mode `0700`, or set `SIGNER_DATA_PATH` to an existing protected directory with that ownership.

The bundled PostgreSQL server is not published on a host port. On an **empty volume only**, its [initialization SQL](https://github.com/vilna-io/vks-signer/blob/main/deploy/postgres-init.sql) creates separate migrator, API and worker logins and stable NOLOGIN capabilities. The migrator owns the schema; neither runtime owns objects or inherits the other runtime's privileges. Changing passwords in `.env` does not rotate passwords in an initialized database.

The Compose bundle targets its own PostgreSQL instance. For an existing or external database, use the provisioning, direct migration connection and role requirements in [PostgreSQL](postgres.md), and provide separate connection URLs to your deployment. The migrations assume an empty database and do not check it: a database another build migrated is refused only when its migration ledger is at a version this build has no file for, and the result on any other database that is not empty is undefined. Give the node an empty database. Do not apply the bundled initialization SQL to an existing custody database or combine runtime privileges through a pooler's forced backend user.

## 2. Start the node

From the directory containing `compose.yaml` and `.env`:

```sh
sudo install -d -o 65532 -g 65532 -m 0700 data
docker compose up -d --wait
```

Use your configured directory instead of `data` if you changed `SIGNER_DATA_PATH`. Compose waits for PostgreSQL, runs the one-shot migrator, waits for worker readiness and starts the API and HTTPS proxy. Neither runtime runs migrations itself. A failed migration prevents the runtimes from starting.

The worker's standard error must be bounded where it is collected. The worker writes its log there, and the native library it calls can write lines there that no budget of the node limits; a Hub together with a participant of a session can cause such lines without limit ([the native library's standard error](overview.md#the-native-librarys-standard-error)). The bundled `compose.yaml` bounds it by default: the `signer` and `api` services use the `json-file` log driver with `max-size: 10m` and `max-file: '5'`, at most 50 MiB each. Docker's `json-file` driver keeps every line unless `max-size` is set, so keep those options if you edit the file. `update.sh` does not change `compose.yaml`. If you run the worker another way, with another log driver, another container runtime or a service manager, rotate or limit the size of its standard error there.

## 3. Activate the owner

The worker creates master key and identity first; the API opens them. On a fresh database the API publishes temporary owner credentials to `owner-credentials.txt` with mode 0600 inside the data directory. Read them through a protected operator channel, sign in as `owner`, and complete mandatory activation/password replacement. Protected management endpoints require a session; `/v1/status` is not an unauthenticated readiness probe. Configure optional TOTP according to local policy. Missing or expired credentials require explicit [owner recovery](local-auth-operations.md), not file deletion or database resets.

The API and probe ports are bound to host loopback. Metrics and PostgreSQL have no published ports. `/readyz` checks local process readiness; it does not establish successful enrollment, relay connectivity or participation in signing.

## Browser access and optional UI

The bundled [Caddyfile](https://github.com/vilna-io/vks-signer/blob/main/deploy/Caddyfile) provides HTTPS for `SIGNER_DOMAIN`. If you already operate an HTTPS reverse proxy, remove `https` from `COMPOSE_PROFILES` and configure your proxy to reach its API.

Keep the probe ports private and restrict access to the management endpoint to the operators who need it.

Open [signer.vilna.io](https://signer.vilna.io) and enter your node's HTTPS address **without** `/v1`. Your browser connects to that API; the hosted UI does not provide a signing worker or hold its key shares.

For an optional self-hosted UI, set `SIGNER_UI_API_URL` to the browser-reachable API base URL **including** `/v1`, add that UI's origin to `API_AUTH_ALLOWED_ORIGINS`, add `ui` to `COMPOSE_PROFILES`, and run `docker compose up -d api ui` to apply the API's updated origin list as well. `SIGNER_UI_IMAGE` names the UI image; verify a UI release the same way as the signer, with the identity `https://github.com/vilna-io/vks-signer-app/.github/workflows/release.yml@refs/heads/main`, and pin its digest there. Its local port is `127.0.0.1:8081`; put your own HTTPS proxy in front of it for remote use. See the [Signer App runtime configuration](https://github.com/vilna-io/vks-signer-app) for its deployment contract.

For an isolated local check, forward API and UI loopback ports over SSH and use a local HTTP UI origin. Do not open the API publicly over HTTP or attempt to connect the hosted HTTPS UI to an HTTP API: browsers block mixed content.

Error reporting is optional and operator-managed through `SENTRY_DSN`, `SENTRY_ENVIRONMENT` and `SENTRY_SAMPLE_RATE`; an empty DSN or a rate of 0 disables delivery. Tracing is off until `OTEL_TRACES_ENDPOINT` names a collector's full traces URL; trace ids are written to the logs either way. Enrollment supplies the outbound TLS relay endpoint, not an environment variable. An unpaired node can be locally ready without being connected to a workspace.

## Stop and recover

Stop API and worker before maintenance or recovery. Back up PostgreSQL, the existing master key/data directory and configuration coherently. Restoring only the database or only keys is insufficient; key loss cannot be repaired by creating a replacement directory. Preserve encrypted key material and original identity together. See [PostgreSQL recovery](postgres.md) for the recovery procedure. A backup keeps the key shares a later change of access erases: destroy every database backup made before a replacement once the replacement is complete ([erasure](overview.md#erasure)), including the backups `update.sh` takes. A node restored from a copy taken before a change of access must be [replaced as a lost node](overview.md#a-node-raised-from-an-older-copy-of-its-database).

`docker compose down` retains the database volume and bind-mounted custody directory. Do not use `down --volumes`, delete `data`, or initialize a replacement directory to fix startup problems.

## Updates

Install updates promptly after reviewing compatibility and security notes. This is an early version with a short support window, set by the Hub operator. The Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. `GET /v1/hub-support` shows what the Hub last said about the running release; see [releases and Hub support](overview.md#releases-and-hub-support).

Update with `update.sh` from the deployment directory, as the owner of `.env`, naming the release tag:

```sh
./update.sh --signer vX.Y.Z
```

Add `--ui vA.B.C` to move the self-hosted UI as well, and `--backup-dir DIR` to choose where the backup goes. The script reads nothing from the Hub and changes nothing until every check passes.

1. It reads the running release from the version label of the running `signer` container, or else of the image `SIGNER_IMAGE` names. If neither has a release label, for example an image built from source, a downgrade cannot be ruled out: the script asks a separate question that `--yes` does not answer, and refuses without an answer unless `--allow-downgrade` is given.
2. It refuses a release lower than the running one, resolves the tag to its image index digest, verifies that digest's signature with the release workflow identity shown in [installation](#first-launch), and requires the verified image's version label to equal the tag. Releases compare by their numbers, without the `v` and any pre-release suffix, so a pre-release of the running release is accepted.
3. It prints the verified digests and asks for confirmation.
4. It stops `api` and `signer` and takes the [coordinated backup](postgres.md#coordinated-backup-and-restore): database dump, data directory (with `sudo` unless run as root), deployment files and `.env`, migration table and image list. The backup goes into a new private temporary directory unless `--backup-dir` names one.
5. It waits until you type `stored`. Encrypt the backup and move it to protected storage first: it holds database passwords and key material. Any other answer stops the update with the node stopped and `.env` unchanged.
6. It keeps the current `.env` as `.env.previous` (mode 0600; it holds the same passwords) and pins `SIGNER_IMAGE` (and `SIGNER_UI_IMAGE`) to `repository@digest` in `.env`.
7. It pulls the verified images and runs `docker compose up -d --wait` with the profiles in `COMPOSE_PROFILES`, and warns when `.env` does not set it. Compose applies migrations before either runtime starts.

`--yes` skips the questions of steps 3 and 5 and requires `--backup-dir`, since the backup stays where it was written until the update ends; move it to protected storage right after.

If a step after the backup started fails, the script stops and prints the way back: `cp .env.previous .env` if `.env` was already changed, then `docker compose up -d --wait`. If it failed while the node was starting on the new images, stop `api` and `signer` and check `docker compose logs migrate` first. When new migrations were applied, the images the update replaced cannot open the database: restore it from `database.dump` in the backup as [PostgreSQL](postgres.md#coordinated-backup-and-restore) describes before starting those images again.

`--allow-downgrade` accepts a lower or unreadable running release. Use it only for recovery, together with the backup taken before the update: do not assume an older image can open an upgraded schema.

The script does not change `compose.yaml` or the other deployment files. If a release changes them, use the new image's source revision to download the matching bundle into a separate directory and apply the changes without overwriting `.env` or `data`. Check owner access, node identity, connection status and Hub support after startup.

For startup failures, inspect `docker compose ps --all` and `docker compose logs --tail 100 migrate signer api`. Fix the reported configuration or migration error without deleting custody data or expanding database privileges. Redact credentials before sharing logs.

## Building instead of pulling

Contributors can build the same runtime image from source:

```sh
mise install
mise run docker:build --tag local
```

Set `SIGNER_IMAGE=vks-signer:local` in the deployment environment. Source builds require the tools described in [development](development.md); they are not a prerequisite for installing a released image.
