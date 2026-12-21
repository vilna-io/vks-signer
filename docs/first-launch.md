# First launch

The [deployment bundle](https://github.com/vilna-io/vks-signer/blob/main/deploy/compose.yaml) runs one node on Linux amd64 or arm64 with Docker Engine and the Compose plugin. It includes PostgreSQL, the signing worker and the management API. The host does not need Go, native build tools or mise.

The default image is `ghcr.io/vilna-io/vks-signer:latest`. Download its matching deployment files into a new directory:

```sh
mkdir -m 0700 vks-signer
cd vks-signer
IMAGE=ghcr.io/vilna-io/vks-signer:latest
docker pull "$IMAGE"
REVISION="$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
curl --fail --fail-early --location --remote-name-all \
  "https://raw.githubusercontent.com/vilna-io/vks-signer/${REVISION}/deploy/{compose.yaml,.env.example,postgres-init.sql,Caddyfile}"
cp .env.example .env
chmod 0600 .env
```

## 1. Configure a new node

- Keep `SIGNER_IMAGE` at its default `latest`. API, worker and migrator use the same image.
- Generate four independent passwords with `openssl rand -hex 32`. Hex values work in the supplied database URLs without additional encoding. Protect `.env` with mode `0600`; it contains credentials.
- Set `API_AUTH_ALLOWED_ORIGINS` to the exact management UI origin. The default is `https://signer.vilna.io`. Origins contain a scheme and host, optionally a port, but no path or trailing slash.
- Set `SIGNER_DOMAIN` to your API hostname, point DNS to this server and allow inbound TCP ports 80 and 443 for the bundled HTTPS proxy.
- Create `data` with UID/GID `65532` and mode `0700`, or set `SIGNER_DATA_PATH` to an existing protected directory with that ownership.

The bundled PostgreSQL server is not published on a host port. On an **empty volume only**, its [initialization SQL](https://github.com/vilna-io/vks-signer/blob/main/deploy/postgres-init.sql) creates separate migrator, API and worker logins and stable NOLOGIN capabilities. The migrator owns the schema; neither runtime owns objects or inherits the other runtime's privileges. Changing passwords in `.env` does not rotate passwords in an initialized database.

The Compose bundle targets its own PostgreSQL instance. For an existing or external database, use the provisioning, direct migration connection and role requirements in [PostgreSQL](postgres.md), and provide separate connection URLs to your deployment. Do not apply the bundled initialization SQL to an existing custody database or combine runtime privileges through a pooler's forced backend user.

## 2. Start the node

From the directory containing `compose.yaml` and `.env`:

```sh
sudo install -d -o 65532 -g 65532 -m 0700 data
docker compose --profile https up -d --wait
```

Use your configured directory instead of `data` if you changed `SIGNER_DATA_PATH`. Compose waits for PostgreSQL, runs the one-shot migrator, waits for worker readiness and starts the API and HTTPS proxy. Neither runtime runs migrations itself. A failed migration prevents the runtimes from starting.

## 3. Activate the owner

The worker creates master key and identity first; the API opens them. On a fresh database the API publishes temporary owner credentials to `owner-credentials.txt` with mode 0600 inside the data directory. Read them through a protected operator channel, sign in as `owner`, and complete mandatory activation/password replacement. Protected management endpoints require a session; `/v1/status` is not an unauthenticated readiness probe. Configure optional TOTP according to local policy. Missing or expired credentials require explicit [owner recovery](local-auth-operations.md), not file deletion or database resets.

The API and probe ports are bound to host loopback. Metrics and PostgreSQL have no published ports. `/readyz` checks local process readiness; it does not establish successful enrollment, relay connectivity or participation in signing.

## Browser access and optional UI

The bundled [Caddyfile](https://github.com/vilna-io/vks-signer/blob/main/deploy/Caddyfile) provides HTTPS for `SIGNER_DOMAIN`. If you already operate an HTTPS reverse proxy, omit `--profile https` when starting the node and configure your proxy to reach its API.

Keep the probe ports private and restrict access to the management endpoint to the operators who need it.

Open [signer.vilna.io](https://signer.vilna.io) and enter your node's HTTPS address **without** `/v1`. Your browser connects to that API; the hosted UI does not provide a signing worker or hold its key shares.

For an optional self-hosted UI, set `SIGNER_UI_API_URL` to the browser-reachable API base URL **including** `/v1`, add that UI's origin to `API_AUTH_ALLOWED_ORIGINS`, and run `docker compose --profile ui up -d api ui` to apply the API's updated origin list as well. Its local port is `127.0.0.1:8081`; put your own HTTPS proxy in front of it for remote use. See the [Signer App runtime configuration](https://github.com/vilna-io/vks-signer-app) for its deployment contract.

For an isolated local check, forward API and UI loopback ports over SSH and use a local HTTP UI origin. Do not open the API publicly over HTTP or attempt to connect the hosted HTTPS UI to an HTTP API: browsers block mixed content.

Error reporting is optional and operator-managed through `SENTRY_DSN`, `SENTRY_ENVIRONMENT` and `SENTRY_SAMPLE_RATE`; an empty DSN or a rate of 0 disables delivery. Tracing is off until `OTEL_TRACES_ENDPOINT` names a collector's full traces URL; trace ids are written to the logs either way. Enrollment supplies the outbound TLS relay endpoint, not an environment variable. An unpaired node can be locally ready without being connected to a workspace.

## Stop and recover

Stop API and worker before maintenance or recovery. Back up PostgreSQL, the existing master key/data directory and configuration coherently. Restoring only the database or only keys is insufficient; key loss cannot be repaired by creating a replacement directory. Preserve encrypted key material and original identity together. See [PostgreSQL recovery](postgres.md) for the recovery procedure.

`docker compose down` retains the database volume and bind-mounted custody directory. Do not use `down --volumes`, delete `data`, or initialize a replacement directory to fix startup problems.

## Updates

Install updates promptly after reviewing compatibility and security notes. This is an early version with a short support window, set by the Hub operator. The Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. `GET /v1/hub-support` shows what the Hub last said about the running release; see [releases and Hub support](overview.md#releases-and-hub-support). Stop the writers before taking a [coherent backup](postgres.md#coordinated-backup-and-restore); leave PostgreSQL running for the database dump:

```sh
docker compose stop api signer
```

After the backup, fetch the latest images and start the node; Compose applies migrations before either runtime starts:

```sh
docker compose pull
docker compose --profile https up -d --wait
```

If self-hosting the UI, include `--profile ui` in both update commands. If using your own reverse proxy, omit `--profile https`.

If deployment files changed, use the new image's source revision to download the matching bundle into a separate directory. Apply configuration changes without overwriting `.env` or `data`. Check owner access, node identity, connection status and Hub support after startup. Do not assume an older image can open an upgraded schema.

For startup failures, inspect `docker compose ps --all` and `docker compose logs --tail 100 migrate signer api`. Fix the reported configuration or migration error without deleting custody data or expanding database privileges. Redact credentials before sharing logs.

## Building instead of pulling

Contributors can build the same runtime image from source:

```sh
mise install
mise run docker:build --tag local
```

Set `SIGNER_IMAGE=vks-signer:local` in the deployment environment. Source builds require the tools described in [development](development.md); they are not a prerequisite for installing a released image.
