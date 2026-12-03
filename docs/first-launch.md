# First launch

The [deployment bundle](../deploy/compose.yaml) runs one node on Linux amd64 or arm64 with Docker Engine and the Compose plugin. It includes PostgreSQL, the signing worker and the management API. The host does not need Go, native build tools or mise.

Use the bundle from the same release as the Signer image. Keep `compose.yaml`, `postgres-init.sql`, `Caddyfile` and your protected `.env` together. Copy [`.env.example`](../deploy/.env.example) to `.env`, set its required values, and run commands below from that directory.

## Configure a new node

- Set `SIGNER_IMAGE` to the selected `ghcr.io/vilna-io/vks-signer` release tag or digest. API, worker and migrator use this same image.
- Generate four independent passwords with `openssl rand -hex 32`. Hex values work in the supplied database URLs without additional encoding. Protect `.env` with mode `0600`; it contains credentials.
- Set `API_AUTH_ALLOWED_ORIGINS` to the exact management UI origin. The default is `https://signer.vilna.io`. Origins contain a scheme and host, optionally a port, but no path or trailing slash.
- Create `data` with UID/GID `65532` and mode `0700`, or set `SIGNER_DATA_PATH` to an existing protected directory with that ownership.

The bundled PostgreSQL server is not published on a host port. On an **empty volume only**, its [initialization SQL](../deploy/postgres-init.sql) creates separate migrator, API and worker logins and stable NOLOGIN capabilities. The migrator owns the schema; neither runtime owns objects or inherits the other runtime's privileges. Changing passwords in `.env` does not rotate passwords in an initialized database.

The Compose bundle targets its own PostgreSQL instance. For an existing or external database, use the provisioning, direct migration connection and role requirements in [PostgreSQL](postgres.md), and provide separate connection URLs to your deployment. Do not apply the bundled initialization SQL to an existing custody database or combine runtime privileges through a pooler's forced backend user.

## Start the worker, then API

From the directory containing `compose.yaml` and `.env`:

```sh
chmod 0600 .env
sudo install -d -o 65532 -g 65532 -m 0700 data
docker compose config --quiet
docker compose up -d --wait postgres
docker compose run --rm migrate
docker compose up -d signer
curl --retry 30 --retry-all-errors --retry-delay 2 --max-time 5 --fail http://127.0.0.1:8003/readyz
docker compose up -d api
curl --retry 30 --retry-all-errors --retry-delay 2 --max-time 5 --fail http://127.0.0.1:8002/readyz
```

Use your configured directory instead of `data` if you changed `SIGNER_DATA_PATH`. Neither runtime applies migrations on startup. Wait for worker readiness before starting the API: Compose's `service_started` dependency alone does not establish readiness.

The worker creates master key and identity first; the API opens them. On a fresh database the API publishes temporary owner credentials to `owner-credentials.txt` with mode 0600 inside the data directory. Read them through a protected operator channel, sign in as `owner`, and complete mandatory activation/password replacement. Protected management endpoints require a session; `/v1/status` is not an unauthenticated readiness probe. Configure optional TOTP according to local policy. Missing or expired credentials require explicit [owner recovery](local-auth-operations.md), not file deletion or database resets.

The API and probe ports are bound to host loopback. Metrics and PostgreSQL have no published ports. `/readyz` checks local process readiness; it does not establish successful enrollment, relay connectivity or participation in signing.

## Browser access

For normal browser use, provide an HTTPS API endpoint. With the optional Caddy example, set `SIGNER_DOMAIN` to a hostname you control, point DNS to the host, allow inbound TCP ports 80 and 443, then run:

```sh
docker compose --profile https up -d proxy
```

The [Caddyfile](../deploy/Caddyfile) terminates TLS and forwards requests to the API on the private container network. Keep the probe ports private. If you already operate an HTTPS reverse proxy, use that instead. Restrict access to the management endpoint to the operators who need it.

Open [signer.vilna.io](https://signer.vilna.io) and enter your node's HTTPS address **without** `/v1`. Your browser connects to that API; the hosted UI does not provide a signing worker or hold its key shares.

For an optional self-hosted UI, set `SIGNER_UI_API_URL` to the browser-reachable API base URL **including** `/v1`, add that UI's origin to `API_AUTH_ALLOWED_ORIGINS`, and run `docker compose --profile ui up -d api ui` to apply the API's updated origin list as well. Its local port is `127.0.0.1:8081`; put your own HTTPS proxy in front of it for remote use. See the [Signer App runtime configuration](https://github.com/vilna-io/vks-signer-app) for its deployment contract.

For an isolated local check, forward API and UI loopback ports over SSH and use a local HTTP UI origin. Do not open the API publicly over HTTP or attempt to connect the hosted HTTPS UI to an HTTP API: browsers block mixed content.

Error reporting is optional and operator-managed through `SENTRY_DSN` and `SENTRY_ENVIRONMENT`; an empty DSN disables delivery. Enrollment supplies the outbound TLS relay endpoint, not an environment variable. An unpaired node can be locally ready without being connected to a workspace.

## Stop and recover

Stop API and worker before maintenance or recovery. Back up PostgreSQL, the existing master key/data directory and configuration coherently. Restoring only the database or only keys is insufficient; key loss cannot be repaired by creating a replacement directory. Preserve encrypted key material and original identity together. See [PostgreSQL recovery](postgres.md) for the recovery procedure.

`docker compose down` retains the database volume and bind-mounted custody directory. Do not use `down --volumes`, delete `data`, or initialize a replacement directory to fix startup problems.

For an update, read the release's migration and compatibility notes, stop both runtimes, take a coherent backup, then select the new image. Pull it, apply migrations explicitly and repeat worker/API readiness checks. Do not assume an older image can open an upgraded schema.

## Building instead of pulling

Contributors can build the same runtime image from source:

```sh
mise install
mise run docker:build --tag local
```

Set `SIGNER_IMAGE=vks-signer:local` in the deployment environment. Source builds require the tools described in [development](development.md); they are not a prerequisite for installing a released image.
