# First launch

Use Linux amd64 or arm64 with Docker and mise. Build from this repository:

```sh
mise install
mise run docker:build --tag local
```

## Provision and migrate

Provision a dedicated PostgreSQL database, stable NOLOGIN capabilities and three independent LOGIN identities as described in [PostgreSQL](postgres.md). Use separate migrator, API and worker credentials. Runtime roles must not own objects, be superusers, or reach each other's privileges through membership or SET ROLE. Apply migrations through a direct connection, not a transaction pooler:

```sh
docker run --rm --network host --entrypoint /app/migrate vks-signer:local \
  -path /app/db/migrations -database "$POSTGRES_MIGRATE_URL" up
```

Neither runtime migrates on startup. Do not reset or adopt an existing custody database. Use full down/up only on disposable databases. Transaction pooling requires distinct backend identities and `default_query_exec_mode=exec`; a forced backend user combining API and worker grants is unsupported.

## Start the worker, then API

Create a protected persistent directory:

```sh
sudo install -d -o 65532 -g 65532 -m 0700 /var/lib/vks/signer
```

Configure protected environment files outside the repository. Worker settings include `SIGNER_DATA_DIR=/data`, `SIGNER_DATABASE_URL` and `HEALTH_PORT=8003`. API settings include `SIGNER_DATA_DIR=/data`, `API_DATABASE_URL`, `SIGNER_API_ADDRESS=0.0.0.0:8080`, `HEALTH_PORT=8002`, and an explicit `API_AUTH_ALLOWED_ORIGINS` list containing the actual management application's origin. Use TLS and restrict network access; do not expose a plaintext management API publicly.

```sh
docker run -d --name vks-signer --stop-timeout 90 --restart unless-stopped --network host \
  --env-file /etc/vks/signer.env -v /var/lib/vks/signer:/data vks-signer:local
docker run -d --name vks-api --stop-timeout 90 --restart unless-stopped --network host \
  --env-file /etc/vks/api.env -v /var/lib/vks/signer:/data \
  --entrypoint /app/api vks-signer:local
curl -fsS http://127.0.0.1:8003/readyz
curl -fsS http://127.0.0.1:8002/readyz
```

The worker creates master key and identity first; the API opens them. On a fresh database the API publishes temporary owner credentials to `owner-credentials.txt` with mode 0600 inside the data directory. Read them through a protected operator channel, sign in as `owner`, and complete mandatory activation/password replacement. Protected management endpoints require a session; `/v1/status` is not an unauthenticated readiness probe. Configure optional TOTP according to local policy. Missing or expired credentials require explicit [owner recovery](local-auth-operations.md), not file deletion or database resets.

Error reporting is optional and operator-managed through `SENTRY_DSN` and `SENTRY_ENVIRONMENT`; an empty DSN disables delivery. Enrollment supplies the outbound relay endpoint, not an environment variable.

## Stop and recover

Stop both processes before maintenance or recovery. Back up PostgreSQL, the existing master key/data directory and configuration coherently. Restoring only the database or only keys is insufficient; key loss cannot be repaired by creating a replacement directory. Preserve encrypted key material and original identity together. Never use production credentials in disposable checks. See [PostgreSQL recovery](postgres.md) for the complete procedure.
