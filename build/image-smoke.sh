#!/usr/bin/env bash
# All state belongs to a disposable Docker network and PostgreSQL container.
set -euo pipefail
image="${1:?image reference required}"
platform="${2:?linux platform required}"
network="vks-smoke-${RANDOM}-$$"
custody="${network}-custody"
containers=()
cleanup() {
  for container in "${containers[@]}"; do docker logs "$container" || true; docker rm -fv "$container" >/dev/null || true; done
  docker volume rm "$custody" >/dev/null || true
  docker network rm "$network" >/dev/null || true
}
trap cleanup EXIT
docker network create "$network" >/dev/null
# Both processes must see the same first-boot identity and master key.
docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
  --opt o=uid=65532,gid=65532,mode=0700 "$custody" >/dev/null
pg=$(docker run -d --rm --network "$network" --network-alias postgres -e POSTGRES_USER=app -e POSTGRES_PASSWORD=app -e POSTGRES_DB=vks_signer postgres:18)
containers+=("$pg")
ready=false
# Over TCP: while the image initialises it runs a server on the Unix socket
# alone, before the database exists, and that server answers a socket probe.
for _ in {1..60}; do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U app -d vks_signer >/dev/null 2>&1; then ready=true; break; fi
  sleep 1
done
[ "$ready" = true ]
docker exec -i "$pg" psql -U app -d vks_signer -v ON_ERROR_STOP=1 < build/development-logins.sql
docker exec "$pg" psql -U app -d vks_signer -v ON_ERROR_STOP=1 -c 'ALTER DATABASE vks_signer OWNER TO signer_dev_ddl'
docker exec -i "$pg" psql -U app -d vks_signer -v ON_ERROR_STOP=1 < build/provision-postgres.sql
docker run --rm --platform "$platform" --network "$network" --entrypoint /app/migrate "$image" -path /app/db/migrations -database 'postgres://signer_dev_ddl:signer_dev_ddl@postgres:5432/vks_signer?sslmode=disable' up
runtime=()
# The worker alone initializes custody. Keep it running while the API opens it.
for process in signer api; do
  container=$(docker run -d --platform "$platform" --network "$network" \
    --mount "type=volume,src=$custody,dst=/data,volume-nocopy" \
    -e HEALTH_PORT=8002 -e SIGNER_API_ADDRESS=0.0.0.0:8080 -e SIGNER_DATA_DIR=/data \
    -e API_DATABASE_URL='postgres://signer_dev_api:signer_dev_api@postgres:5432/vks_signer?sslmode=disable&default_query_exec_mode=exec' \
    -e SIGNER_DATABASE_URL='postgres://signer_dev_worker:signer_dev_worker@postgres:5432/vks_signer?sslmode=disable&default_query_exec_mode=exec' \
    -e API_AUTH_ALLOWED_ORIGINS=http://localhost:8080 \
    --entrypoint "/app/$process" "$image")
  containers+=("$container")
  runtime=("$container" "${runtime[@]}")
  ready=false
  for _ in {1..60}; do
    if docker exec "$container" /app/health; then ready=true; break; fi
    [ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ] || break
    sleep 1
  done
  [ "$ready" = true ] || { echo "$process failed readiness" >&2; exit 1; }
done
# Stop API before worker, after both have demonstrated readiness.
for container in "${runtime[@]}"; do
  docker stop -t 30 "$container" >/dev/null
  [ "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0 ]
done
# Check legal files and migrations in the actual runtime artifact without a shell.
inspection=$(docker create --platform "$platform" "$image")
containers+=("$inspection")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; cleanup' EXIT
docker cp "$inspection:/usr/share/licenses/vks-signer" "$tmp/licenses"
docker cp "$inspection:/app/db/migrations" "$tmp/migrations"
test -s "$tmp/licenses/vks-signer/LICENSE"
test -s "$tmp/licenses/native/cb-mpc-go/LICENSE"
test -s "$tmp/licenses/native/cb-mpc/LICENSE.md"
test -n "$(find "$tmp/migrations" -name '*.up.sql' -print -quit)"
docker image inspect "$image" --format '{{json .Config.Labels}}'
printf 'Qualified %s on %s; execution host: %s\n' "$image" "$platform" "$(uname -sm)"
