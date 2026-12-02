#!/usr/bin/env bash
# Own the entire disposable server: provisioning must never touch a shared cluster.
set -euo pipefail
mode="${1:-all}"
case "$mode" in all|--schema-only|--generate-schema) ;; *) echo 'Unknown database check mode' >&2; exit 2 ;; esac
container="$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_USER=app -e POSTGRES_PASSWORD=app -e POSTGRES_DB=postgres postgres:18)"
trap 'docker rm -f "$container" >/dev/null' EXIT
ready=false
for attempt in {1..60}; do
  if docker exec "$container" pg_isready -U app >/dev/null 2>&1; then ready=true; break; fi
  sleep 1
done
[ "$ready" = true ] || { echo 'Disposable PostgreSQL did not become ready' >&2; exit 1; }
port="$(docker port "$container" 5432/tcp)"
port="${port##*:}"
export VKS_TEST_POSTGRES_ADMIN_URL="postgres://app:app@127.0.0.1:$port/postgres?sslmode=disable"
export VKS_SIGNER_POSTGRES_ADMIN_URL="$VKS_TEST_POSTGRES_ADMIN_URL"
export POSTGRES_MIGRATE_URL="$VKS_TEST_POSTGRES_ADMIN_URL"
export VKS_TEST_REQUIRE_POSTGRES=1
export VKS_SIGNER_SCHEMA_DISPOSABLE=1
case "$mode" in
  --generate-schema) mise run schema:dbml ;;
  --schema-only) mise run schema:check ;;
  all)
    mise run schema:check
    mise run test
    mise run test:race
    ;;
esac
