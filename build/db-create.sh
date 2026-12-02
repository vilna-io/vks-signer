#!/usr/bin/env bash
# Creates the single repository-managed persistent signer developer database.
# Development-only credentials are provisioned separately from schema grants.
set -euo pipefail

persistent_databases=(vks_signer)

if [ "${1:-}" = "--list-persistent-databases" ]; then
  if [ "$#" -ne 1 ]; then
    echo "usage: $0 [--list-persistent-databases]" >&2
    exit 1
  fi
  printf '%s\n' "${persistent_databases[@]}"
  exit 0
fi

if [ "$#" -ne 0 ]; then
  echo "usage: $0 [--list-persistent-databases]" >&2
  exit 1
fi

admin_url="${VKS_SIGNER_POSTGRES_ADMIN_URL:-postgres://app:app@127.0.0.1:5432/postgres?sslmode=disable}"
psql "$admin_url" -X -v ON_ERROR_STOP=1 -f build/development-logins.sql
exists="$(
  psql "$admin_url" -v ON_ERROR_STOP=1 -Atc \
    "SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'vks_signer'"
)"

if [ "$exists" != "1" ]; then
  psql "$admin_url" -v ON_ERROR_STOP=1 -c "CREATE DATABASE vks_signer OWNER signer_dev_ddl"
fi

target_url="$(node build/postgres-url.mjs "$admin_url" vks_signer)"
if [ "$(psql "$target_url" -X -v ON_ERROR_STOP=1 -Atc 'SELECT current_database()')" != vks_signer ]; then
  echo 'db:create: refusing unexpected target database' >&2
  exit 1
fi
psql "$target_url" -X -v ON_ERROR_STOP=1 -f build/provision-postgres.sql
