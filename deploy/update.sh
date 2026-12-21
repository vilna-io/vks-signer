#!/bin/sh
# Update this node to a signed release. Run it from the deployment directory, the
# one that holds compose.yaml and .env. `update.sh --help` describes the steps.
set -eu

signer_repo=ghcr.io/vilna-io/vks-signer
ui_repo=ghcr.io/vilna-io/vks-signer-app
signer_identity=https://github.com/vilna-io/vks-signer/.github/workflows/release.yml@refs/heads/main
ui_identity=https://github.com/vilna-io/vks-signer-app/.github/workflows/release.yml@refs/heads/main
issuer=https://token.actions.githubusercontent.com
version_label=org.opencontainers.image.version

usage() {
  cat <<'EOF'
Usage: ./update.sh --signer vX.Y.Z[-pre] [--ui vA.B.C[-pre]] [--backup-dir DIR] [--yes]
                   [--allow-downgrade]

Updates this node to a signed release. Run it from the directory that holds
compose.yaml and .env. Requires docker with the compose and buildx plugins,
cosign 3 or later, and sudo unless run as root (the data directory belongs to
UID 65532).

  --signer vX.Y.Z      signer release to run, as tagged on ghcr.io/vilna-io/vks-signer
  --ui vA.B.C          also pin the self-hosted UI to this ghcr.io/vilna-io/vks-signer-app release
  --backup-dir DIR     write the backup into DIR (created; must be empty if it exists)
                       instead of a new private temporary directory
  --yes                do not ask for confirmation
  --allow-downgrade    accept a release lower than the running one; for recovery only,
                       since an older release may not open a database a newer one upgraded

Steps:
  1. Reads the running release from the version label of the image .env names in
     SIGNER_IMAGE (SIGNER_UI_IMAGE for --ui). When the label is missing or is not
     a release tag, for example on an image built from source, the running release
     is reported as unknown and the update goes ahead after the confirmation.
  2. For each requested release: refuses one lower than the running release,
     resolves the tag to its image index digest, verifies that digest's signature
     with cosign against the identity of the project's release workflow, and
     requires the verified image's version label to equal the requested tag.
     Nothing on the node is stopped or changed before every check passes.
  3. Prints the verified digests and asks for confirmation.
  4. Stops api and signer and backs up the database, data directory, deployment
     files, migration table and image list, as docs/postgres.md describes.
  5. Pins SIGNER_IMAGE (and SIGNER_UI_IMAGE) to repository@digest in .env. The
     previous .env stays in the backup.
  6. Pulls the images and starts the node with `docker compose up -d --wait`.
If a step after 4 fails, the script stops and prints how to return to the
previous images.

Profiles: the script starts the Compose profiles named in COMPOSE_PROFILES in
.env, for example COMPOSE_PROFILES=https or COMPOSE_PROFILES=https,ui. If you
pass --profile to docker compose by hand, set COMPOSE_PROFILES in .env instead.

The script reads nothing from the Hub. Deployment files (compose.yaml and the
rest) are not changed; when a release changes them, apply that change yourself.
EOF
}

die() {
  printf 'update.sh: %s\n' "$*" >&2
  exit 1
}

is_release() {
  case "$1" in *[!0-9A-Za-z.-]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
}

# The release without its v and pre-release: v0.3.0-rc.1 -> 0.3.0.
release_core() {
  core=${1#v}
  printf '%s' "${core%%-*}"
}

# Succeeds when release core $1 is numerically lower than release core $2.
lower_than() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) {
      if (x[i] + 0 < y[i] + 0) exit 0
      if (x[i] + 0 > y[i] + 0) exit 1
    }
    exit 1
  }'
}

# The last KEY=value line of .env, without surrounding quotes.
env_value() {
  sed -n "s/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}$1=//p" .env | tail -n 1 |
    tr -d '\r' | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

image_version() {
  docker image inspect "$1" --format "{{index .Config.Labels \"$version_label\"}}" 2>/dev/null
}

# resolve NAME REPOSITORY IDENTITY TAG CURRENT_IMAGE sets $resolved to
# REPOSITORY@DIGEST once the digest's signature and version label check out.
resolve() {
  name=$1 repo=$2 identity=$3 tag=$4 current=$5
  running=$(image_version "$current") || running=
  if is_release "$running"; then
    printf '%s: running %s, requested %s\n' "$name" "$running" "$tag"
    if lower_than "$(release_core "$tag")" "$(release_core "$running")" && [ "$allow_downgrade" != 1 ]; then
      die "$name release $tag is lower than the running release $running; refusing to downgrade (--allow-downgrade is for recovery only)"
    fi
  else
    printf '%s: running release unknown (%s has no release label), requested %s\n' "$name" "$current" "$tag"
  fi

  digest=$(docker buildx imagetools inspect "$repo:$tag" --format '{{.Manifest.Digest}}') ||
    die "cannot resolve $repo:$tag"
  printf '%s\n' "$digest" | grep -Eqx 'sha256:[0-9a-f]{64}' || die "$repo:$tag resolved to an unexpected digest: $digest"

  cosign verify "$repo@$digest" --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null ||
    die "the signature of $repo@$digest ($tag) does not verify; nothing was changed"

  docker pull --quiet "$repo@$digest" >/dev/null || die "cannot pull $repo@$digest"
  labelled=$(image_version "$repo@$digest") || die "cannot read the version label of $repo@$digest"
  [ "$labelled" = "$tag" ] ||
    die "$repo:$tag points at an image labelled '$labelled', not $tag; nothing was changed"

  resolved="$repo@$digest"
}

signer_tag='' ui_tag='' backup_dir='' yes=0 allow_downgrade=0
while [ $# -gt 0 ]; do
  case "$1" in
    --signer) [ $# -ge 2 ] || die "--signer needs a release"; signer_tag=$2; shift 2 ;;
    --ui) [ $# -ge 2 ] || die "--ui needs a release"; ui_tag=$2; shift 2 ;;
    --backup-dir) [ $# -ge 2 ] || die "--backup-dir needs a directory"; backup_dir=$2; shift 2 ;;
    --yes) yes=1; shift ;;
    --allow-downgrade) allow_downgrade=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

# 1. Preconditions. Everything the script writes is for the operator alone.
umask 077
[ -n "$signer_tag" ] || die "name the signer release: --signer vX.Y.Z (see --help)"
is_release "$signer_tag" || die "--signer takes a release tag such as v1.2.3 or v1.2.3-rc.1, not '$signer_tag'"
[ -z "$ui_tag" ] || is_release "$ui_tag" || die "--ui takes a release tag such as v1.2.3, not '$ui_tag'"
[ -f compose.yaml ] || die "no compose.yaml here; run the script from the deployment directory"
[ -f .env ] || die "no .env here; run the script from the deployment directory"
if [ -n "$backup_dir" ] && [ -e "$backup_dir" ]; then
  [ -d "$backup_dir" ] && [ -z "$(ls -A "$backup_dir")" ] || die "--backup-dir $backup_dir exists and is not an empty directory"
fi
command -v docker >/dev/null 2>&1 || die "docker is not installed"
command -v cosign >/dev/null 2>&1 || die "cosign is not installed; see https://docs.sigstore.dev/cosign/system_config/installation/"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
docker buildx version >/dev/null 2>&1 || die "the docker buildx plugin is not installed"

current_signer=$(env_value SIGNER_IMAGE)
current_signer=${current_signer:-$signer_repo:latest}
current_ui=$(env_value SIGNER_UI_IMAGE)
current_ui=${current_ui:-$ui_repo:latest}
data_path=$(env_value SIGNER_DATA_PATH)
data_path=${data_path:-./data}
profiles=$(env_value COMPOSE_PROFILES)
profile_args=
for profile in $(printf '%s' "$profiles" | tr ',' ' '); do
  case "$profile" in *[!0-9A-Za-z_.-]*) die "COMPOSE_PROFILES in .env names an invalid profile: $profile" ;; esac
  profile_args="$profile_args --profile $profile"
done

# 2. Resolve and verify every requested image before touching the node.
resolve signer "$signer_repo" "$signer_identity" "$signer_tag" "$current_signer"
new_signer=$resolved
new_ui=
if [ -n "$ui_tag" ]; then
  resolve ui "$ui_repo" "$ui_identity" "$ui_tag" "$current_ui"
  new_ui=$resolved
fi

# 3. Confirm.
printf '\nVerified signed images:\n  SIGNER_IMAGE=%s\n' "$new_signer"
[ -z "$new_ui" ] || printf '  SIGNER_UI_IMAGE=%s\n' "$new_ui"
printf 'Compose profiles: %s\n' "${profiles:-none}"
case ",$profiles," in
  *,ui,*) [ -n "$new_ui" ] || printf 'The UI keeps its current image %s; pin a signed one with --ui.\n' "$current_ui" ;;
  *) [ -z "$new_ui" ] || printf 'The ui profile is not in COMPOSE_PROFILES: the UI image is pinned but not started.\n' ;;
esac
if [ "$yes" != 1 ]; then
  printf 'Stop the node, back it up and switch to these images? [y/N] '
  answer=
  read -r answer || true
  case "$answer" in
    y | Y | yes | YES) ;;
    *) die "cancelled; nothing was changed" ;;
  esac
fi

stopped=0 env_written=0 backup='' tmp_env=''
on_exit() {
  [ -z "$tmp_env" ] || rm -f "$tmp_env"
  [ "$1" -ne 0 ] && [ "$stopped" = 1 ] || return 0
  {
    printf '\nThe update did not finish and the node is stopped.\n'
    if [ "$env_written" = 1 ]; then
      printf 'Return to the previous images and start the node:\n  cp %s/.env .env\n' "$backup"
    else
      printf '.env is unchanged. Start the node on its previous images:\n'
    fi
    printf '  docker compose%s up -d --wait\n' "$profile_args"
    [ -z "$backup" ] || printf 'Whatever was backed up is in %s.\n' "$backup"
  } >&2
}
trap 'on_exit $?' EXIT
trap 'exit 130' HUP INT TERM

# 4. Stop the writers and back up, as docs/postgres.md describes.
stopped=1
docker compose stop api signer
if [ -n "$backup_dir" ]; then
  mkdir -p "$backup_dir"
  backup=$backup_dir
else
  backup=$(mktemp -d)
fi
docker compose exec -T postgres pg_dump -U postgres -d vks_signer --format=custom >"$backup/database.dump"
if [ "$(id -u)" = 0 ]; then
  cp -a "$data_path" "$backup/data"
else
  sudo cp -a "$data_path" "$backup/data"
fi
cp -p compose.yaml postgres-init.sql Caddyfile .env "$backup/"
docker compose exec -T postgres psql -U postgres -d vks_signer -c 'TABLE schema_migrations;' >"$backup/migrations.txt"
docker compose images --format json >"$backup/images.json"
printf 'Backup written to %s\n' "$backup"

# 5. Pin the verified digests.
tmp_env=$(mktemp ./.env.update.XXXXXX)
awk -v signer="$new_signer" -v ui="$new_ui" '
  /^[ \t]*(export[ \t]+)?SIGNER_IMAGE=/ { if (!seen_signer) print "SIGNER_IMAGE=" signer; seen_signer = 1; next }
  ui != "" && /^[ \t]*(export[ \t]+)?SIGNER_UI_IMAGE=/ { if (!seen_ui) print "SIGNER_UI_IMAGE=" ui; seen_ui = 1; next }
  { print }
  END {
    if (!seen_signer) print "SIGNER_IMAGE=" signer
    if (ui != "" && !seen_ui) print "SIGNER_UI_IMAGE=" ui
  }
' .env >"$tmp_env"
mv "$tmp_env" .env
tmp_env=
env_written=1

# 6. Pull and start. Only the services whose images were verified are pulled.
services="migrate signer api"
[ -z "$new_ui" ] || services="$services ui"
# shellcheck disable=SC2086 # the profile arguments and service names are split on purpose
docker compose $profile_args pull $services
# shellcheck disable=SC2086
docker compose $profile_args up -d --wait
stopped=0

printf '\nThe node runs %s' "$signer_tag"
[ -z "$ui_tag" ] || printf ' with UI %s' "$ui_tag"
printf '.\nThe backup in %s holds database passwords and key material: encrypt it and\nmove it to protected storage, then delete this copy. Never attach it to a support request.\n' "$backup"
