#!/usr/bin/env bash
# Exercise the real verifier with disposable copies of installed artifacts.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$here/versions.env"
arch="$(uname -m | sed -e s/aarch64/arm64/ -e s/x86_64/amd64/)"
prefix="$here/../$CBMPC_PREFIX/$(uname -s)-$arch"
sample="$(mktemp -d)"
trap 'rm -rf "$sample"' EXIT
cp -R "$prefix/." "$sample/"
bash "$here/cbmpc.sh" --check --prefix "$sample"
header="$sample/include/cbmpc/c_api/common.h"
cp "$header" "$sample/header.original"
printf '\n/* stale consumer header */\n' >> "$header"
if bash "$here/cbmpc.sh" --check --prefix "$sample"; then
  echo 'Modified public header was incorrectly accepted' >&2; exit 1
fi
cp "$sample/header.original" "$header"
printf 'corrupt archive\n' > "$sample/lib/libcbmpc.a"
if bash "$here/cbmpc.sh" --check --prefix "$sample"; then
  echo 'Modified archive was incorrectly accepted' >&2; exit 1
fi
cp "$prefix/lib/libcbmpc.a" "$sample/lib/libcbmpc.a"
printf 'stale input stamp\n' > "$sample/.vks-input"
if bash "$here/cbmpc.sh" --check --prefix "$sample"; then
  echo 'Stale source/toolchain stamp was incorrectly accepted' >&2; exit 1
fi
echo 'Native verifier rejects changed headers, archives and stale inputs'
