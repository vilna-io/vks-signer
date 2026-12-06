#!/usr/bin/env bash
# Acquire, build, or verify the immutable public native input and install.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/versions.env"
unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
mode=build
source_root=""
prefix_override=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) mode=check; shift ;;
    --acquire) mode=acquire; shift ;;
    --source-root) source_root="${2:?source root is required}"; shift 2 ;;
    --prefix) prefix_override="${2:?prefix is required}"; shift 2 ;;
    *) echo 'Usage: cbmpc.sh [--check|--acquire] [--source-root PATH] [--prefix PATH]' >&2; exit 2 ;;
  esac
done
case "$(uname -s)/$(uname -m)" in
  Linux/aarch64|Linux/arm64) target=Linux-arm64; recipe=linux ;;
  Linux/x86_64) target=Linux-amd64; recipe=linux ;;
  Darwin/arm64) target=Darwin-arm64; recipe=macos-m1 ;;
  Darwin/x86_64) target=Darwin-amd64; recipe=macos ;;
  *) echo 'Unsupported native platform' >&2; exit 1 ;;
esac
prefix="${prefix_override:-$here/../$CBMPC_PREFIX/$target}"
export CBMPC_OPENSSL_ROOT="$here/../$CBMPC_OPENSSL_ROOT/$target"
[ "$CBMPC_ENABLE_VALIDATION" = ON ] && [ "$CBMPC_BUILD_TESTS" = OFF ] || {
  echo 'Native build requires validation ON and tests OFF' >&2; exit 1;
}
[[ "$CBMPC_GO_COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo 'A qualified native owner commit is required' >&2; exit 1; }
if [ "$mode" = check ]; then
  [ -f "$prefix/.vks-source" ] || { echo 'Run mise run cbmpc first' >&2; exit 1; }
  installed_root="$(cat "$prefix/.vks-source")"
  [ -z "$source_root" ] || [ "$source_root" = "$installed_root" ] || exit 1
  source_root="$installed_root"
elif [ -z "$source_root" ]; then
  source_root="${CBMPC_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/vks-signer/cbmpc}/$target/$CBMPC_GO_COMMIT"
  if [ ! -d "$source_root/.git" ]; then
    [ "$mode" = acquire ] || { echo 'Run mise run cbmpc to acquire and build the native library' >&2; exit 1; }
    git clone "$CBMPC_GO_REPO" "$source_root"
    git -C "$source_root" checkout --detach "$CBMPC_GO_COMMIT"
    git -C "$source_root" submodule update --init --recursive
  fi
fi
source_root="$(cd "$source_root" && pwd)"
[ "$(git -C "$source_root" rev-parse HEAD)" = "$CBMPC_GO_COMMIT" ] || { echo 'Wrapper revision differs' >&2; exit 1; }
# Only the bounded BN patch may modify the native gitlink worktree.
[ -z "$(git -C "$source_root" status --porcelain --untracked-files=all --ignore-submodules=all)" ] || { echo 'Wrapper source modified' >&2; exit 1; }
[ "$(awk '/^module / {print $2}' "$source_root/go.mod")" = "$CBMPC_GO_MODULE" ] || exit 1
[ "$(git -C "$source_root/cb-mpc" rev-parse HEAD)" = "$CBMPC_COMMIT" ] || exit 1
patch="$source_root/scripts/openssl/bn-openssl-$OPENSSL_VERSION.patch"
if [ -n "$(git -C "$source_root/cb-mpc" status --porcelain --untracked-files=all)" ]; then
  index="$(mktemp)"
  trap 'rm -f "$index"' EXIT
  rm "$index"
  GIT_INDEX_FILE="$index" git -C "$source_root/cb-mpc" read-tree HEAD
  GIT_INDEX_FILE="$index" git -C "$source_root/cb-mpc" apply --cached "$patch"
  expected_tree="$(GIT_INDEX_FILE="$index" git -C "$source_root/cb-mpc" write-tree)"
  git -C "$source_root/cb-mpc" diff --exit-code "$expected_tree" -- .
  [ -z "$(git -C "$source_root/cb-mpc" ls-files --others --exclude-standard)" ] || exit 1
  rm "$index"
  trap - EXIT
fi
script="$source_root/scripts/openssl/build-static-openssl-$recipe.sh"
grep -qF "$OPENSSL_VERSION" "$script"
grep -qF "$OPENSSL_SHA256" "$script"
[ "$mode" != acquire ] || exit 0
awk -v module="$CBMPC_GO_MODULE" -v fork="${CBMPC_GO_REPO#https://}" -v version="$CBMPC_GO_TAG" \
  '$1 == "replace" && $2 == module && $3 == "=>" && $4 == fork && $5 == version && NF == 5 {found=1} END {exit !found}' "$here/../go.mod" || {
  echo 'Native remote replacement differs from qualified build pins' >&2; exit 1;
}
identity() {
  cat "$here/versions.env" "$here/cbmpc.sh"
  git -C "$source_root" rev-parse HEAD
  git -C "$source_root/cb-mpc" diff HEAD
  cmake --version
  command -v "${CC:-cc}" "${CXX:-c++}"
  "${CC:-cc}" --version
  "${CXX:-c++}" --version
}
artifacts() (
  cd "$prefix"
  find include lib -type f -print0 | sort -z | xargs -0 shasum -a 256
  find "$CBMPC_OPENSSL_ROOT" -type f -print0 | sort -z | xargs -0 shasum -a 256
)
if [ "$mode" = check ]; then
  [ "$(identity | shasum -a 256)" = "$(cat "$prefix/.vks-input")" ] || { echo 'Native inputs changed; rebuild explicitly' >&2; exit 1; }
  artifacts | diff -u "$prefix/.vks-artifacts" -
  exit 0
fi
# Never bless a preexisting archive based on file existence alone.
# The owning recipe verifies its source tarball before rebuilding OpenSSL.
bash "$script"
bash "$source_root/scripts/prepare_native.sh"
cmake --fresh -S "$source_root/cb-mpc" -B "$source_root/cb-mpc/build/$CBMPC_BUILD_TYPE" \
  -DCMAKE_BUILD_TYPE="$CBMPC_BUILD_TYPE" -DENABLE_VALIDATION:BOOL=ON -DBUILD_TESTS:BOOL=OFF \
  -DCBMPC_OPENSSL_ROOT="$CBMPC_OPENSSL_ROOT" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$source_root/cb-mpc/build/$CBMPC_BUILD_TYPE" --parallel "${CBMPC_BUILD_JOBS:-2}"
install_root="$source_root/cb-mpc/build/install/public"
(cd "$source_root/cb-mpc"; bash scripts/install.sh --mode public --build-type "$CBMPC_BUILD_TYPE" --prefix "$install_root")
[ -f "$install_root/lib/libcbmpc.a" ]
[ -f "$install_root/include/cbmpc/c_api/common.h" ]
# Assert the effective native CMake contract rather than trusting environment flags.
cache="$source_root/cb-mpc/build/$CBMPC_BUILD_TYPE/CMakeCache.txt"
grep -q '^ENABLE_VALIDATION:BOOL=ON$' "$cache"
grep -q '^BUILD_TESTS:BOOL=OFF$' "$cache"
commands="$source_root/cb-mpc/build/$CBMPC_BUILD_TYPE/compile_commands.json"
awk '/"command":/ {count++; if ($0 !~ /-DENABLE_VALIDATION([ ="]|$)/) bad=1} END {exit (count == 0 || bad)}' "$commands" || {
  echo 'Native compile commands do not consistently enable validation' >&2; exit 1;
}
mkdir -p "$prefix"
# Mirror only the public install; discard stale headers from earlier tuples.
mkdir -p "$prefix/include" "$prefix/lib"
rsync -a --delete "$install_root/include/" "$prefix/include/"
rsync -a --delete "$install_root/lib/" "$prefix/lib/"
printf '%s\n' "$source_root" > "$prefix/.vks-source"
identity | shasum -a 256 > "$prefix/.vks-input"
# Hash actual headers, archives and the linked OpenSSL input, not just a stamp.
artifacts > "$prefix/.vks-artifacts"
