#!/usr/bin/env bash
# Verify generated source and output-only changes without touching the checkout.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/source"
cd "$root"
# Include current untracked inputs, and exclude tracked files intentionally removed.
while IFS= read -r -d '' path; do
  if [ -f "$path" ] || [ -L "$path" ]; then printf '%s\0' "$path"; fi
done < <(git ls-files --cached --others --exclude-standard -z) > "$work/paths"
tar --null -T "$work/paths" -cf - | tar -xf - -C "$work/source"
cd "$work/source"
git init -q
# Wire type checking needs the already-verified native install, not another build.
if [ -d "$root/build/.work" ]; then ln -s "$root/build/.work" build/.work; fi
git add --all
mise run generate
git diff --exit-code
if [ -n "$(git ls-files --others --exclude-standard)" ]; then
  echo 'Generation introduced untracked outputs' >&2
  git ls-files --others --exclude-standard >&2
  exit 1
fi
