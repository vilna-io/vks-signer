#!/bin/sh
# Copy only upstream legal files, preserving relative paths and exact contents.
# A tree without a license is an error, not an invitation to invent one.
set -eu
destination=$1
name=$2
source=$3
mkdir -p "$destination/$name"
(
  cd "$source"
  find . -type f \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'patents*' -o -iname 'authors*' \) -exec cp --parents --target-directory="$destination/$name/" -- '{}' +
  [ -n "$(find . -type f \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' \) -print -quit)" ] || {
    echo "Missing license for $name" >&2
    exit 1
  }
)
