#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: changelog-section.sh <version>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
base="${version%%-*}"

section() {
  awk -v v="$1" '
    $0 ~ "^## \\[" v "\\]" { found = 1; next }
    found && /^## \[/ { exit }
    found { print }
  ' "$root/CHANGELOG.md"
}

notes="$(section "$version")"
if [ -z "$notes" ]; then
  notes="$(section "$base")"
fi
if [ -z "$notes" ]; then
  echo "CHANGELOG.md has no entry for $version" >&2
  exit 1
fi
printf '%s\n' "$notes"
