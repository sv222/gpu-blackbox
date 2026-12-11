#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

crate="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
expected="${1:-$crate}"
status=0

check() {
  local label="$1" actual="$2"
  if [ "$actual" != "$expected" ]; then
    echo "$label is '$actual', expected '$expected'" >&2
    status=1
  fi
}

check "Cargo.toml version" "$crate"
check "crates/mock-nvml/Cargo.toml version" "$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/mock-nvml/Cargo.toml | head -n 1)"
check "Cargo.lock gpu-blackbox" "$(awk '/^name = "gpu-blackbox"$/ {getline; gsub(/version = |"/, ""); print; exit}' Cargo.lock)"
check "Chart.yaml appVersion" "$(sed -n 's/^appVersion: "\(.*\)"$/\1/p' deploy/helm/gpu-blackbox/Chart.yaml)"
check "daemonset.yaml image tag" "$(sed -n 's#^ *image: "ghcr.io/[^:]*:\(.*\)"$#\1#p' deploy/kubernetes/daemonset.yaml | head -n 1)"
check "docs/integrations.md image tag" "$(sed -n 's#^FROM ghcr.io/[^:]*:\(.*\)$#\1#p' docs/integrations.md | head -n 1)"
check "README.md version line" "$(sed -n 's/^Version \([^ ]*\)\. Linux only\..*$/\1/p' README.md)"

if ! grep -q "^## \[${expected}\]" CHANGELOG.md; then
  echo "CHANGELOG.md has no '## [${expected}]' entry" >&2
  status=1
fi

exit "$status"
