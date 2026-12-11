#!/usr/bin/env bash
set -euo pipefail

bin="${1:?usage: package.sh <binary> <arch> <outdir>}"
arch="${2:?usage: package.sh <binary> <arch> <outdir>}"
outdir="${3:?usage: package.sh <binary> <arch> <outdir>}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
name="gpu-blackbox-${arch}-unknown-linux-gnu"

mkdir -p "$outdir"
outdir="$(cd "$outdir" && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

dest="$stage/$name"
mkdir -p "$dest/examples"
install -m 0755 "$bin" "$dest/gpu-blackbox"
for f in LICENSE-APACHE LICENSE-MIT NOTICE README.md CHANGELOG.md; do
  install -m 0644 "$root/$f" "$dest/$f"
done
bash "$root/scripts/third-party-notices.sh" >"$dest/THIRD-PARTY-NOTICES.md"
chmod 0644 "$dest/THIRD-PARTY-NOTICES.md"
install -m 0644 "$root/examples/README.md" "$dest/examples/README.md"
cp -R "$root/tests/fixtures/scenarios" "$dest/examples/scenarios"

tar --sort=name --owner=0 --group=0 --numeric-owner -C "$stage" -czf "$outdir/$name.tar.gz" "$name"
echo "$outdir/$name.tar.gz"
