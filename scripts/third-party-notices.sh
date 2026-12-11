#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

echo "# Third-party notices"
echo
echo "gpu-blackbox is built with these crates. Each one is under the license shown. The license texts are in the source of each crate on crates.io."
echo
cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu |
  jq -r '
    . as $m
    | [.packages[] | select(.source != null)]
    | sort_by(.name, .version)
    | .[]
    | "- \(.name) \(.version): \(.license // "see crate") - \(.repository // "https://crates.io/crates/\(.name)")"
  '
