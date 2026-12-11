#!/usr/bin/env bash
set -euo pipefail

bin="${1:?usage: bench.sh <gpu-blackbox binary> [seconds per case] [process counts, comma separated]}"
duration="${2:-60}"
counts="${3:-0,2000,5000}"
period_ms="${PERIOD_MS:-5000}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
base="$root/tests/fixtures/scenarios/_shared/roots/basic"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tck="$(getconf CLK_TCK)"

echo "host: $(nproc) vCPU, kernel $(uname -r), binary $("$bin" --version), period_ms=$period_ms, $duration s per case"

IFS=',' read -r -a list <<<"$counts"
for extra in "${list[@]}"; do
  dir="$work/p$extra"
  mkdir -p "$dir/root"
  cp -a "$base/." "$dir/root/"
  mkdir -p "$dir/root/proc/sys/kernel/random" "$dir/root/etc" "$dir/root/dev"
  echo 6f1c2a9e-0000-4000-8000-000000000001 >"$dir/root/proc/sys/kernel/random/boot_id"
  mkfifo "$dir/root/dev/kmsg"
  i=1000
  while [ "$i" -lt $((1000 + extra)) ]; do
    cp -a "$dir/root/proc/200" "$dir/root/proc/$i"
    i=$((i + 1))
  done
  printf 'period_ms = %s\nnvml_lib = "/nonexistent.so"\n' "$period_ms" >"$dir/config.toml"
  exec 3<>"$dir/root/dev/kmsg"
  "$bin" run --root "$dir/root" --state-dir "$dir/state" --config "$dir/config.toml" --fixture-fs >"$dir/out.log" 2>"$dir/err.log" &
  pid=$!
  sleep 3
  start="$(awk '{print $14 + $15}' "/proc/$pid/stat")"
  began="$(date +%s%N)"
  sleep "$duration"
  end="$(awk '{print $14 + $15}' "/proc/$pid/stat")"
  finished="$(date +%s%N)"
  rss="$(awk '/VmRSS/ {print $2}' "/proc/$pid/status")"
  hwm="$(awk '/VmHWM/ {print $2}' "/proc/$pid/status")"
  kill -TERM "$pid"
  wait "$pid" || true
  exec 3>&-
  awk -v s="$start" -v e="$end" -v b="$began" -v f="$finished" -v t="$tck" -v n="$extra" -v rss="$rss" -v hwm="$hwm" \
    'BEGIN { secs = (f - b) / 1e9; printf "extra processes %d: cpu %.2f%% of one core, VmRSS %d kB, VmHWM %d kB\n", n, (e - s) / t / secs * 100, rss, hwm }'
done
