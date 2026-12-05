#!/usr/bin/env bash
set -euo pipefail

bin="${1:?usage: check-needed.sh <binary>}"
needed="$(readelf -d "$bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
status=0
for lib in $needed; do
  case "$lib" in
    libc.so.6 | libm.so.6 | libdl.so.2 | libpthread.so.0 | libgcc_s.so.1 | ld-linux*) ;;
    *)
      echo "unexpected NEEDED entry: $lib" >&2
      status=1
      ;;
  esac
done
printf '%s\n' "$needed"
exit "$status"
