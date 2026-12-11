#!/usr/bin/env bash
set -euo pipefail

BIN="${1:?usage: hardened-pod-smoke.sh <gpu-blackbox binary> [container image]}"
IMAGE="${2:-debian:13}"
STATE="$(mktemp -d)"

cleanup() {
  docker rm -f gbb-smoke gbb-smoke-sleeper >/dev/null 2>&1 || true
  docker run --rm -v "$STATE":/s alpine:3.20 find /s -mindepth 1 -delete >/dev/null 2>&1 || true
  rmdir "$STATE" 2>/dev/null || true
}
trap cleanup EXIT

docker run --rm -v "$STATE":/s alpine:3.20 sh -c 'chown 0:0 /s && chmod 0755 /s'
docker run -d --rm --name gbb-smoke-sleeper alpine:3.20 sleep 120 >/dev/null

unprivileged=(
  --pid=host
  --read-only
  --cap-drop ALL
  --cap-add SYSLOG
  --cap-add SYS_PTRACE
  --cap-add DAC_READ_SEARCH
  --security-opt no-new-privileges
  --device /dev/kmsg:/dev/kmsg:r
  -v /sys:/sys:ro
  -v "$STATE":/var/lib/gpu-blackbox
  -v "$BIN":/usr/local/bin/gpu-blackbox:ro
)

for apparmor in default unconfined; do
  extra=()
  if [ "$apparmor" = unconfined ]; then
    extra=(--security-opt apparmor=unconfined)
  fi
  echo "== doctor, unprivileged profile, apparmor=$apparmor"
  docker run --rm "${unprivileged[@]}" "${extra[@]}" "$IMAGE" \
    gpu-blackbox doctor --state-dir /var/lib/gpu-blackbox
done

echo "== daemon, unprivileged profile"
docker run -d --name gbb-smoke "${unprivileged[@]}" --security-opt apparmor=unconfined "$IMAGE" \
  gpu-blackbox run --state-dir /var/lib/gpu-blackbox >/dev/null
sleep 8
docker logs gbb-smoke 2>&1 | tail -5
test "$(docker inspect -f '{{.State.Running}}' gbb-smoke)" = true
echo "daemon still running"
