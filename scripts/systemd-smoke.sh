#!/usr/bin/env bash
set -euo pipefail

BIN="${1:?usage: systemd-smoke.sh <gpu-blackbox binary>}"
UNIT_SRC="$(dirname "$0")/../deploy/systemd/gpu-blackbox.service"
NAME=gbb-smoke
TEXTFILE=/var/lib/node_exporter/textfile_collector
CONF=/etc/gbb-smoke.toml

cleanup() {
  sudo systemctl stop "$NAME" >/dev/null 2>&1 || true
  sudo systemctl reset-failed "$NAME" >/dev/null 2>&1 || true
  sudo rm -f "/run/systemd/system/$NAME.service" "$CONF" "$TEXTFILE/gpu_blackbox.prom"
  sudo systemctl daemon-reload
  sudo rmdir "$TEXTFILE" /var/lib/node_exporter 2>/dev/null || true
}
trap cleanup EXIT

sudo mkdir -p "$TEXTFILE"
printf 'metrics_textfile = "%s/gpu_blackbox.prom"\n' "$TEXTFILE" | sudo tee "$CONF" >/dev/null

sed -e "s#/usr/local/bin/gpu-blackbox run#$BIN run --config $CONF#" \
    -e "s#StateDirectory=gpu-blackbox#StateDirectory=$NAME#" \
    -e "s#/var/lib/gpu-blackbox#/var/lib/$NAME#" \
    "$UNIT_SRC" | sudo tee "/run/systemd/system/$NAME.service" >/dev/null
sudo systemctl daemon-reload
sudo systemctl start "$NAME"
sleep 12

if ! sudo systemctl is-active "$NAME" >/dev/null; then
  sudo journalctl -u "$NAME" --no-pager -n 15 || true
  sudo systemctl status "$NAME" --no-pager || true
  exit 1
fi
test -s "$TEXTFILE/gpu_blackbox.prom"
grep -q '^gpu_blackbox_incident_open 0$' "$TEXTFILE/gpu_blackbox.prom"
grep -q '^gpu_blackbox_source_up{source="kmsg"} 1$' "$TEXTFILE/gpu_blackbox.prom"
test -d "/var/lib/$NAME"
echo "systemd unit smoke ok"
