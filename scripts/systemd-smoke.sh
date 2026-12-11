#!/usr/bin/env bash
set -euo pipefail

BIN="${1:?usage: systemd-smoke.sh <gpu-blackbox binary>}"
UNIT_SRC="$(dirname "$0")/../deploy/systemd/gpu-blackbox.service"
NAME=gbb-smoke
TEXTFILE=/var/lib/node_exporter/textfile_collector
CONF=/etc/gbb-smoke.toml
EXPORTER=gbbsmoke-ne
DROPIN_DIR="/run/systemd/system/$NAME.service.d"

cleanup() {
  sudo systemctl stop "$NAME" >/dev/null 2>&1 || true
  sudo systemctl reset-failed "$NAME" >/dev/null 2>&1 || true
  sudo rm -rf "/run/systemd/system/$NAME.service" "$DROPIN_DIR" "$CONF" "$TEXTFILE/gpu_blackbox.prom"
  sudo systemctl daemon-reload
  sudo rmdir "$TEXTFILE" /var/lib/node_exporter 2>/dev/null || true
  sudo userdel "$EXPORTER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

sudo mkdir -p "$TEXTFILE"
printf 'metrics_textfile = "%s/gpu_blackbox.prom"\n' "$TEXTFILE" | sudo tee "$CONF" >/dev/null
sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$EXPORTER"

sed -e "s#/usr/local/bin/gpu-blackbox run#$BIN run --config $CONF#" \
    -e "s#StateDirectory=gpu-blackbox#StateDirectory=$NAME#" \
    -e "s#/var/lib/gpu-blackbox#/var/lib/$NAME#" \
    "$UNIT_SRC" | sudo tee "/run/systemd/system/$NAME.service" >/dev/null

restart_unit() {
  sudo systemctl stop "$NAME" >/dev/null 2>&1 || true
  sudo rm -f "$TEXTFILE/gpu_blackbox.prom"
  sudo systemctl daemon-reload
  sudo systemctl start "$NAME"
  sleep 12
  if ! sudo systemctl is-active "$NAME" >/dev/null; then
    sudo journalctl -u "$NAME" --no-pager -n 15 || true
    sudo systemctl status "$NAME" --no-pager || true
    exit 1
  fi
}

echo "== textfile directory owned by root"
sudo chown root:root "$TEXTFILE"
sudo chmod 0755 "$TEXTFILE"
restart_unit
test -s "$TEXTFILE/gpu_blackbox.prom"
grep -q '^gpu_blackbox_incident_open 0$' "$TEXTFILE/gpu_blackbox.prom"
grep -q '^gpu_blackbox_source_up{source="kmsg"} 1$' "$TEXTFILE/gpu_blackbox.prom"
test -d "/var/lib/$NAME"

echo "== textfile directory owned by the exporter user, mode 0755, no CAP_DAC_OVERRIDE"
sudo chown "$EXPORTER":"$EXPORTER" "$TEXTFILE"
restart_unit
if sudo test -s "$TEXTFILE/gpu_blackbox.prom"; then
  echo "the daemon wrote into a directory it has no right to write to"
  exit 1
fi

echo "== same directory with the documented drop-in"
sudo mkdir -p "$DROPIN_DIR"
printf '[Service]\nCapabilityBoundingSet=CAP_SYSLOG CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE\n' \
  | sudo tee "$DROPIN_DIR/override.conf" >/dev/null
restart_unit
sudo test -s "$TEXTFILE/gpu_blackbox.prom"
grep -q '^gpu_blackbox_incident_open 0$' <(sudo cat "$TEXTFILE/gpu_blackbox.prom")

echo "systemd unit smoke ok"
