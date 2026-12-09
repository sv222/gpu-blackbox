# GPU incident 6f1c2a9e-2001

## Summary

- What: NVIDIA Xid 79 (GPU has fallen off the bus) on GPU 0000:3b:00.0 (NVIDIA H100 80GB HBM3)
- Status: closed
- Opened: 2025-12-08 08:00:12 UTC
- Closed: 2025-12-08 08:00:25 UTC (after 13 s)
- Node: gpu-node-01, kernel 6.8.0-45-generic, boot 6f1c2a9e-0000-4000-8000-000000000001
- GPU: 0000:3b:00.0 (NVIDIA H100 80GB HBM3)
- NVIDIA driver: 550.54.15
- gpu-blackbox: replay
- Triggers: 1, followup events: 0
- Quarantine: gpu:0000:3b:00.0 (nvidia_xid:79, until boot)

## Who held the GPU

| GPU | PID | Command | Pod UID | Container | VRAM | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| 0000:3b:00.0 | 4100 | python | 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d | 0123456789ab | - | correlation | - |

Command lines:

- pid 4100: `/home/<redacted>/venv/bin/python`

## What the fault means and the next action

### Xid 79: GPU has fallen off the bus

- Seen 1 time on 0000:3b:00.0.
- Meaning: The driver can no longer reach the GPU over PCI Express. Often a failed PCIe link, sometimes failing GPU hardware.
- Likely cause: hardware
- Next action: Drain the node and reboot it. Check the PCIe link and the system event log. If it repeats, contact your hardware vendor.
- Source: NVIDIA Xid catalog, https://docs.nvidia.com/deploy/xid-errors/

## Timeline

- 2025-12-08 08:00:00 UTC: First ring sample (3 samples before the fault)
- 2025-12-08 08:00:12 UTC: Incident opened
- 2025-12-08 08:00:12 UTC: Trigger: NVIDIA Xid 79 on 0000:3b:00.0 (seen by kmsg, nvml)
- 2025-12-08 08:00:25 UTC: Last ring sample (3 samples after the fault)
- 2025-12-08 08:00:25 UTC: Incident closed

## Data quality

- No data quality problems were recorded.
- Redaction applied: home_path x7

## For the vendor ticket

Files to attach:

- incident.json
- environment.json
- kmsg-tail.txt
- ring.jsonl

Steps:

1. Attach the files above from the bundle directory. The bundle is already redacted, but read it before you send it.
2. Say which GPU model, driver version and kernel the node runs. The summary above has them.
3. Say what the node did after the fault: reset, reboot, drain, or nothing.
4. NVIDIA: run `nvidia-bug-report.sh` as root on the node and attach the archive. Run it before a reset or reboot if you can.
