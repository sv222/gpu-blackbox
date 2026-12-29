# Write a postmortem from a bundle

`gpu-blackbox report` reads one incident bundle and writes a postmortem. It reads `incident.json` and, if it exists, `environment.json`. It reads nothing else and it changes nothing. It works on any machine, also on a laptop with a bundle copied from a node.

```
gpu-blackbox report <BUNDLE_DIR> [--format md|json] [--out FILE]
```

- `BUNDLE_DIR`: one directory under `<state-dir>/incidents/`, for example `/var/lib/gpu-blackbox/incidents/6f1c2a9e-2001`.
- `--format md`: Markdown. This is the default.
- `--format json`: the same facts as JSON, for scripts.
- `--out FILE`: write to a file (mode 0600) instead of stdout.

The command exits with 0 on success. It exits with 2 if `incident.json` is missing, is not valid, or has a `schema_version` newer than the tool knows.

## Sections

1. Summary: what happened, when, on which GPU, the status, the node, the driver and the quarantine.
2. Who held the GPU: the candidates table with pid, command, pod UID, container, VRAM and confidence. A Slurm job column shows up when the bundle has Slurm fields. Allowlisted environment values are listed if the bundle has them.
3. What the fault means and the next action: one entry for each kind of trigger in the bundle (see the table below).
4. Timeline: ring window, opened, triggers, followups and closed.
5. Data quality: missing `environment.json`, warnings, sources that are not ok, errors, cut files, dropped triggers and redaction counts.
6. For the vendor ticket: the files to attach and the extra data to collect for NVIDIA, AMD, Intel or PCIe faults.

A bundle without `environment.json` still works. The report then says that the GPU model and driver version are unknown. A bundle with fields that this version does not know is read as usual, unknown fields are skipped.

## Sample output

This is the report for the `xid79-single` golden bundle, shortened.

```
# GPU incident 6f1c2a9e-2001

## Summary

- What: NVIDIA Xid 79 (GPU has fallen off the bus) on GPU 0000:3b:00.0 (NVIDIA H100 80GB HBM3)
- Status: closed
- Opened: 2025-12-08 08:00:12 UTC
- Closed: 2025-12-08 08:00:25 UTC (after 13 s)
- Node: gpu-node-01, kernel 6.8.0-45-generic, boot 6f1c2a9e-0000-4000-8000-000000000001
- NVIDIA driver: 550.54.15
- Quarantine: gpu:0000:3b:00.0 (nvidia_xid:79, until boot)

## Who held the GPU

The daemon's own process is never listed, although the NVML library keeps the GPU device files open. A separate `gpu-blackbox` command (for example `snapshot` while the daemon runs) does not list the running daemon either. A process is skipped only when its name is `gpu-blackbox`, it is in the same PID namespace as the scanning process, and its executable is the same file (same device and inode, not only the same path). A process in another PID namespace is always listed, for example a container process that copies the name and the path. A daemon whose binary was replaced on disk by an upgrade (the link shows `(deleted)`) is still skipped when it also has the same root directory as the scanning process (same device and inode of `/proc/<pid>/root`), the old path is the path of the scanning binary and its command line is `gpu-blackbox run`. The sandbox of the shipped systemd unit has its own mount namespace but the root directory of the host, so `sudo gpu-blackbox snapshot` on the host still skips it. A container has its own root directory and stays listed. When a root directory cannot be read, the process is listed. A daemon whose binary was moved aside, or reached through a versioned link that now points to a new version, is listed until it restarts. A renamed binary is listed.

| GPU | PID | Command | Pod UID | Container | VRAM | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| 0000:3b:00.0 | 4100 | python | 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d | 0123456789ab | - | correlation | - |

## What the fault means and the next action

### Xid 79: GPU has fallen off the bus

- Seen 1 time on 0000:3b:00.0.
- Meaning: The driver can no longer reach the GPU over PCI Express. Often a failed PCIe link, sometimes failing GPU hardware.
- Likely cause: hardware
- Next action: Drain the node and reboot it. Check the PCIe link and the system event log. If it repeats, contact your hardware vendor.
- Source: NVIDIA Xid catalog, https://docs.nvidia.com/deploy/xid-errors/
```

The full files are in `tests/golden-report/`.

## Fault knowledge table

The table is in `src/report/faults.rs`. The texts are short summaries written from NVIDIA's public Xid catalog, https://docs.nvidia.com/deploy/xid-errors/. A test makes sure that every default trigger Xid has a row. A code that is not in the table is reported as unknown, with a link to the catalog. The report never guesses.

| Xid | Meaning | Likely cause |
|---|---|---|
| 13 | Graphics engine exception | application |
| 31 | GPU memory page fault | application |
| 43 | GPU stopped processing | application |
| 45 | Preemptive channel removal | application |
| 48 | Double-bit ECC error | hardware |
| 61 | Internal microcontroller breakpoint or warning | unknown |
| 62 | Internal microcontroller halt | hardware |
| 63 | Memory row remapping event | hardware |
| 64 | Memory row remapping failure | hardware |
| 68 | NVDEC0 exception | application |
| 69 | Graphics engine class error | application |
| 74 | NVLink error | interconnect |
| 79 | GPU has fallen off the bus | hardware |
| 92 | High single-bit ECC error rate | hardware |
| 94 | Contained memory error | hardware |
| 95 | Uncontained memory error | hardware |
| 119 | GSP RPC timeout | driver |
| 120 | GSP error | driver |
| 140 | Unrecovered ECC error escape | hardware |
| 154 | GPU recovery action changed | see the Xid that came first |

Other trigger kinds have one general row each: NVML double-bit ECC error, AMD ring timeout, AMD GPU reset, AMD RAS, Intel GPU hang, PCIe AER, and device core dump.

## JSON format

`--format json` has the same sections as keys: `summary`, `holders`, `faults`, `timeline`, `data_quality` and `vendor_ticket`. Times are UTC text. Optional Slurm fields (`slurm_job_id`, `slurm_step`) and `env` appear on a holder only when the bundle has them.

## Check for a fault from node-problem-detector

```
gpu-blackbox npd-check [--state-dir DIR] [--since SECONDS]
```

The command reads only the state directory. It prints one line of at most 80 bytes and exits with:

- 0: no problem. The line is `GPU ok`.
- 1: problem. The line is `GPU fault: <kind> <code> on <bdf> pod <pod_uid8> job <slurm_job> bundle <incident_id>`. Parts that the bundle does not have are left out. If the line would be longer than 80 bytes, the pod and then the job are dropped.
- 2: unknown. The state directory cannot be read.

A problem is one of these:

- An incident opened less than `--since` seconds ago. The default is 900.
- An active quarantine: an incident of the current boot whose quarantine is `boot` or `until_recovery`, or `incident` while the incident is open. The boot is the one in `/proc/sys/kernel/random/boot_id`. If that file cannot be read, the boot of the newest incident is used.

When there are several problems, the line describes the newest incident. Bundles that cannot be parsed are skipped.
