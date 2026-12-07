# gpu-blackbox

A flight recorder for GPUs. It is a small Linux daemon. It keeps a ring of recent node snapshots in memory. When the kernel reports a GPU fault, it writes an evidence bundle to disk.

Version 0.0.1. Linux only. Vendors: NVIDIA, AMD, Intel (kernel log triggers).

## Why

A GPU fault leaves one kernel line and no culprit. The usual fix is a reboot or a power cycle, and that destroys the state. gpu-blackbox records the state before the fault and saves it when the fault happens. The bundle is what you attach to a vendor ticket or a postmortem.

What it records:

- Which processes hold GPU handles, and which container and pod they belong to.
- NVIDIA state from `/proc/driver/nvidia` and NVML (if the library is present).
- AMD state: DRM fdinfo and RAS counters.
- The raw kernel lines around the fault.

It never asks a faulted GPU for data after the fault. See [Limits](#limits).

## Install

1. Download the release tarball for your CPU (`x86_64` or `aarch64`) and the `SHA256SUMS` file from the releases page.
2. Check the checksum: `sha256sum -c SHA256SUMS --ignore-missing`.
3. Unpack it and copy `gpu-blackbox` to a directory on `PATH`, for example `/usr/local/bin`.

The binary is dynamically linked against glibc only. It is built for a glibc 2.28 baseline (RHEL 8 era). It needs Linux kernel 4.18 or newer, with cgroup v1, hybrid or v2. NVML is loaded at run time with `dlopen` if the library is found. If it is not found, the daemon works with kernel log sources only.

Run it as root. Reading `/dev/kmsg` and other processes' file descriptors needs `CAP_SYSLOG` and `CAP_SYS_PTRACE`. There is no systemd unit or container image in 0.0.1.

## First run: doctor

Run `doctor` before anything else. It checks each data source on this node and says what to fix.

```
sudo gpu-blackbox doctor
```

It prints a table with the columns `NAME`, `OK`, `DETAIL` and `FIX`. The checks are:

| Check | What it tests |
|---|---|
| `kmsg` | The kernel log device can be opened and read. |
| `proc_fd` | `/proc/1/fd` can be listed (root or `CAP_SYS_PTRACE`). |
| `nvml` | The NVML library loads. Shows the device count. |
| `drm` | At least one `/sys/class/drm/card*` entry exists. |
| `amdgpu_ras` | AMD RAS `*_err_count` files exist. |
| `devcoredump` | `/sys/class/devcoredump` exists. |
| `pmsg` | The pstore pmsg device exists and can be opened for append. |
| `state_dir` | The state directory is writable, or can be created. |

The exit code is 0 if `kmsg` works, and 1 if not. Other failed checks are normal on nodes without that hardware. For example, `amdgpu_ras` fails on an NVIDIA node.

## Run

```
sudo gpu-blackbox run [--root DIR] [--state-dir DIR] [--config FILE]
```

`run` starts the daemon. It reads the kernel log and samples the node every `period_ms` (5 s by default). On SIGTERM it writes any open incident and exits.

- `--root DIR`: read all paths under `DIR` instead of `/`. Used for tests and fixtures.
- `--state-dir DIR`: where bundles go. Default `/var/lib/gpu-blackbox`.
- `--config FILE`: config file. Default `/etc/gpu-blackbox/config.toml`. A missing default file is not an error. A missing file given with `--config` is an error.

Other commands:

- `gpu-blackbox snapshot [--root DIR] [--config FILE]` prints one ring entry as JSON.
- `gpu-blackbox schema` prints the JSON Schema of `incident.json`.
- `gpu-blackbox doctor [--root DIR] [--config FILE] [--state-dir DIR]` as above.

### Config

The config file is TOML. Every key is optional. An unknown key is an error. Main keys and defaults:

| Key | Default | Meaning |
|---|---|---|
| `period_ms` | 5000 | Sampling period. Must be above 0. |
| `ring_seconds` | 120 | How much history the ring keeps. |
| `quiet_seconds` | 10 | An incident closes after this long with no new trigger. |
| `max_incident_seconds` | 60 | An incident closes at most this long after it opened. |
| `chronic_seconds` | 3600 | Same GPU and same fault kind within this time becomes a followup, not a new bundle. |
| `max_followups` | 1000 | Followup lines kept per incident. |
| `max_new_incidents_per_hour` | 10 | Extra triggers go to `suppressed.jsonl`. |
| `max_backfill_incidents` | 5 | Bundles from old kernel lines at startup. |
| `kmsg_tail_records` | 2000 | Kernel records kept in `kmsg-tail.txt`. |
| `max_bundle_bytes` | 67108864 | Size cap per bundle. Attachments are cut first. |
| `max_incidents` | 50 | Oldest closed incidents are removed first. |
| `max_total_bytes` | 1073741824 | Total cap for all bundles. |
| `max_devcd_bytes` | 16777216 | Cap for one devcoredump attachment. |
| `read_cap_bytes` | 65536 | Cap for each file read. |
| `cmdline_policy` | `"argv0"` | `argv0`, `full` or `none`. See [Privacy](#privacy). |
| `redact_home` | true | Replace `/home/<user>` with `/home/<redacted>`. |
| `redact_extra` | `[]` | Extra regexes to redact. |
| `nvml_lib` | none | Path to `libnvidia-ml.so` if it is not on the default search path. |
| `kmsg_path` | `/dev/kmsg` | Kernel log device or file. |
| `pmsg_path` | `/dev/pmsg0` | pstore pmsg device. |

Time values in seconds (`ring_seconds`, `quiet_seconds`, `max_incident_seconds`, `chronic_seconds`) must not exceed 31536000. The Xid trigger set and quarantine scope can be changed under `[policy]` (`trigger_xids`, `xid_quarantine`).

## What a bundle contains

Each incident gets a directory under the state dir:

```
/var/lib/gpu-blackbox/
  kmsg-cursor.json
  suppressed.jsonl
  incidents/
    <incident_id>/
      incident.json
      ring.jsonl
      kmsg-tail.txt
      environment.json
      followups.jsonl
      attachments/
        devcd-<n>.bin
```

- `incident.json`: the summary (schema v1, see below). It is written last, so a reader that sees `status: closed` sees complete files.
- `ring.jsonl`: one ring entry per line, marked `pre` (before the fault) or `post` (after).
- `kmsg-tail.txt`: the last raw kernel records, with continuation lines.
- `environment.json`: kernel version, boot id, driver versions, GPU list, daemon version and config hash.
- `followups.jsonl`: later triggers for the same chronic fault (only if there are any).
- `attachments/`: devcoredump data (only if there is any).

`incident_id` is the first 8 hex digits of the boot id, a dash, and the kernel log sequence number of the first trigger. For example `3f9a1c2e-4821`.

The bundle is written when the incident opens, and rewritten when it closes. An incident left open by a crash is marked `interrupted` at the next start.

An excerpt of `incident.json` for one Xid 79 (shortened):

<!-- excerpt: replace with golden scenario 1 in T20b -->
```json
{
  "schema_version": 1,
  "incident_id": "3f9a1c2e-4821",
  "status": "closed",
  "pinned": true,
  "related_to": null,
  "followup_count": 0,
  "suppressed_before": 0,
  "quarantine": [
    { "target": "gpu:0000:3b:00.0", "reason": "nvidia_xid 79", "until": "boot" }
  ],
  "opened_at": { "mono_us": 812345678, "wall_ms": 1765200000000 },
  "closed_at": { "mono_us": 824350000, "wall_ms": 1765200012000 },
  "node": { "hostname": "gpu01", "boot_id": "3f9a1c2e-0000-4000-8000-000000000000", "kernel": "5.14.0" },
  "triggers": [
    {
      "kind": { "kind": "nvidia_xid", "code": 79, "pid": 4127, "name": "python3" },
      "code": 79,
      "gpu_bdf": "0000:3b:00.0",
      "source": ["kmsg"],
      "kmsg_seq": 4821,
      "kmsg_ts_usec": 812340000,
      "received_at": { "mono_us": 812345678, "wall_ms": 1765200000000 },
      "event_time_us": 812340000,
      "backfilled": false,
      "raw": ["NVRM: Xid (PCI:0000:3b:00): 79, pid=4127, name=python3, GPU has fallen off the bus."]
    }
  ],
  "windows": {
    "pre_count": 24,
    "post_count": 2,
    "period_ms": 5000,
    "first_at": { "mono_us": 692345678, "wall_ms": 1765199880000 },
    "last_at": { "mono_us": 822345678, "wall_ms": 1765200010000 }
  },
  "attribution": {
    "candidates": [
      {
        "pid": 4127,
        "comm": "python3",
        "cmdline": ["/usr/bin/python3"],
        "container_id": "9d1c0e5b7a64",
        "pod_uid": "0f6b2c1a_3d4e_4a5b_9c8d_7e6f5a4b3c2d",
        "gpu_bdf": "0000:3b:00.0",
        "vram_bytes": null,
        "engines": null,
        "confidence": "line_pid",
        "via_mps": false,
        "first_seen": { "mono_us": 692345678, "wall_ms": 1765199880000 },
        "last_seen": { "mono_us": 807345678, "wall_ms": 1765199995000 },
        "exited_before_trigger": false
      }
    ],
    "unattributed": []
  },
  "collection": {
    "sources": [{ "name": "nvml", "state": "unavailable", "detail": "library not found" }],
    "warnings": [],
    "errors": [],
    "redacted": [],
    "truncated": []
  },
  "files": [
    { "name": "ring.jsonl", "bytes": 48213 },
    { "name": "kmsg-tail.txt", "bytes": 15320 },
    { "name": "environment.json", "bytes": 912 }
  ]
}
```

The full field list is in [`docs/schema-v1.md`](docs/schema-v1.md). The machine-readable schema is [`docs/schema/incident-v1.json`](docs/schema/incident-v1.json).

## Triggers

A trigger opens an incident. The main source is the kernel log. Other sources add to it. Details and sources per code are in [`docs/triggers.md`](docs/triggers.md).

### NVIDIA

| Source | Event | Notes |
|---|---|---|
| kmsg | `NVRM: Xid` lines with a trigger code | Default codes: 13, 31, 43, 45, 48, 61, 62, 63, 64, 74, 79, 92, 94, 95, 119, 120, 154. Other codes go only to `kmsg-tail.txt`. |
| NVML | `XidCriticalError`, `DoubleBitEccError` events | Needs the NVML library. If kmsg shows the same GPU and code within `quiet_seconds`, it is one trigger with two sources. |
| kmsg | PCIe AER, fatal | Quarantine until reboot. |

Quarantine scope per Xid (set in `[policy.xid_quarantine]`):

- `boot` (GPU is not probed until reboot): 79, 119, 120, 154.
- `incident` (not probed until the incident closes): 48, 62, 63, 64, 74, 92, 94, 95.
- `none` (application-level faults, GPU is usually fine): 13, 31, 43, 45, 61.

### AMD

| Source | Event | Quarantine |
|---|---|---|
| kmsg | `amdgpu` ring timeout, GPU reset begin | until recovery |
| kmsg | `amdgpu` uncorrectable hardware errors in a RAS block | incident |
| sysfs | A rise of a `ue` counter in `/sys/class/drm/card*/device/ras/*_err_count` | incident |
| kmsg | PCIe AER, fatal | until reboot |

A ring timeout with `pid 0` means "no attribution". It is not process 0. Correctable RAS lines are not triggers. A rise of a `ce` counter goes only into the ring.

### Intel

| Source | Event | Quarantine |
|---|---|---|
| kmsg | `i915` GPU HANG, `xe` job timeout or GT reset | until recovery |
| kmsg | PCIe AER, fatal | until reboot |

### All vendors

- Devcoredump: a new entry in `/sys/class/devcoredump` from a GPU is a trigger. A dump from another kind of device is ignored, with a `devcoredump_ignored` warning. The data is read once, capped by `max_devcd_bytes`, and saved as an attachment. It is read even when the GPU is quarantined until recovery or until the incident closes, because the dump sits in a kernel buffer. It is not read when the GPU is quarantined until reboot.
- PCIe AER non-fatal and corrected lines are not triggers.

### Incidents

- One incident is open at a time. More triggers join it. It closes after `quiet_seconds` of quiet, or after `max_incident_seconds`.
- The first incident of each boot is pinned. Rotation does not delete the pinned incidents of the newest 4 boots. Older pinned incidents can be removed.
- One incident keeps at most 1000 triggers. More are counted in `collection.triggers_dropped`.
- A long fault on one GPU (same GPU, same kind, within `chronic_seconds`) does not make new bundles. It adds lines to `followups.jsonl` of the earlier incident.
- At most `max_new_incidents_per_hour` bundles per node.
- At startup the daemon reads old kernel lines (backfill). A fault during boot or during a restart is often the most important one. These triggers are marked `backfilled: true`. The ring is empty then, so such a bundle has no pre-fault data.

## Limits

Read this before you trust a bundle.

- Correlation is not causation. The bundle lists processes that held a GPU handle. It does not say which one caused the fault, and it gives no root-cause verdict.
- `confidence` tells how a candidate was chosen. `line_pid`: the kernel line names the pid, and the process is in the ring. `correlation`: the process held a handle to that GPU in the last entries before the fault. `deduced`: the faulted GPU is unknown, and the process held a handle to some GPU.
- Clients behind an NVIDIA MPS server are not resolved. The candidate seen through the server has `via_mps: true`. The real client process is not named. A process that holds only `/dev/nvidiactl` and `/dev/nvidia-uvm` has `gpu_bdf: null`.
- pmsg survives a warm reboot only. It does not survive a power cycle. Most x86 servers have no ramoops region configured, so `doctor` will show `pmsg` as failed there.
- Silent hangs are not detected. If the kernel prints no line and no counter changes, there is no trigger.
- A stuck driver thread can delay process exit. A thread in an uninterruptible kernel wait cannot be killed. The daemon leaves it behind, quarantines the target, and starts a new actor. At most 4 threads are left behind at one time. A thread that returns later gives its place back. An actor panic restarts the actor up to 3 times. If a left-behind thread blocks process teardown, the daemon does not hide that.
- NVML is not restarted after a stall. The bundle shows an `nvml_stalled` warning, and the daemon goes on in kernel-log mode.
- The `snapshot` command has no stall guard. It can hang on a wedged driver. Use the daemon (`run`) on nodes you suspect. Its output is redacted with the same rules as bundles.
- `doctor` always probes the host for the `state_dir` and `nvml` checks, even with `--root`.
- The GPU is not queried after a fault. A quarantined GPU shows `skipped: quarantined` for driver data. After a trigger, the bundle only has what the ring already held.
- The time of a kernel record is kernel time since boot. It is not converted to wall time. Both are stored.
- Masking of secrets in `cmdline` has gaps. See [Privacy](#privacy).
- An override in `[policy] xid_quarantine` only works for a code that is also in `trigger_xids`.

## Privacy

- `environ` is never read.
- `cmdline` default is `argv0`: only the program path is stored. With `full`, the value of a flag is masked when the flag name contains token, secret, password, passwd, key or credential (`--token X`, `--api-key=X`). The same holds for `KEY=VALUE` pairs and `--env=KEY=VALUE`. URL passwords (`https://user:pass@host`) and `Authorization` or `X-` secret header values are masked too. The rules also run inside a `sh -c` string. With `none`, no command line is stored.
- Paths under `/home/<user>` and `/root` become `/home/<redacted>` unless `redact_home` is false.
- `gpu-blackbox snapshot` redacts its output with the same rules as bundles.
- `collection.redacted[]` in `incident.json` lists each rule that was applied and how many times.
- A bundle still holds host names, process names and raw kernel lines. Check it before you share it.

Limits of secret masking under the `full` policy:

- The default `argv0` policy keeps only `argv[0]`, so it has none of the gaps below. Use `full` only when you need the arguments.
- Short flags with a secret are not masked: `mysql -pSECRET`, `curl -u user:pass`.
- Secrets inside JSON values are not masked.
- A name without token, secret, password, passwd, key or credential is not masked. Examples: `AUTH`, `COOKIE`, `PAT`.
- A bare positional token is not masked, for example `tool login abc123`.
- Unbalanced quotes can stop a rule from matching.
- An unquoted secret header inside a `sh -c` string masks the rest of that command, because the end of the header cannot be known.
- Masking is wide on purpose. A harmless argument such as `--max-tokens 100` is masked too. A leaked secret is worse than a masked number.
- Add your own patterns in `redact_extra`.

## Schema stability

`incident.json` has `schema_version: 1`. Changes inside v1 are additive only: new optional fields and new enum values. No field is removed, renamed or changed in meaning. Readers must ignore unknown fields. A breaking change needs `schema_version: 2` and a new schema file. CI checks that `gpu-blackbox schema` matches the committed `docs/schema/incident-v1.json`.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
