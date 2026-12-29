# gpu-blackbox: GPU flight recorder

GPU flight recorder for Linux nodes: saves who held the GPU, and the node state before, when it faults.

> There is no release yet. The downloads and the container image work from version 0.1.0. Until then, [build from source](#build-from-source).

![Terminal recording: gpu-blackbox replays an Xid 79 fault and names the process and container that held the GPU](docs/demo.gif)

Install on Linux x86_64 (other CPUs and Kubernetes: see [Install](#install)):

```
curl -fsSL https://github.com/sv222/gpu-blackbox/releases/latest/download/gpu-blackbox-x86_64-unknown-linux-gnu.tar.gz | tar -xz && sudo install gpu-blackbox-x86_64-unknown-linux-gnu/gpu-blackbox /usr/local/bin/
```

Then try it with no GPU and no root ([details](#try-it-without-a-gpu)):

```
cd gpu-blackbox-x86_64-unknown-linux-gnu && gpu-blackbox replay examples/scenarios/xid79-single --out /tmp/gbb-demo
```

Version 0.1.0. Linux only. Bugs: [GitHub Issues](https://github.com/sv222/gpu-blackbox/issues). Questions: [GitHub Discussions](https://github.com/sv222/gpu-blackbox/discussions). To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md).

## Before and after

After an NVIDIA Xid 79, the node has one kernel log line and no culprit:

```
NVRM: Xid (PCI:0000:3b:00): 79, GPU has fallen off the bus.
```

With gpu-blackbox running, `gpu-blackbox report <bundle>` also tells you this (shortened):

```
- What: NVIDIA Xid 79 (GPU has fallen off the bus) on GPU 0000:3b:00.0 (NVIDIA H100 80GB HBM3)
- Quarantine: gpu:0000:3b:00.0 (nvidia_xid:79, until boot)

| GPU | PID | Command | Pod UID | Container | VRAM | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| 0000:3b:00.0 | 4100 | python | 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d | 0123456789ab | - | correlation | - |

- Next action: Drain the node and reboot it. Check the PCIe link and the system event log. If it repeats, contact your hardware vendor.
```

The bundle also has the node state before and after the fault, the raw kernel lines and a checklist for the vendor ticket. See [Write a postmortem](#write-a-postmortem) and [What a bundle contains](#what-a-bundle-contains).

## The problem

- A GPU fault leaves one kernel line and no culprit.
- The fix is a reboot or a power cycle. That destroys the state.
- You cannot say which job or pod was on the GPU.
- The vendor ticket has no evidence.

gpu-blackbox is a small Rust daemon for NVIDIA, AMD and Intel GPUs. It keeps a ring of recent node snapshots in memory. When the kernel reports a GPU fault, it writes an evidence bundle to disk.

## Features

- Ring of recent snapshots and an evidence bundle written at the fault: [What a bundle contains](#what-a-bundle-contains)
- Attribution to process, container, pod and Slurm job. Optional training rank with `env_allowlist`: [Slurm and training jobs](#slurm-and-training-jobs)
- NVIDIA, AMD and Intel in one tool: [Triggers](#triggers)
- Stops querying a quarantined GPU, so it does not make a hang worse: [Limits](#limits)
- `report` writes a postmortem with the fault meaning, the next action and a vendor ticket checklist: [Write a postmortem](#write-a-postmortem)
- `replay` demo with no GPU and no root: [Try it without a GPU](#try-it-without-a-gpu)
- Prometheus metrics through the node-exporter textfile collector: [Metrics and alerts](#prometheus)
- `on_incident` hook for Slack, S3 or draining a node: [Run a command on each incident](#run-a-command-on-each-incident)
- `history` groups faults by GPU UUID across boots and says `replace`, `watch` or `ok`: [Find GPUs that keep failing](#find-gpus-that-keep-failing)
- `npd-check` for node-problem-detector, with a `GPUFault` node condition: [node-problem-detector](#node-problem-detector)
- Helm chart, DaemonSet, container image and systemd unit: [Install on Kubernetes](#install-on-kubernetes), [Run with systemd](#run-with-systemd)
- Private by default: no network calls, no listener, `environ` not read unless you opt in, secrets masked: [Data and privacy](#data-and-privacy)

## How it compares

Checked on 2026-12-11 from each project's own pages. "Not stated" means those pages do not say, not that the feature is missing. gpu-blackbox records. The tools below detect, measure or repair, so use them together.

| Tool | Triggers on | Keeps node state from before the fault | Names process, container, pod or Slurm job | Evidence package | Acts on the node | Source |
|---|---|---|---|---|---|---|
| gpu-blackbox | kernel log, NVML events, RAS counters | yes, in-memory ring | yes, with a confidence level | yes, local bundle and `report` | no | this page |
| NVIDIA DCGM | XID policy and health watch | partial: field watches and job stats | job-level stats with prolog and epilog hooks | no report; health codes and diagnostics | notifications | [DCGM feature overview](https://docs.nvidia.com/datacenter/dcgm/latest/user-guide/feature-overview.html) |
| dcgm-exporter | metrics only | time series in Prometheus | pod labels on metrics | no | no | [dcgm-exporter](https://github.com/NVIDIA/dcgm-exporter) |
| NVIDIA NVSentinel | DCGM, syslog, cloud events | not stated | node level | `nvidia-bug-report` collected after the drain (optional) | cordon, drain, reset, reboot | [NVSentinel](https://github.com/NVIDIA/NVSentinel), [log collection](https://docs.nvidia.com/nvsentinel/components/log-collection) |
| gpud | kernel log, NVML Xid, DCGM | not stated (local event store) | not stated | not stated | no | [gpud](https://github.com/leptonai/gpud) |
| node-problem-detector | log rules, custom plugins | no | no | no | no | [node-problem-detector](https://github.com/kubernetes/node-problem-detector) |
| NVIDIA GPU Operator (device plugin) | NVML Xid events | no | no | no | marks the GPU unhealthy | [GPU Operator troubleshooting](https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/25.3.2/troubleshooting.html) |
| AMD GPU Operator health checks | metrics thresholds | no | no | no | node condition, remediation | [AMD GPU Operator health](https://instinct.docs.amd.com/projects/gpu-operator/en/main/metrics/health.html) |
| Intel XPU Manager | manual `health` and `diag` | no | no | no | no | [xpu-smi health](https://intel.github.io/xpumanager/2.0/xpu-smi/health.html) |
| NVIDIA Attribution | log analysis of a failed workload | reads your logs | job and node | one diagnosis per workload | no | [Attribution](https://github.com/dsx-ai-factory/attribution) |

Where the others are better:

- NVSentinel drains, resets and reboots nodes. gpu-blackbox does not.
- node-problem-detector and NVSentinel give Kubernetes node conditions that other controllers act on.
- DCGM has active diagnostics, policy and NVIDIA support behind it. A gpu-blackbox bundle is not a vendor format.
- NVIDIA Attribution looks across nodes and ranks. gpu-blackbox is one node.

When not to use gpu-blackbox:

- You need automatic remediation: use NVSentinel or your own controller.
- You need fleet metrics and dashboards: use dcgm-exporter or the AMD and Intel exporters.
- You need to catch silent hangs where the kernel prints nothing: gpu-blackbox has no trigger for them.

Run a detector such as node-problem-detector, NVSentinel or gpud for detection and node actions, and run gpu-blackbox on the same node so the evidence is written before the node is rebooted. The bundle is closed after `max_incident_seconds` (default 60), so check that your remediation tool does not reboot before that.

## Try it without a GPU

You need a Linux machine. You do not need a GPU or root. The `replay` command runs the daemon logic on a sample scenario: kernel log lines and a fake `/proc` tree. It writes the bundle that the daemon would write.

The release tarball has 15 scenarios under `examples/scenarios/`. Run this from the unpacked directory:

```
gpu-blackbox replay examples/scenarios/xid79-single --out /tmp/gbb-demo
ls /tmp/gbb-demo/state/incidents/*/
jq '.attribution.candidates[0] | {pid, comm, container_id, pod_uid, confidence}' /tmp/gbb-demo/state/incidents/*/incident.json
```

`replay` prints nothing on success. It writes `<out>/state/incidents/<id>/` (the same layout as a real state dir) and `<out>/access.log`. A second run with the same `--out` replaces the earlier output. Without `jq`, open `incident.json` in an editor.

- [`examples/README.md`](examples/README.md) lists the scenarios and what each one shows.
- To see a bundle without any download, open the sample on GitHub: [`tests/golden/xid79-single/state/incidents/6f1c2a9e-2001/`](https://github.com/sv222/gpu-blackbox/tree/main/tests/golden/xid79-single/state/incidents/6f1c2a9e-2001/).

In a clone of this repository there is no `examples/scenarios/` folder. The scenarios live in `tests/fixtures/scenarios/`, and the tarball has a copy as `examples/scenarios/`. From a clone, run `gpu-blackbox replay tests/fixtures/scenarios/xid79-single --out /tmp/gbb-demo` (build it first with `cargo build --release --locked`, the binary is `target/release/gpu-blackbox`).

## Install

Release assets have the same names for every version. Use the file for your CPU: `x86_64` or `aarch64`.

The one-line install is at the top of this page. To check the download before you install:

```
base=https://github.com/sv222/gpu-blackbox/releases/latest/download
curl -fsSLO $base/gpu-blackbox-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO $base/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf gpu-blackbox-x86_64-unknown-linux-gnu.tar.gz
sudo install gpu-blackbox-x86_64-unknown-linux-gnu/gpu-blackbox /usr/local/bin/
```

For `aarch64`, use `gpu-blackbox-aarch64-unknown-linux-gnu` in each name. The tarball unpacks to one directory with `gpu-blackbox`, `LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE`, `THIRD-PARTY-NOTICES.md`, `README.md`, `CHANGELOG.md` and `examples/`.

### Build from source

You need Rust 1.100 or newer.

```
git clone https://github.com/sv222/gpu-blackbox
cd gpu-blackbox
cargo build --release --locked
```

The binary is `target/release/gpu-blackbox`.

### Install on Kubernetes

gpu-blackbox runs as a DaemonSet, one pod per GPU node. The pod needs `hostPID`. By default it is `privileged`, because a container cannot open the host `/dev/kmsg` otherwise. The chart also has an `unprivileged` profile (no privileged mode, three capabilities, read-only root file system, seccomp RuntimeDefault) for nodes with a device plugin for `/dev/kmsg`. Both profiles need a namespace labelled `pod-security.kubernetes.io/enforce=privileged`, because of `hostPID` and the hostPath volumes. [docs/kubernetes.md](docs/kubernetes.md) explains why each one is needed.

```
helm install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox --create-namespace
kubectl -n gpu-blackbox logs ds/gpu-blackbox
```

Without Helm, apply the plain manifest:

```
kubectl create namespace gpu-blackbox
kubectl apply -n gpu-blackbox -f deploy/kubernetes/daemonset.yaml
```

The image is `ghcr.io/sv222/gpu-blackbox:<version>`. On NVIDIA nodes the chart uses `runtimeClassName: nvidia`. Set `runtimeClassName=""` for AMD and Intel.

### Run with systemd

Copy `deploy/systemd/gpu-blackbox.service` to `/etc/systemd/system/`, then run `sudo systemctl enable --now gpu-blackbox`.

### Requirements

The binary is dynamically linked against glibc only. It is built for a glibc 2.28 baseline (RHEL 8 era). It needs Linux kernel 4.18 or newer, with cgroup v1, hybrid or v2. NVML is loaded at run time with `dlopen` if the library is found. If it is not found, the daemon works with kernel log sources only.

Run the daemon as root. Reading `/dev/kmsg` and other processes' file descriptors needs `CAP_SYSLOG` and `CAP_SYS_PTRACE`. A systemd unit, a container image and a Helm chart are in `deploy/`. `replay` needs no root.

CPU and memory: on a real node with the NVML library loaded, the daemon used about 30 to 31 MB of RSS and 0.9 percent of one core when idle. This was measured in two 10-minute runs on an old GeForce GTX 860M with driver 580.196.07, one GPU-holding process and the default `period_ms` of 5000. Without NVML, tests on fake `/proc` trees measured about 6 MB and 0.2 to 0.3 percent of one core. Memory grows with the number of processes that hold a GPU. The formula, measured numbers and the Helm memory limit are in [docs/performance.md](docs/performance.md). If something does not work, see [docs/troubleshooting.md](docs/troubleshooting.md).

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

### Stuck driver reads

A wedged GPU driver can block a read of `/proc/driver/nvidia` or an NVML call for ever. `doctor` runs each check on its own thread. `--timeout SECONDS` (default 30) is the total time for all checks. Each check gets the time that is left. When no time is left, the checks that have not started are not run.

A check that does not finish is shown as failed, with the detail `timed out (driver read stuck)` and the fix `check dmesg for GPU errors; the driver may need a reset`. The checks after it get the time that is left. A check that has no time left is shown as failed with the detail `not run: timeout reached`. A check that panics is shown as failed with the detail `check panicked`. If any check timed out or was not run, the exit code is 3, whatever `kmsg` says.

`snapshot` reads the node on a worker thread. If it does not finish within `--timeout` seconds, it prints `snapshot timed out after N s: a GPU driver read is stuck` to stderr and exits with code 3. Both commands leave the stuck thread behind. A thread in an uninterruptible kernel wait can delay the end of the process.

## Run

```
sudo gpu-blackbox run [--root DIR] [--state-dir DIR] [--config FILE]
```

`run` starts the daemon. It reads the kernel log and samples the node every `period_ms` (5 s by default). On SIGTERM it writes any open incident and exits.

- `--root DIR`: read all paths under `DIR` instead of `/`. Used for tests and fixtures.
- `--state-dir DIR`: where bundles go. Default `/var/lib/gpu-blackbox`.
- `--config FILE`: config file. Default `/etc/gpu-blackbox/config.toml`. A missing default file is not an error. A missing file given with `--config` is an error.

Other commands:

- `gpu-blackbox snapshot [--root DIR] [--config FILE] [--timeout SECONDS]` prints one ring entry as JSON. It stops after `--timeout` seconds (default 30) if a driver read is stuck.
- `gpu-blackbox history [--state-dir DIR] [--days N] [--format text|json]` shows which GPU keeps failing: [Find GPUs that keep failing](#find-gpus-that-keep-failing).
- `gpu-blackbox schema` prints the JSON Schema of `incident.json`.
- `gpu-blackbox doctor [--root DIR] [--config FILE] [--state-dir DIR] [--timeout SECONDS]` as above.

### Config

The config file is TOML. Every key is optional. An unknown key is an error. Main keys and defaults:

| Key | Default | Meaning |
|---|---|---|
| `period_ms` | 5000 | Sampling period. Must be above 0. |
| `ring_seconds` | 120 | How much history the ring keeps. |
| `quiet_seconds` | 10 | An incident closes after this long with no new trigger. |
| `max_incident_seconds` | 60 | An incident closes at most this long after it opened. |
| `chronic_seconds` | 3600 | Same GPU and same fault kind within this time becomes a followup, not a new bundle, except after a backfilled bundle (see Incidents). |
| `max_followups` | 1000 | Followup lines kept per incident. More are only counted. |
| `max_new_incidents_per_hour` | 10 | Budget for application and informational triggers, one budget per class. Hardware triggers have no budget. Extra triggers go to `suppressed.jsonl`. See [Xid classes](docs/xid-classes.md). |
| `max_backfill_incidents` | 5 | Bundles from old kernel lines at startup. |
| `kmsg_tail_records` | 2000 | Kernel records kept in `kmsg-tail.txt`. |
| `max_bundle_bytes` | 67108864 | Size cap per bundle. Attachments are cut first. |
| `max_incidents` | 50 | Oldest closed incidents are removed first. |
| `max_total_bytes` | 1073741824 | Total cap for all bundles. |
| `max_devcd_bytes` | 16777216 | Cap for one devcoredump attachment. |
| `read_cap_bytes` | 65536 | Cap for each file read. |
| `cmdline_policy` | `"argv0"` | `argv0`, `full` or `none`. See [Data and privacy](#data-and-privacy). |
| `redact_home` | true | Replace `/home/<user>` with `/home/<redacted>`. |
| `redact_extra` | `[]` | Extra regexes to redact. |
| `nvml_lib` | none | Path to `libnvidia-ml.so` if it is not on the default search path. |
| `telemetry` | true | Sample GPU state (temperature, power, throttle reasons, ECC counters, row remap, PCIe link, NVLink state) through NVML into the ring. See [GPU telemetry](#gpu-telemetry). |
| `telemetry_period_ms` | 5000 | Time between telemetry samples. |
| `kmsg_path` | `/dev/kmsg` | Kernel log device or file. |
| `pmsg_path` | `/dev/pmsg0` | pstore pmsg device. |
| `stall_factor` | 3 | An actor is stalled when its heartbeat is older than `stall_factor` times `period_ms`. |
| `stall_min_ms` | 5000 | Lower bound for the stall threshold. |
| `max_leaked_threads` | 4 | Stuck threads the daemon leaves behind at one time. |
| `env_allowlist` | `[]` | Environment variable names to record for processes that hold a GPU. Empty means `environ` is never read. See [Slurm and training jobs](#slurm-and-training-jobs). |
| `metrics_textfile` | none | Path of a Prometheus text file. Written every tick. Off when unset. See [Metrics and alerts](#metrics-and-alerts). |
| `on_incident` | `[]` | Command to run on each incident event: program then arguments, no shell. Empty means off. |
| `on_incident_timeout_seconds` | 30 | The command is killed after this long. From 1 to 3600. |

Time values in seconds (`ring_seconds`, `quiet_seconds`, `max_incident_seconds`, `chronic_seconds`) must not exceed 31536000. The Xid trigger set and quarantine scope can be changed under `[policy]`: `trigger_xids_extra` adds codes to the default set, `trigger_xids` replaces it, `application_xids` lists the codes of the application class, and `xid_quarantine` sets the scope. See [Xid classes](docs/xid-classes.md).

## Write a postmortem

`report` turns one bundle into a postmortem you can paste into a ticket:

```
gpu-blackbox report /var/lib/gpu-blackbox/incidents/6f1c2a9e-2001 > postmortem.md
```

```
## Summary

- What: NVIDIA Xid 79 (GPU has fallen off the bus) on GPU 0000:3b:00.0 (NVIDIA H100 80GB HBM3)
- Status: closed
- Node: gpu-node-01, kernel 6.8.0-45-generic

## Who held the GPU

| GPU | PID | Command | Pod UID | Container | VRAM | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| 0000:3b:00.0 | 4100 | python | 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d | 0123456789ab | - | correlation | - |

## What the fault means and the next action
- Next action: Drain the node and reboot it. Check the PCIe link and the system event log. If it repeats, contact your hardware vendor.
```

The report also has a timeline, data quality notes and a checklist for the vendor ticket. Use `--format json` for scripts and `--out FILE` to write a file. See [docs/report.md](docs/report.md).

## Slurm and training jobs

If a process runs in a Slurm cgroup, each candidate in `incident.json` has `slurm_job_id`, `slurm_step` and, on cgroup v1, `slurm_uid`. Both v1 (`/slurm/uid_<uid>/job_<id>/step_<step>`) and v2 (`/system.slice/slurmstepd.scope/job_<id>/step_<step>`) paths work. The step is `batch`, `extern`, `interactive` or a number.

To see which rank of a training job held the GPU, list the variables to record:

```toml
env_allowlist = ["RANK", "LOCAL_RANK", "WORLD_SIZE", "LOCAL_WORLD_SIZE", "GROUP_RANK", "TORCHELASTIC_RUN_ID", "SLURM_JOB_ID", "SLURM_PROCID", "SLURM_LOCALID", "CUDA_VISIBLE_DEVICES", "NCCL_DEBUG_FILE"]
```

The values are stored in `env` of each candidate. See [Data and privacy](#data-and-privacy).

## Find GPUs that keep failing

A bundle tells you about one fault. To decide if a card must go back to the vendor, you need the history of that one card across boots. `history` gives it:

```
sudo gpu-blackbox history [--state-dir DIR] [--days N] [--format text|json]
```

```
GPU                                       BDF           MODEL                  INCIDENTS  BOOTS  FIRST       LAST        CODES               VERDICT
GPU-7c1e4a52-9d3b-4f60-a1b2-0c5d8e9f1a23  0000:3b:00.0  NVIDIA H100 80GB HBM3  4          3      2026-11-14  2026-12-07  xid79 x3, xid45 x1  replace
GPU-e2a90b17-64c8-4d3e-b5f1-8a7c6d5e4f30  0000:5e:00.0  NVIDIA H100 80GB HBM3  1          1      2026-12-03  2026-12-03  xid48 x1            watch
GPU-0b83d6e1-52aa-4c19-8e07-3f4a6b7c8d90  0000:86:00.0  NVIDIA H100 80GB HBM3  1          1      2026-12-02  2026-12-02  xid13 x1            ok
```

How it works:

- The daemon appends one JSON line per GPU to `gpu-history.jsonl` in the state dir when an incident opens. The line has the time, boot id, incident id, PCI address, GPU UUID, model, trigger kind, code and a `hardware` flag. The file has mode 0600. At 1 MiB it moves to `gpu-history.jsonl.1`, and the old `.1` file is replaced. Bundle rotation does not touch it, so the history stays after old bundles are deleted. A write error is logged and does not stop the daemon.
- `history` reads both ledger files. It also reads every bundle under `incidents/` that is not in the ledger yet, so bundles from before this version count. The UUID of such a bundle comes from its `environment.json`, if the UUID is there. Lines and bundles that cannot be parsed are skipped and counted as `skipped`.
- A GPU is identified by its UUID (NVIDIA, from `/proc/driver/nvidia/gpus/<bdf>/information`). If the UUID is not known, the PCI address is used. AMD and Intel GPUs use the PCI address only. A record without a UUID (for example from a bundle written before this version) joins a UUID group when its PCI address was seen with exactly one UUID in the data. If the address was seen with two or more UUIDs, the card in that slot was changed, and the record stays in its own group by address. A GPU that moves to another slot keeps its history only when its UUID is known.
- `--days N` is the time window. The default is 30. A record dated more than 1 day in the future is ignored and counted as `skipped`.
- `history` opens the files with `O_NOFOLLOW` and `O_NONBLOCK` and reads only regular files. A symlink, a FIFO, a device, or a file over the cap (4 MiB for `incident.json` and `environment.json`, 16 MiB for a ledger file) is not read and counts as `skipped`. A file that cannot be opened counts as `skipped` too. A symlinked incident dir or a symlinked `incidents` dir is not followed. `npd-check` reads bundles with the same rules (a symlinked `incidents` dir gives exit 2).
- The counts in `codes` are numbers of different incidents.

The verdict uses the incidents in the window. A fault counts as hardware when the fault table says its likely cause is `hardware` (for example Xid 48, 79, 95), for an AMD RAS uncorrectable error, and for a fatal PCIe AER error. Application faults, driver faults, ring timeouts and hangs do not count.

| Verdict | Rule |
|---|---|
| `replace` | Hardware faults in at least 2 different boots, or 3 or more hardware incidents. Application codes and informational codes (Xid 63, a recorded row remap, and Xid 154) never count. See [Xid classes](docs/xid-classes.md). |
| `watch` | At least 1 hardware incident, or 3 or more incidents of any kind. |
| `ok` | Anything else. |

The table is sorted with `replace` first, then by the number of incidents. With `--format json` you get `window_days`, `skipped` and a `gpus` array with stable keys (`id`, `uuid`, `bdfs`, `model`, `incidents`, `hardware_incidents`, `boots`, `hardware_boots`, `first_at_ms`, `last_at_ms`, `first_at`, `last_at`, `codes`, `verdict`).

A group that is not a known GPU can reach `watch` at most and never sets the exit code to 1. This holds for the group `no-gpu` (incidents with no GPU) and for a group whose only id is a PCI address that only PCIe AER errors name (for example a root port).

The exit code is 0 when no GPU has the verdict `replace`, 1 when at least one has, and 2 when the state dir cannot be read. A cron job or a node check can use this.

## Metrics and alerts

### Prometheus

Set `metrics_textfile` to a `.prom` file in the node_exporter textfile collector directory. The daemon rewrites it on every tick (atomic rename, mode 0644). Metrics: `gpu_blackbox_incidents_total{kind,code,class}`, `gpu_blackbox_gpu_incidents_total{gpu,class}`, `gpu_blackbox_followups_total`, `gpu_blackbox_suppressed_triggers_total{class}`, `gpu_blackbox_incident_open`, `gpu_blackbox_last_incident_timestamp_seconds{class}`, `gpu_blackbox_quarantined_gpus`, `gpu_blackbox_source_up{source}`, `gpu_blackbox_warnings`, `gpu_blackbox_bundle_write_failures_total`, `gpu_blackbox_build_info{version}`. Counters count since the daemon started. The series for every default trigger code and for every known GPU start at 0, so `increase()` sees the first incident. `gpu_blackbox_last_incident_timestamp_seconds` is read from the stored bundles at start, so it survives a restart. The file stays after the daemon stops: alert on `node_textfile_mtime_seconds` to catch a stale file.

### Run a command on each incident

`on_incident = ["/usr/local/bin/notify", "--urgent"]` runs the command when an incident opens and when it closes. It runs as the daemon user with the daemon environment, stdin closed, no shell. Variables: `GBB_EVENT` (opened or closed), `GBB_INCIDENT_ID`, `GBB_BUNDLE_DIR`, `GBB_KIND`, `GBB_CODE`, `GBB_GPU`, `GBB_POD_UID`, `GBB_CONTAINER_ID`, `GBB_SLURM_JOB_ID`, `GBB_HOSTNAME`. Kind, code and GPU come from the first trigger, pod, container and Slurm job from the first candidate. A missing value is an empty string.

The command never blocks the daemon. It is killed after `on_incident_timeout_seconds`. At most 4 run at once, and extra events are dropped with a warning. Output goes to the log, 4 KiB per stream. The log shows only the program name, not the arguments. Arguments show in `ps`, so keep secrets in the service environment. Examples for a Slack webhook and an S3 upload are in [docs/integrations.md](docs/integrations.md).

#### Send bundles off the node

A node that faults may need a reboot or a rebuild, and the bundle on its disk can be lost. This hook script packs the bundle when the incident closes and uploads it to S3. Save it as `/usr/local/libexec/gbb-upload.sh` and make it executable:

```sh
#!/bin/sh
set -eu
[ "$GBB_EVENT" = closed ] || exit 0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="$work/bundle.tar.gz"
tar -C "$(dirname "$GBB_BUNDLE_DIR")" -czf "$archive" "$(basename "$GBB_BUNDLE_DIR")"
aws s3 cp --only-show-errors "$archive" "s3://my-gpu-bundles/$GBB_HOSTNAME/$GBB_INCIDENT_ID.tar.gz"
```

Turn it on in the config:

```toml
on_incident = ["/usr/local/libexec/gbb-upload.sh"]
on_incident_timeout_seconds = 120
```

To upload to an HTTP endpoint, replace the last line with `curl --fail --silent --show-error --upload-file "$archive" "https://bundles.example.com/$GBB_HOSTNAME/$GBB_INCIDENT_ID.tar.gz"`. It works the same way.

Notes:

- The hook runs as the same user as the daemon, which is root in the usual setup. Do not put keys in the script or in the `on_incident` arguments. Use an instance role, or a root-only credentials file (mode 0600) outside `/root` and `/home`. The shipped systemd unit sets `ProtectHome=yes`, so `/root/.aws` is not visible to the hook.
- The hook timeout applies: the hook is killed after `on_incident_timeout_seconds` (default 30). Set it high enough for a slow upload. A killed hook cannot run its `trap`. The archive is in a private temp dir. With `PrivateTmp=yes` in the systemd unit, that dir is removed when the service stops.
- The hook runs on both events. The `closed` check makes the upload run once per incident, when the bundle is complete.
- A bundle holds host names, process names and raw kernel lines. See [Data and privacy](#data-and-privacy) before you send it off the node.

### node-problem-detector

`gpu-blackbox npd-check` prints one line (80 bytes at most) and exits 0 (ok), 1 (a fault in the last 15 minutes, or an active `boot`, `until_recovery` or `incident` quarantine; an incident whose `until_recovery` holds were all lifted does not count) or 2 (state unknown: state dir unreadable, `quarantine.json` corrupt (the daemon moves a corrupt file aside when it starts), daemon heartbeat older than 5 minutes, or less than 1 MiB free in the state dir). Right after a boot it prints `GPU ok, daemon starting` and exits 0 until the daemon runs its first tick (at most 10 minutes). `--class hardware` (the default) reports only hardware incidents and hardware triggers that were suppressed, so a user program that crashes with Xid 31 never sets a node condition. `--class application` reports application incidents. `deploy/npd/gpu-blackbox-monitor.json` runs the hardware check as the permanent condition `GPUFault`, and the application check as a temporary event `GPUApplicationFault`.

## GPU telemetry

With `telemetry = true` (the default) a sampler reads these values through NVML for each GPU every `telemetry_period_ms` and puts them in every ring entry:

- `temperature_c`, `power_mw`
- `throttle`: the clock throttle reason bits and their names
- `ecc`: corrected and uncorrected counts, volatile (since the driver loaded) and aggregate (lifetime)
- `row_remap`: correctable and uncorrectable remapped rows, `pending`, `failure`
- `pcie`: current link generation and width
- `nvlink`: the state of each link and the number of active and inactive links

A value that the GPU or the driver does not support is left out, and the reason is listed in the `errors` map of that GPU. One failing value never drops the rest of the sample or the bundle. The sampler skips a quarantined GPU. It needs the NVML library. Without it, the sampler retries every 30 s to 5 min and the ring has no telemetry. The bundle is attribution and kernel log plus these values. It does not replace `nvidia-bug-report.sh` for a vendor ticket.

## What a bundle contains

Each incident gets a directory under the state dir:

```
/var/lib/gpu-blackbox/
  kmsg-cursor.json
  devcd-handled.json
  suppressed.jsonl
  quarantine.json
  .heartbeat
  incidents/
    <incident_id>/
      incident.json
      ring.jsonl
      kmsg-tail.txt
      environment.json
      followups.jsonl
      attachments/
        devcd-<sysfs dir name>.bin
```

- `incident.json`: the summary (schema v1, see below). It is written last, so a reader that sees `status: closed` sees complete files.
- `ring.jsonl`: one ring entry per line, marked `pre` (before the fault) or `post` (after). An entry has the process list, the NVIDIA table, the AMD RAS counters and, with `telemetry` on, the GPU telemetry (see [GPU telemetry](#gpu-telemetry)).
- `kmsg-tail.txt`: the raw kernel records, with continuation lines. The records from before the first trigger are frozen when the incident opens. Records that arrive later are added after them, up to `kmsg_tail_records`, and a truncation is listed in `collection.truncated`. Paths in these lines go through the same `redact_home` and `redact_extra` rules as the rest of the bundle.
- `environment.json`: kernel version, boot id, driver versions, GPU list (with the GPU UUID when the driver gives one), daemon version and config hash. When the PCI tree is readable, it also has `gpu_pci_paths`: the chain of upstream PCI ports for each GPU, read once at start.
- `followups.jsonl`: later triggers for the same chronic fault (only if there are any).
- `attachments/`: devcoredump data (only if there is any).
- `.heartbeat` (in the state dir, not in a bundle): an empty file. The daemon sets its modification time every 30 seconds. `npd-check` exits 2 when it is older than 5 minutes.

`incident_id` is the first 8 hex digits of the boot id, a dash, and the kernel log sequence number of the first trigger. For example `6f1c2a9e-2001`.

The bundle is written when the incident opens. While it is open, it is rewritten at most once per tick. It is written again when the incident closes. An incident left open by a crash is marked `interrupted` at the next start.

<details>
<summary>Sample <code>incident.json</code> of the test scenario <code>xid79-single</code> (one Xid 79, seen by kmsg and NVML)</summary>

```json
{
  "schema_version": 1,
  "incident_id": "6f1c2a9e-2001",
  "status": "closed",
  "pinned": true,
  "related_to": null,
  "followup_count": 0,
  "last_followup_at": null,
  "suppressed_before": 0,
  "quarantine": [
    {
      "target": "gpu:0000:3b:00.0",
      "reason": "nvidia_xid:79",
      "until": "boot"
    }
  ],
  "opened_at": {
    "mono_us": 12000000,
    "wall_ms": 1765180812000
  },
  "closed_at": {
    "mono_us": 25000000,
    "wall_ms": 1765180825000
  },
  "node": {
    "hostname": "gpu-node-01",
    "boot_id": "6f1c2a9e-0000-4000-8000-000000000001",
    "kernel": "6.8.0-45-generic"
  },
  "triggers": [
    {
      "kind": {
        "kind": "nvidia_xid",
        "code": 79,
        "pid": null,
        "name": null
      },
      "code": 79,
      "gpu_bdf": "0000:3b:00.0",
      "source": [
        "kmsg",
        "nvml"
      ],
      "kmsg_seq": 2001,
      "kmsg_ts_usec": 11998120,
      "received_at": {
        "mono_us": 12000000,
        "wall_ms": 1765180812000
      },
      "event_time_us": 11998120,
      "backfilled": false,
      "raw": [
        "4,2001,11998120,-;NVRM: Xid (PCI:0000:3b:00): 79, GPU has fallen off the bus.",
        "nvml nvidia_xid:79"
      ]
    }
  ],
  "windows": {
    "pre_count": 3,
    "post_count": 3,
    "period_ms": 5000,
    "first_at": {
      "mono_us": 0,
      "wall_ms": 1765180800000
    },
    "last_at": {
      "mono_us": 25000000,
      "wall_ms": 1765180825000
    }
  },
  "attribution": {
    "candidates": [
      {
        "pid": 4100,
        "comm": "python",
        "cmdline": [
          "/home/<redacted>/venv/bin/python"
        ],
        "container_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "pod_uid": "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
        "gpu_bdf": "0000:3b:00.0",
        "vram_bytes": null,
        "engines": null,
        "confidence": "correlation",
        "via_mps": false,
        "first_seen": {
          "mono_us": 0,
          "wall_ms": 1765180800000
        },
        "last_seen": {
          "mono_us": 10000000,
          "wall_ms": 1765180810000
        },
        "exited_before_trigger": false
      }
    ],
    "unattributed": []
  },
  "collection": {
    "sources": [],
    "warnings": [],
    "errors": [],
    "redacted": [
      {
        "rule": "home_path",
        "count": 7
      }
    ],
    "truncated": []
  },
  "files": [
    {
      "name": "environment.json",
      "bytes": 526
    },
    {
      "name": "kmsg-tail.txt",
      "bytes": 78
    },
    {
      "name": "ring.jsonl",
      "bytes": 11044
    }
  ]
}
```

</details>

The full field list is in [`docs/schema-v1.md`](docs/schema-v1.md). The machine-readable schema is [`docs/schema/incident-v1.json`](docs/schema/incident-v1.json).

## Triggers

A trigger opens an incident. The main source is the kernel log. Other sources add to it. Details and sources per code are in [`docs/triggers.md`](docs/triggers.md).

### NVIDIA

| Source | Event | Notes |
|---|---|---|
| kmsg | `NVRM: Xid` lines with a trigger code | Default codes and their classes: [docs/xid-classes.md](docs/xid-classes.md). Other codes go only to `kmsg-tail.txt`. Add one with `trigger_xids_extra`. |
| NVML | `XidCriticalError`, `DoubleBitEccError` events | Needs the NVML library. If kmsg shows the same GPU and code within `quiet_seconds`, it is one trigger with two sources. |
| kmsg | PCIe AER, fatal | Quarantine until reboot. |

Quarantine scope per Xid (set in `[policy.xid_quarantine]`):

- `boot` (GPU is not probed until reboot): 79.
- `until_recovery` (GPU is not probed until the driver reports the recovery action `None`): 119, 120, and Xid 154 with a reset request.
- `incident` (not probed until the incident closes): 48, 62, 63, 64, 74, 92, 94, 95, 140, 143, 144 to 150, 155, 157, 158.
- `none` (application-level faults, GPU is usually fine): 13, 31, 43, 45, 61.
- Xid 154 takes its scope from the new recovery action in the line. See [Xid classes](docs/xid-classes.md).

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

- Devcoredump: a new entry in `/sys/class/devcoredump` is a trigger only if the failing device is a GPU. That means PCI class `0x03` (display) or `0x12` (accelerator), a `drm` or `accel` child, or a GPU the daemon already knows. A dump from any other device is ignored, with a `devcoredump_ignored` warning. Such a dump is not read.
- The data of a GPU dump is read once. It is capped by `max_devcd_bytes` and saved as an attachment. It is read even when the GPU is quarantined until recovery or until the incident closes, because the dump sits in a kernel buffer. It is not read when the GPU is quarantined until reboot.
- PCIe AER non-fatal and corrected lines are not triggers.
- A fatal AER line is mapped to a GPU by the device that sent the error (the source), not by the port that reported it. The source is matched against the chain of upstream PCI ports of each GPU. The reporter is used only when the line names no source.
- If nothing matches, there is no trigger. The next bundle shows a warning. The warning is `pcie_aer_non_gpu` only when the line names a source, the source differs from the reporting port, and the PCI topology was read. Every other no-match gives `pcie_aer_unmapped`, for example no topology, an unknown device, or a port that reports an error about itself.
- Older kernel wordings are read too (`received: <BDF>` and `received: id=XXXX`, where `id` is read as domain 0000).
- The PCI topology is read once at start. A GPU that the daemon already knows matches when it is the source. A fatal AER that reaches the daemon only through an upstream port of a GPU added later gives `pcie_aer_unmapped`.

### Incidents

- One incident is open at a time. More triggers join it. It closes after `quiet_seconds` of quiet, or after `max_incident_seconds`. The one exception is at startup: while old kernel lines are read, a backfilled incident can be open next to a live one (see below).
- The first incident of each boot is pinned. Rotation does not delete the pinned incidents of the newest 4 boots. Older pinned incidents can be removed. If the protected pins alone fill `max_incidents` or `max_total_bytes`, the daemon keeps the newest closed incident and adds a `pinned_over_budget` warning.
- One incident keeps at most 1000 triggers. More are counted in `collection.triggers_dropped` and written to `followups.jsonl` of the same incident.
- A long fault on one GPU (same GPU, same kind, within `chronic_seconds`) does not make new bundles. It adds lines to `followups.jsonl` of the earlier incident, unless that incident is a backfilled one (see below). If the earlier bundle is gone (rotated out or removed), the trigger opens a new incident.
- At most `max_new_incidents_per_hour` bundles per node for application and informational triggers. Hardware triggers have no cap. `suppressed.jsonl` keeps one line per GPU and kind with a count, and rotates at 1 MiB.
- At startup, `boot` quarantines of bundles from the current boot are restored. An `until_recovery` quarantine is restored only if `quarantine.json` in the state dir still lists it (the daemon removes the entry when the recovery is seen). A restart does not probe a GPU that faulted earlier in the same boot.
- At startup the daemon reads old kernel lines (backfill). A fault during boot or during a restart is often the most important one. These triggers are marked `backfilled: true`. The ring is empty then, so such a bundle has no pre-fault data. The daemon skips every record that its `kmsg-cursor.json` already covers, so a restart on the same boot does not make a second bundle for a fault it recorded. A fault that happened while the daemon was down, or a start with an empty state dir, is backfilled. A backfilled bundle never takes a live fault as a followup: a live fault of the same GPU and kind within `chronic_seconds` after it opens its own bundle, with its own ring, and `related_to` names the backfilled bundle. The window starts at the kernel timestamp of the backfilled fault, not at the daemon start, so when more than `chronic_seconds` passed between the two faults, `related_to` is null. The live bundle is a new incident for the hourly budget: an application or informational live fault after a backfilled bundle counts against `max_new_incidents_per_hour` and can be suppressed, where it used to be a followup. Hardware faults have no budget. The open incident and the chronic windows are kept in memory only, so after a restart a new fault opens its own bundle even when it is within `chronic_seconds` of a bundle from before the restart.
- A live fault (for example from NVML or a devcoredump) can open an incident before the daemon has read all old kernel lines. An older fault in those lines then gets a backfilled bundle of its own, with its own `on_incident` runs and history line. The live incident is not closed or changed. Such a backfilled bundle starts no quarantine of scope `incident`. A kernel line of the live fault itself joins the live incident and makes no second bundle: it names a GPU of that incident, and its kernel time is at most `quiet_seconds` before the first trigger of that GPU in the incident. For a devcoredump the limit is 5 minutes, which is how long the kernel keeps a dump.
- Past `max_backfill_incidents`, a startup fault that no open incident can take is only logged in `suppressed.jsonl`, with the id of the last backfilled bundle. It is not added to that bundle, and `related_to` of a later fault does not point to that bundle because of it.

## Limits

Read this before you trust a bundle.

- Tested on one real GPU only: a GeForce GTX 860M with driver 580.196.07. Data-center GPUs (A100, H100 and others) are not tested yet, and no real Xid 79 was seen. Fault handling is tested with recorded kernel lines and fake `/proc` trees. The H100 names in the samples come from these test fixtures.
- Correlation is not causation. The bundle lists processes that held a GPU handle. It does not say which one caused the fault, and it gives no root-cause verdict.
- `confidence` tells how a candidate was chosen. `line_pid`: the kernel line names the pid, and the process is in the ring. `correlation`: the process held a handle to that GPU in the last entries before the fault. `deduced`: the faulted GPU is unknown, and the process held a handle to some GPU.
- Clients behind an NVIDIA MPS server are not resolved. The candidate seen through the server has `via_mps: true`. The real client process is not named. A process that holds only `/dev/nvidiactl` and `/dev/nvidia-uvm` has `gpu_bdf: null`.
- pmsg survives a warm reboot only. It does not survive a power cycle. Most x86 servers have no ramoops region configured, so `doctor` will show `pmsg` as failed there.
- MIG and vGPU are not supported. The kernel Xid line carries no GPU instance, so the bundle names the parent GPU and not the MIG instance. There are no MIG fixtures yet.
- Silent hangs are not detected. If the kernel prints no line and no counter changes, there is no trigger.
- A stuck driver thread can delay process exit. A thread in an uninterruptible kernel wait cannot be killed. The daemon leaves it behind, quarantines the target, and starts a new actor. At most 4 threads are left behind at one time. A thread that returns later gives its place back. An actor panic restarts the actor up to 3 times. If a left-behind thread blocks process teardown, the daemon does not hide that.
- An actor that exits without a panic (NVML open failed, kernel log read ended) is restarted with a back-off from 5 s to 5 min, and `gpu_blackbox_source_up` shows it as down until it works. NVML is not restarted after a stall. The bundle shows an `nvml_stalled` warning, and the daemon goes on in kernel-log mode.
- If a bundle write fails (disk full, read-only file system), the daemon logs one `error` line per incident. The line names the path and the OS error. The incident stays dirty and the write is retried on every tick. A closed incident whose last write failed stays in memory and is retried on every tick. At most 8 such closed incidents wait. When a 9th arrives, the oldest is dropped with an `error` log line. When a write works again, one `info` line says the bundle was written.
- `snapshot` and `doctor` stop after `--timeout` seconds (default 30) when a driver read is stuck, and exit with code 3. The stuck thread is left behind. See [Stuck driver reads](#stuck-driver-reads). The `snapshot` output is redacted with the same rules as bundles.
- `doctor` always probes the host for the `state_dir` and `nvml` checks, even with `--root`.
- The daemon does not query a GPU while that GPU is quarantined. With the default policy:
  - Xid 79 (scope `boot`): no queries until reboot. NVML does not look up, register or sample a GPU with this quarantine: it opens GPUs by PCI address from `/proc/driver/nvidia/gpus`, and a hang on any other GPU is attributed to that GPU by the in-flight guard.
  - Xid 119, 120 and Xid 154 with a recovery action of GPU reset (scope `until_recovery`): no queries until the driver reports `None` again (Xid 154 to `None`). A reset that prints no Xid 154 does not lift it: stop the daemon, delete `quarantine.json` in the state dir and start it again, or reboot.
  - Xid 48, 62, 63, 64, 74, 92, 94, 95, 140, 143, 144 to 150, 155, 157 and 158 (scope `incident`): no queries until the incident closes.
  - Xid 13, 31, 43, 45 and 61 (scope `none`): there is no quarantine, so the GPU is queried as usual. These are application-level faults and the GPU is usually fine.
  - AMD and Intel faults, and fatal PCIe AER, have their own scopes. See [Triggers](#triggers).
  - A quarantined GPU shows `skipped: quarantined` for driver data. For such a GPU, the bundle only has what the ring already held. The one read that can still happen is the devcoredump data, as described under [Triggers](#triggers).
- The time of a kernel record is kernel time since boot. It is not converted to wall time. Both are stored.
- Masking of secrets in `cmdline` has gaps. See [Data and privacy](#data-and-privacy).
- An override in `[policy] xid_quarantine` only works for a code that is also in `trigger_xids`.

## Data and privacy

### What is stored

- `environ` is not read by default. If you set `env_allowlist`, the daemon reads `/proc/<pid>/environ` only for processes that hold a GPU. It keeps only the listed names and stores them in `env` of the candidate and in `ring.jsonl`. Values go through the same redaction as the command line. A name that contains token, secret, password, passwd, key or credential always gets the value `<redacted>`. Names must match `[A-Za-z_][A-Za-z0-9_]*`.
- `cmdline` default is `argv0`: only the program path is stored. With `full`, the value of a flag is masked when the flag name contains token, secret, password, passwd, key or credential (`--token X`, `--api-key=X`). The same holds for `KEY=VALUE` pairs and `--env=KEY=VALUE`. URL passwords (`https://user:pass@host`) and `Authorization` or `X-` secret header values are masked too. The rules also run inside a `sh -c` string. With `none`, no command line is stored.
- Paths under `/home/<user>` and `/root` become `/home/<redacted>` unless `redact_home` is false.
- `gpu-blackbox snapshot` redacts its output with the same rules as bundles.
- The GPU UUID is stored in `environment.json`, `ring.jsonl` and `gpu-history.jsonl`. It names one physical card, so treat it like a serial number when you share data.
- `collection.redacted[]` in `incident.json` lists each rule that was applied and how many times.
- A bundle still holds host names, process names and raw kernel lines. Check it before you share it.

### Where data lives and who can read it

- The daemon writes bundles and the GPU history ledger (`gpu-history.jsonl`, with one rotated copy) only under the state dir. The default is `/var/lib/gpu-blackbox`. Change it with `--state-dir`. The layout is shown in [What a bundle contains](#what-a-bundle-contains).
- The daemon creates the state dir and every directory under it with mode `0700`. It creates every file it writes with mode `0600`. This does not depend on the umask. An existing state dir keeps its mode, so the daemon does not change it. In practice, only root can read a bundle. On Kubernetes, the kubelet creates the top directory of the hostPath with mode `0755`; the directories and files inside it still get `0700` and `0600`.
- If the pstore pmsg device can be opened (`pmsg_path`, default `/dev/pmsg0`), the daemon also appends short status lines to it. A line has 8 characters of the boot id, a counter, a time, the state of each GPU, the id of the open incident and a warning count. It has no process data. The mode of that device is set by the system, not by the daemon.
- The daemon itself makes no network calls and opens no listener. It reads local files and the kernel log, and writes the files above. Logs go to stderr. Two opt-in keys add output: `metrics_textfile` writes one more file, and `on_incident` runs a command you chose. That command is your code and may use the network. Both are off by default.
- `GBB_ACCESS_LOG` is a test hook. It is off by default. It only has an effect together with the hidden `--fixture-fs` test option, which reads a fixture tree under `--root` instead of the real system. Then the daemon writes one numbered line per file access to the path in the variable, and the file is emptied at start. A normal run ignores it. The tests use it to check that the daemon does not read a quarantined GPU.

### Delete stored data

Stop the daemon before you delete (send SIGTERM). A running daemon can write a bundle again.

```
sudo rm -rf /var/lib/gpu-blackbox/incidents/<incident_id>
sudo rm -rf /var/lib/gpu-blackbox
```

The command with `incidents/<incident_id>` removes one bundle. The other command removes all stored data. The daemon creates the state dir again at the next start. What removal changes:

- Removing a bundle does not stop the daemon from seeing new faults. A later fault of the same kind on the same GPU opens a new incident, because the earlier bundle is gone.
- `kmsg-cursor.json` records the last kernel log record that the daemon handled in this boot. If you remove it, the next start has no cursor. The daemon then reads the old records still in the kernel log as backfill, up to `max_backfill_incidents`. A fault that is still in `dmesg` can make a new bundle with `backfilled: true` and no pre-fault data. If you remove only a bundle and keep the cursor, that fault does not come back. After a reboot, the cursor of the old boot is ignored.
- `devcd-handled.json` lists the devcoredump entries that the daemon has handled in this boot. If you remove it, entries that are still in `/sys/class/devcoredump` are handled again at the next start.
- At start, the daemon restores `boot` quarantines from the bundles of the current boot, and `until_recovery` quarantines that `quarantine.json` still lists. If you remove such a bundle, the quarantine is gone after a restart. The daemon may then query a GPU that faulted earlier in the same boot.
- Removing `suppressed.jsonl` only removes the record of suppressed triggers.
- Removing `gpu-history.jsonl` and `gpu-history.jsonl.1` erases the GPU history. `history` then knows only the bundles that are left.

### Limits of secret masking under the `full` policy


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

gpu-blackbox is dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). You can choose either one.

Why two licenses: it is the usual choice for Rust projects. Apache-2.0 gives a patent grant. MIT works with GPLv2 code, which Apache-2.0 does not.

gpu-blackbox is free. There is no paid plan and no open-core split. All of it is under `MIT OR Apache-2.0`.

### Contributions

Inbound equals outbound. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions. There is no CLA and no DCO sign-off. See [CONTRIBUTING.md](CONTRIBUTING.md).

### Support

- Bugs and feature requests: [GitHub Issues](https://github.com/sv222/gpu-blackbox/issues).
- Questions and conduct reports: [GitHub Discussions](https://github.com/sv222/gpu-blackbox/discussions).
- Security reports: see [SECURITY.md](SECURITY.md). Do not open a public issue for them.
- Problems with a running daemon: [docs/troubleshooting.md](docs/troubleshooting.md).
