# Changelog

All notable changes are listed here. The format follows Keep a Changelog. The project uses semantic versioning.

## [Unreleased]

## [0.1.0] - not released yet

First public release. Version 0.1.0 starts the 0.x line. The interface listed under "Public interface in 0.x" can change in a minor version until 1.0, and every change is listed here.

### Public interface in 0.x

- Commands: `run`, `doctor`, `snapshot`, `schema`, `replay`, `report`, `history`, `npd-check`.
- Flags: `run` takes `--root`, `--config` and `--state-dir`. `doctor` takes the same and `--timeout`. `snapshot` takes `--root`, `--config` and `--timeout`. `replay` takes `<SCENARIO_DIR>` and `--out`. `report` takes `<BUNDLE_DIR>`, `--format md|json` and `--out`. `history` takes `--state-dir`, `--days` and `--format text|json`. `npd-check` takes `--state-dir` and `--since`.
- Exit codes: 0 success, 2 usage, config or input error, 3 a stuck GPU driver read (`doctor`, `snapshot`). `doctor` exits 1 when the kernel log cannot be read. `history` exits 1 when a GPU is `replace`. `npd-check` exits 0 ok, 1 fault, 2 unknown.
- Config file: TOML, default path `/etc/gpu-blackbox/config.toml`, unknown keys are an error. The keys are listed in the README.
- Bundle: `incident.json` schema v1 (`docs/schema/incident-v1.json`), `ring.jsonl`, `kmsg-tail.txt`, `environment.json`. New fields in schema v1 are optional.
- Not part of the interface: log text, the `--fixture-fs` flag, the `GBB_*` internals other than the documented hook variables, and the file layout under the state dir other than `incidents/<id>/` and `gpu-history.jsonl`.

### Added

- `gpu-blackbox report <BUNDLE_DIR> [--format md|json] [--out FILE]`: a postmortem with who held the GPU, what the fault means and the next action (NVIDIA Xid table), a timeline, data quality and a checklist for the vendor ticket.
- `gpu-blackbox npd-check [--state-dir DIR] [--since SECONDS]` for node-problem-detector: one line of at most 80 bytes, exit 0 ok, 1 fault, 2 unknown.
- `gpu-blackbox history [--state-dir DIR] [--days N] [--format text|json]`: shows which physical GPU keeps failing across boots, grouped by GPU UUID, with a verdict `replace`, `watch` or `ok`. Exit code 1 when a GPU is `replace`, 2 when the state dir is unreadable.
- GPU history ledger `gpu-history.jsonl` in the state dir: one line per GPU when an incident opens, mode 0600, rotated at 1 MiB to `gpu-history.jsonl.1`, not removed with old bundles.
- The NVIDIA GPU UUID is read from `/proc/driver/nvidia/gpus/<bdf>/information` and stored as `uuid` in the `gpus` list of `environment.json` and in `ring.jsonl`.
- README example of an `on_incident` hook that uploads the closed bundle to S3.
- Slurm attribution: `slurm_job_id`, `slurm_step` and `slurm_uid` on incident candidates, read from Slurm cgroup paths (v1 and v2).
- Opt-in `env_allowlist` config option: records chosen environment variables (for example `RANK`, `WORLD_SIZE`) of GPU-holding processes as `env`, with redaction. Off by default, and then `environ` is not read.
- The `slurm-job` replay scenario.
- `metrics_textfile`: Prometheus text-format metrics (incidents by kind and code, open incident, quarantined GPUs, source state, warnings, bundle write failures) written to a file on every tick, for the node_exporter textfile collector. Off by default.
- `on_incident` and `on_incident_timeout_seconds`: run a command (no shell) when an incident opens and when it closes, with `GBB_*` variables. At most 4 run at once, killed after the timeout. Off by default.
- Container image `ghcr.io/sv222/gpu-blackbox` (amd64 and arm64), published on release tags.
- Helm chart (`deploy/helm/gpu-blackbox`), plain DaemonSet manifest (`deploy/kubernetes/daemonset.yaml`), hardened systemd unit (`deploy/systemd/gpu-blackbox.service`) and a node-problem-detector plugin config (`deploy/npd/gpu-blackbox-monitor.json`) that sets the `GPUFault` node condition.
- `docs/kubernetes.md` and `docs/integrations.md`.
- CI lints and renders the chart and builds the image.
- `examples/` in the release tarball: 15 sample fault scenarios to try with `gpu-blackbox replay`, with no GPU and no root.
- The release fails when the tag does not match the crate version.

- Daemon (`gpu-blackbox run`) with an in-memory ring of node snapshots: processes holding GPUs, NVIDIA and AMD state, RAS counters.
- Triggers: kernel log (NVIDIA Xid, amdgpu ring timeout and reset, amdgpu RAS, i915 hang, xe hang, PCIe AER fatal), NVML events (optional), amdgpu RAS counters, devcoredump.
- Evidence bundle per incident: `incident.json`, `ring.jsonl`, `kmsg-tail.txt`, `environment.json`, followups and devcoredump attachments.
- Incident coalescing, followups for chronic faults, and an hourly rate limit.
- Size-based rotation. The first incident of a boot is pinned and kept for the newest 4 boots. An incident holds at most 1000 triggers.
- Kernel log cursor per boot, with backfill of faults that happened before the daemon started.
- Process attribution with `confidence` (`line_pid`, `correlation`, `deduced`), container and pod ids from the cgroup path, and MPS marking.
- Per-GPU quarantine after a fault. Quarantine for `boot` and `until_recovery` is restored at startup from bundles of the same boot. A supervisor replaces stalled actors.
- Fatal PCIe AER is mapped to GPUs by the error source device and the upstream PCI ports of each GPU. Devcoredump triggers only for GPU devices.
- Redaction: `environ` is never read, `cmdline` defaults to `argv0`, home paths are masked.
- `incident.json` schema v1 with a JSON Schema file (`docs/schema/incident-v1.json`).
- Release tarballs for x86_64 and aarch64 Linux (glibc 2.28 baseline), with checksums.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue forms and a pull request template.
- `docs/troubleshooting.md` and `docs/performance.md` (CPU and memory use, and how it grows with the process count).
- `scripts/check-version.sh`: CI and the release check that every version file agrees.
- `deny.toml` and a `cargo deny` CI job. Dependabot for Cargo, GitHub Actions and Docker.
- The daemon logs one `INFO` line when an incident opens and one when it closes. It logs one `WARN` line when the kernel log or NVML cannot be used.
- GPU telemetry in `ring.jsonl` (config `telemetry`, `telemetry_period_ms`): temperature, power, throttle reasons, ECC counters, row remap, PCIe link and NVLink state, with a per-field error list.
- Config `[policy] trigger_xids_extra` adds codes to the default trigger set. `[policy] application_xids` lists the application class.
- NVML critical Xid events without a code are a hardware trigger with the warning `nvml_xid_unknown`.
- `npd-check --class hardware|application`.
- `docs/xid-classes.md`.
- `state/quarantine.json`: the active `boot` and `until_recovery` GPU quarantines of the current boot.

### Changed

- Schema v1 stays compatible: the new candidate fields are optional and left out when empty.
- Release assets have no version in their name (`gpu-blackbox-<arch>-unknown-linux-gnu.tar.gz`), so `releases/latest/download/...` works as a stable install URL.
- The state dir and every dir under it are created with mode 0700, and every file the daemon writes with mode 0600, whatever the umask. An existing state dir keeps its mode.
- Errors for a missing or unreadable path name the flag or key to change. `snapshot`, `doctor` and `run` exit 2 when `--root` is not a directory.
- CI pins every action by commit SHA, runs on Ubuntu 22.04 and 24.04, and checks the minimum Rust version. The release workflow runs CI, checks every version file against the tag, and marks tags with a `-` (for example `v0.1.0-rc1`) as pre-releases without `:latest`.
- The Helm memory limit is 512Mi, to fit the measured memory on a node with 5,000 processes.
- Triggers have a fault class: `hardware`, `application` or `informational`. `max_new_incidents_per_hour` now limits only application and informational triggers, with one budget per class. Hardware triggers (Xid 79, 95 and the others in `docs/xid-classes.md`, AMD, Intel, AER, NVML DBE) always open an incident.
- The default trigger set follows the NVIDIA Xid catalog read on 2026-12-11: new codes 140, 143, 144 to 150, 155, 157, 158. See `docs/xid-classes.md`.
- Xid 63 is informational and no longer counts toward a `replace` verdict in `history`.
- Xid 154 sets scope, class and quarantine from the new recovery action in the line. It no longer quarantines the GPU until reboot in every case. Backfilled triggers older than 15 minutes start no `until_recovery` or `incident` quarantine. A backfilled `boot` quarantine (Xid 79) always starts.
- `npd-check` reports hardware incidents by default (`--class hardware`), and hardware triggers that were suppressed. `--class application` reports user program faults. The NPD monitor file has a permanent `GPUFault` rule and a temporary `GPUApplicationFault` rule. An `until_recovery` quarantine holds `npd-check` until the daemon sees the recovery. The daemon writes the active `boot` and `until_recovery` GPU quarantines to `quarantine.json` in the state dir.
- The coalescer uses the arrival time of kernel records on the monotonic clock. The kernel timestamp stays in `triggers[].kmsg_ts_usec`.
- `kmsg-tail.txt` keeps the records from before the first trigger, frozen at open, then adds later records up to the cap. Paths in the tail and in `triggers[].raw` are redacted.
- `suppressed.jsonl` has one line per GPU, kind and incident with a count, and rotates at 1 MiB to `suppressed.jsonl.1`.
- Metrics: `gpu_blackbox_incidents_total` has a `class` label, series for the default triggers start at 0, and `gpu_blackbox_last_incident_timestamp_seconds{class}` is read from the stored bundles at start. New metrics `gpu_blackbox_gpu_incidents_total`, `gpu_blackbox_followups_total` and `gpu_blackbox_suppressed_triggers_total`. The example alert rules in `docs/integrations.md` use them.
- NVML opens GPUs by PCI address from `/proc/driver/nvidia/gpus`, not by index. It does not look up, register or sample a quarantined GPU, and every lookup of another GPU runs under the in-flight guard, so a hang on it quarantines that GPU. If `/proc/driver/nvidia/gpus` is unreadable while a GPU is quarantined, NVML stays off and is retried with a back-off. A restart restores an `until_recovery` quarantine only if `quarantine.json` still lists it. Actors that exit without a panic are restarted with a back-off, and `gpu_blackbox_source_up` shows the source as down meanwhile.
- A bundle directory starts with an `incident.json` with `status: open`, so a power loss after the first write still leaves a readable bundle.
- `collection.redacted` counts the redactions in `kmsg-tail.txt` and in `triggers[].raw` too. A line that is in both places counts twice.
- Devcoredump attachments of one incident are capped by `max_bundle_bytes` in memory.
- On hybrid cgroup hosts the container path is taken from the line that names the workload, not from the unified root line. A path such as `/system.slice/podman.service` no longer counts as a pod path.
- The systemd unit allows writes to the node-exporter textfile directory. `scripts/systemd-smoke.sh` tests the unit on a systemd host.
- CI renders the Helm chart with Helm v4.3.3 (pinned) and compares it with `deploy/kubernetes/daemonset.yaml`.
- Helm: the container has `readOnlyRootFilesystem: true`. New value `securityContext.profile: unprivileged` removes privileged mode only; the namespace still needs `pod-security.kubernetes.io/enforce=privileged` (see `docs/kubernetes.md`). The chart fails to render for any other profile name. `scripts/hardened-pod-smoke.sh` tests the profile with Docker.
- `report --out` and `replay --out` errors now say what to do. The daemon logs a warning at start when `metrics_textfile` does not end in `.prom`. A kmsg cursor that is a FIFO, a link or any non-regular file no longer blocks the kmsg actor: the daemon logs an error and reads the kernel log from the start.
- `docs/performance.md` has a section on memory under a fault storm.

### Fixed

- A failed bundle write (full or read-only disk) no longer loses the incident. The daemon logs one error with the bundle path, keeps the incident in memory and retries on every tick. Up to 8 closed incidents wait; the oldest is dropped with an error log line.
- `snapshot` and `doctor` stop after `--timeout SECONDS` (default 30) when a GPU driver read is stuck. `snapshot` prints an error and exits with code 3. `doctor` shows the stuck check as failed, marks the checks that have no time left as not run, and exits with code 3.
- CI fuzzing builds for the gnu target.
- `cargo test --workspace` works on a fresh checkout: the tests build the mock NVML library when it is missing.
- Updated `serde` to a release that is not yanked.
- A live fault after a backfilled bundle (same GPU and kind, within `chronic_seconds`) used to become a followup of that bundle and had no ring. It now opens its own bundle with its own ring and `related_to` names the backfilled bundle. Application and informational faults of this kind now count against `max_new_incidents_per_hour`. Hardware faults have no budget.
- `gpu-blackbox snapshot` no longer lists a running daemon as a GPU holder. The scan skips a process named `gpu-blackbox` only when it is in the same PID namespace and runs the same executable file as the scanning process. A process in another PID namespace, for example a tenant container with a copied name, stays in the list.
- The daemon no longer lists its own process as a GPU holder. NVML keeps the GPU device files open, so on a real GPU the bundle, the report and `ring.jsonl` named the daemon. The scan skips the daemon's own process.
- The README and `docs/performance.md` give the memory and CPU measured on a real GPU with NVML loaded: about 30 to 31 MB and 0.9 percent of one core when idle (two 10-minute runs on one GPU). The earlier "under 15 MB and about 0.3 percent" was measured without NVML.
- The hidden `--fixture-fs` test option kept every file access in memory, which grew a lab daemon by about 240 MB per hour. The list is bounded, and the daemon keeps none unless `GBB_ACCESS_LOG` is set. Normal runs were not affected.
- A kernel log line is cut at 4,096 bytes in the in-memory tail and in `kmsg-tail.txt`, so very long lines no longer hold hundreds of MB.
- A bundle lists only the quarantine its own triggers started. A hardware quarantine of one GPU no longer holds `npd-check --class application` for an application incident on another GPU.
- `npd-check` ignores incidents and suppressed triggers of an earlier boot, so `GPUFault` does not survive a reboot.
- `npd-check` reports a GPU quarantined for a stalled read (no incident bundle) as a fault, and exits 2 when `quarantine.json` is corrupt, the daemon heartbeat file `.heartbeat` is older than 5 minutes, or the state dir has less than 1 MiB free.
- Xid 119 and 120 use the scope `until_recovery` instead of `boot`: the quarantine ends when the driver reports the recovery action `None` after a reset. `docs/xid-classes.md` lists what clears each scope.
- NVML registers a GPU again after its quarantine lifts. Before, its Xid and DBE events were lost until the actor restarted.
- A restart in the same boot restores every `boot` and `until_recovery` entry of `quarantine.json`, including a stalled-read quarantine without a bundle.
- A failed write of `quarantine.json` is retried once per tick, not once per kernel record.
- `npd-check` names every GPU that is still held, and the held GPU first, not the first trigger. When it cannot fit them in 80 bytes it adds `+N`. With several held incidents the line names the held GPUs of all of them, the newest held incident first, each GPU once, in the same order on every run.
- `npd-check` treats a daemon boot id of `unknown` as the current boot, so an incident is not hidden when the daemon could not read the boot id. An incident with boot id `unknown` that opened before the node booted does not count.
- `GPUFault` clears on the next `npd-check` after the daemon lifts the recovery quarantine of every trigger of an incident, not after 15 minutes. The lift needs the driver to log Xid 154 with the action `None` after the reset; this is unverified on real hardware.
- After a reboot, `npd-check` prints `GPU ok, daemon starting` and exits 0 for up to 10 minutes while `.heartbeat` is older than the boot, instead of exit 2. The stderr line of exit 2 now gives the real reason.
- NVML retries a registration or open failure right after a lift with a back-off (1 s doubling to 30 s, 8 tries), and keeps the other GPUs registered meanwhile. If the registration still fails after the last try, the warning `nvml_device_skipped` names the GPU. If NVML itself still does not open, the source `nvml` shows as unavailable. Before, the GPU was not registered again until the actor restarted.
- The telemetry probe waits longer after each failed sample (the telemetry period doubling to 5 minutes) before it opens NVML again.
- A corrupt `quarantine.json` at daemon start is no longer overwritten without a trace. The daemon moves it to `quarantine.json.corrupt-<unix ms>` in the state dir and logs one error line with the new name. An `until_recovery` hold that the file listed is not restored. A file that cannot be read (permissions, I/O error) is left in place and logged, not moved.
- The telemetry actor beats between GPUs, so a slow but healthy sample cycle no longer quarantines a GPU for the boot. When no GPU lookup works after a driver reload, the probe is reopened.
- A live fault that opens while the kernel log is still draining keeps its post-fault ring. A backfilled kernel log record no longer closes an open live incident: an older fault gets a backfilled bundle of its own, and a kernel line of the live fault joins the live incident.
- A backfilled fault past `max_backfill_incidents` is logged in `suppressed.jsonl` with the id of the last backfilled bundle. It is not added to that bundle, and `related_to` of a later fault no longer points to that bundle because of it.
- The hourly incident budget drops expired entries whatever the order they were added in. A live open followed by an older backfilled open no longer keeps the budget full for an extra hour.
- The scan skips a daemon whose binary was deleted or replaced only when it also has the same root directory as the scanning process, so a `hostPID` tenant with the same path in its own root filesystem stays in the holder list. A host `snapshot` skips the replaced daemon of the shipped systemd unit, which has its own mount namespace and the same root directory.

### Schema

- `triggers[].class` is an optional field in `incident.json` schema v1.

### Known limitations

- Silent hangs with no kernel line are not detected.
- MPS clients are not resolved.
- pmsg survives a warm reboot only, and most x86 servers have no ramoops.
- A stuck driver thread can delay process exit.
- `doctor` always probes the host for the `state_dir` and `nvml` checks, even with `--root`.
- Secret masking under the `full` cmdline policy has gaps. Short flags (`mysql -pSECRET`, `curl -u user:pass`), JSON values, bare positional tokens and unbalanced quotes are not masked. Names without token, secret, password, passwd, key or credential (`AUTH`, `COOKIE`, `PAT`) are not masked. Harmless arguments such as `--max-tokens` are masked on purpose.
- An unquoted secret header inside a `sh -c` string masks the rest of that command.
- An actor stall uses part of a budget of 4 left-behind threads. A thread that exits gives its place back. An actor panic restarts the actor up to 3 times and does not use the budget.
- NVML is not restarted after a stall.
- An `xid_quarantine` override needs the code in `trigger_xids` too.
- The PCI topology is read once at start. A fatal AER that comes through an upstream port of a GPU added later gives a `pcie_aer_unmapped` warning and no trigger. A GPU that the daemon already knows still matches when it is the source.
- A fatal AER that matches no GPU gives no trigger. The warning is `pcie_aer_non_gpu` only when the line names a source, the source differs from the reporting port, and the PCI topology was read. Every other no-match gives `pcie_aer_unmapped`, for example no topology, an unknown device, or a port that reports an error about itself.
- An AER line with several errors names only the first source. A source that cannot be parsed falls back to the reporting port. Older `received: id=XXXX` sources are read as PCI domain 0000. DPC lines are not classified.
- Any PCI class `0x03` device, such as a BMC VGA chip, counts as a GPU. Each SR-IOV virtual function is its own GPU and gets its own trigger.
- A devcoredump from a device that is not a GPU gives a `devcoredump_ignored` warning, and its data is not read. A dump from a known GPU with an unreadable PCI class opens an incident, but its data is not saved.
- A devcoredump that arrives as a followup of a chronic fault is not attached. The bundle gets a `devcoredump_dropped` warning.
- After a restart, an `until_recovery` quarantine from the same boot is restored even if the GPU recovered before the restart. It stays until a new recovery line or a reboot.
- `ring.jsonl` and `environment.json` are never cut. A bundle can be larger than `max_bundle_bytes` if they alone are over the limit, and there is no warning.
- An actor updates its heartbeat before and after each tick, not during it. A `/proc` scan that takes longer than the stall limit is reported as `snapshot_worker_stalled`, even if it is still moving. The limit is `stall_factor` times `period_ms`, at least `stall_min_ms`. It is 15 s by default.
- Only the first SIGTERM or SIGINT is acted on. A second one during a slow shutdown has no effect.
