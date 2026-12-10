# Changelog

All notable changes are listed here. The format follows Keep a Changelog. The project uses semantic versioning.

## [Unreleased]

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
- `examples/` in the release tarball: 14 recorded fault scenarios to try with `gpu-blackbox replay`, with no GPU and no root.
- The release fails when the tag does not match the crate version.

### Changed

- Schema v1 stays compatible: the new candidate fields are optional and left out when empty.
- Release assets have no version in their name (`gpu-blackbox-<arch>-unknown-linux-gnu.tar.gz`), so `releases/latest/download/...` works as a stable install URL.
- The state dir and every dir under it are created with mode 0700, and every file the daemon writes with mode 0600, whatever the umask. An existing state dir keeps its mode.

### Fixed

- A failed bundle write (full or read-only disk) no longer loses the incident. The daemon logs one error with the bundle path, keeps the incident in memory and retries on every tick. Up to 8 closed incidents wait; the oldest is dropped with an error log line.
- `snapshot` and `doctor` stop after `--timeout SECONDS` (default 30) when a GPU driver read is stuck. `snapshot` prints an error and exits with code 3. `doctor` shows the stuck check as failed, marks the checks that have no time left as not run, and exits with code 3.
- CI fuzzing builds for the gnu target.

## [0.0.1] - 2026-12-08

First release.

### Added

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
- Commands: `run`, `doctor`, `snapshot`, `schema`.
- `incident.json` schema v1 with a JSON Schema file (`docs/schema/incident-v1.json`).
- Release tarballs for x86_64 and aarch64 Linux (glibc 2.28 baseline), with checksums.

### Known limitations

- Silent hangs with no kernel line are not detected.
- MPS clients are not resolved.
- pmsg survives a warm reboot only, and most x86 servers have no ramoops.
- A stuck driver thread can delay process exit.
- `snapshot` has no stall guard and can hang on a wedged driver.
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
- `doctor` loads NVML on its main thread, so it can hang on a wedged driver.
- `release.yml` does not pin the `cargo-zigbuild` version. It does not check that the tag matches the crate version, and it does not wait for CI.
