# Changelog

All notable changes are listed here. The format follows Keep a Changelog. The project uses semantic versioning.

## [0.0.1] - 2026-12-08

First release.

### Added

- Daemon (`gpu-blackbox run`) with an in-memory ring of node snapshots: processes holding GPUs, NVIDIA and AMD state, RAS counters.
- Triggers: kernel log (NVIDIA Xid, amdgpu ring timeout and reset, amdgpu RAS, i915 hang, xe hang, PCIe AER fatal), NVML events (optional), amdgpu RAS counters, devcoredump.
- Evidence bundle per incident: `incident.json`, `ring.jsonl`, `kmsg-tail.txt`, `environment.json`, followups and devcoredump attachments.
- Incident coalescing, followups for chronic faults, hourly rate limit, pinned first incident of a boot (kept for the newest 4 boots), a cap of 1000 triggers per incident, and size-based rotation.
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
- `snapshot` output is redacted like bundles.
- Secret masking under the `full` cmdline policy has gaps: short flags (`mysql -pSECRET`, `curl -u user:pass`), JSON values, names without token, secret, password, passwd, key or credential (`AUTH`, `COOKIE`, `PAT`), bare positional tokens, and unbalanced quotes. Harmless arguments such as `--max-tokens` are masked on purpose.
- The default `argv0` policy keeps only `argv[0]`.
- An unquoted secret header inside a `sh -c` string masks the rest of that command.
- An actor stall uses part of a budget of 4 left-behind threads. A thread that exits gives its place back. An actor panic restarts the actor up to 3 times and does not use the budget.
- NVML is not restarted after a stall.
- An `xid_quarantine` override needs the code in `trigger_xids` too.
- A hot-plugged GPU is not known to the AER mapping. The PCI topology is read once at start, so its fatal AER gives a `pcie_aer_unmapped` warning and no trigger.
- A fatal AER line from a device that is not a GPU and not a port above one gives a `pcie_aer_non_gpu` warning and no trigger.
- An AER line with several errors names only the first source. A source that cannot be parsed falls back to the reporting port. Older `received: id=XXXX` sources are read as PCI domain 0000. DPC lines are not classified.
- Any PCI class `0x03` device, such as a BMC VGA chip, counts as a GPU. Each SR-IOV virtual function is its own GPU and gets its own trigger.
- A devcoredump from a device that is not a GPU gives a `devcoredump_ignored` warning, and its data is not read. A dump from a known GPU with an unreadable PCI class opens an incident, but its data is not saved.
- A devcoredump that arrives as a followup of a chronic fault is not attached. The bundle gets a `devcoredump_dropped` warning.
- After a restart, an `until_recovery` quarantine from the same boot is restored even if the GPU recovered before the restart. It stays until a new recovery line or a reboot.
- `ring.jsonl` and `environment.json` are never cut. A bundle can be larger than `max_bundle_bytes` if they alone are over the limit, and there is no warning.
- An actor updates its heartbeat before and after each tick, not during it. A `/proc` scan that takes longer than the stall limit (`stall_factor` times `period_ms`, at least `stall_min_ms`, 15 s by default) is reported as `snapshot_worker_stalled`, even if it is still moving.
- Only the first SIGTERM or SIGINT is acted on. A second one during a slow shutdown has no effect.
- `doctor` loads NVML on its main thread, so it can hang on a wedged driver.
- `release.yml` does not pin the `cargo-zigbuild` version. It does not check that the tag matches the crate version, and it does not wait for CI.
