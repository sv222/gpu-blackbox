# Changelog

All notable changes are listed here. The format follows Keep a Changelog. The project uses semantic versioning.

## [0.0.1] - 2026-12-08

First release.

### Added

- Daemon (`gpu-blackbox run`) with an in-memory ring of node snapshots: processes holding GPUs, NVIDIA and AMD state, RAS counters.
- Triggers: kernel log (NVIDIA Xid, amdgpu ring timeout and reset, amdgpu RAS, i915 hang, xe hang, PCIe AER fatal), NVML events (optional), amdgpu RAS counters, devcoredump.
- Evidence bundle per incident: `incident.json`, `ring.jsonl`, `kmsg-tail.txt`, `environment.json`, followups and devcoredump attachments.
- Incident coalescing, followups for chronic faults, hourly rate limit, pinned first incident of a boot, and size-based rotation.
- Kernel log cursor per boot, with backfill of faults that happened before the daemon started.
- Process attribution with `confidence` (`line_pid`, `correlation`, `deduced`), container and pod ids from the cgroup path, and MPS marking.
- Per-GPU quarantine after a fault, and a supervisor that replaces stalled actors.
- Redaction: `environ` is never read, `cmdline` defaults to `argv0`, home paths are masked.
- Commands: `run`, `doctor`, `snapshot`, `schema`.
- `incident.json` schema v1 with a JSON Schema file (`docs/schema/incident-v1.json`).
- Release tarballs for x86_64 and aarch64 Linux (glibc 2.28 baseline), with checksums.

### Known limits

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
