# Troubleshooting

Start with `sudo gpu-blackbox doctor`. It prints one row per data source with a FIX column. The daemon also logs a `WARN` line at start when the kernel log or NVML cannot be used (`kubectl logs ds/gpu-blackbox`, or `journalctl -u gpu-blackbox`).

## The daemon runs but no incident is ever written

Check the `kmsg` row of `doctor`. If it fails:

| Message | Cause | Fix |
|---|---|---|
| `Operation not permitted` or `Permission denied` | The process has no `CAP_SYSLOG`, or `kernel.dmesg_restrict=1` blocks it | Run as root, or grant `CAP_SYSLOG`. In Kubernetes the default chart profile is `privileged` with the host `/dev/kmsg` mounted. A non-privileged container cannot open a hostPath `/dev/kmsg` (device cgroup), so use the device plugin setup of the unprivileged profile in [kubernetes.md](kubernetes.md) |
| `No such file or directory` | `kmsg_path` is wrong, or the device does not exist (some containers) | Set `kmsg_path` in the config, or mount `/dev/kmsg` from the host |

Without the kernel log, only NVML events and RAS counters can trigger an incident. The metric `gpu_blackbox_source_up{source="kmsg"}` is 0 in that case.

## NVML not found

`doctor` shows `NVML init failed` and the daemon logs `NVML is not available`. NVIDIA fault triggers from NVML are off. The kernel log still works, so Xid lines still open incidents.

- Install the NVIDIA driver, or on Kubernetes use `runtimeClassName: nvidia`, which puts `libnvidia-ml.so` into the pod.
- If the library is in a non-standard path, set `nvml_lib = "/path/to/libnvidia-ml.so.1"` in the config.
- On AMD and Intel nodes this message is normal. Set `runtimeClassName=""` in the chart.

## The state dir is not writable

`error: /var/lib/gpu-blackbox: Permission denied` or `No such file or directory`. The daemon cannot start without a writable state dir.

- Create the directory and make it writable for the user that runs the daemon, or pass another one with `--state-dir`.
- Under systemd the unit uses `StateDirectory=gpu-blackbox`, so the path must stay under `/var/lib`.
- In Kubernetes the kubelet creates the hostPath with mode `0755` and the pod runs as root, so check that the node path is not on a read-only file system.

Reading commands (`history`, `npd-check`, `report`) need read access to the same directory. Bundles have mode `0600`, so run them as root.

## An incident has no process or pod

Attribution needs `CAP_SYS_PTRACE` to read other processes' file descriptors (`proc_fd` row of `doctor`). In a container, the pod needs `hostPID: true`. The `confidence` column says how sure the match is: `correlation` and `deduced` are guesses. A process that exited before the kernel line arrived can only be named if it appears in the ring.

## The `on_incident` hook does not run or is killed

- `cannot start the on_incident hook` in the log: the first entry of `on_incident` must be an absolute path to an executable file. It runs without a shell.
- `timed out and was killed`: the hook ran longer than `on_incident_timeout_seconds` (default 30, from 1 to 3600). Raise it for slow uploads.
- At most 4 hooks run at once. Extra events are dropped with a warning.
- The hook runs as the daemon user. With the shipped systemd unit `ProtectHome=yes` hides `/root`.

## `doctor` or `snapshot` exits with code 3

A GPU driver read is stuck (a wedged driver). Check `dmesg` for GPU errors. The driver may need a reset or a reboot. See "Stuck driver reads" in the README.

## The Helm chart starts no pods

The chart schedules pods only on nodes with the label `nvidia.com/gpu.present=true` (GPU Feature Discovery sets it). Check `kubectl get nodes -L nvidia.com/gpu.present`. For nodes without that label, or for AMD and Intel, set `nodeSelector` (see [docs/kubernetes.md](kubernetes.md)).

## The pod is killed with OOMKilled

The memory limit is too small for the number of processes that hold a GPU. See [Performance and sizing](performance.md).

## `replay` says the scenario cannot be read

The folder must hold `scenario.toml`. In the release tarball the scenarios are in `examples/scenarios/`. In a clone of the repository they are in `tests/fixtures/scenarios/`.
