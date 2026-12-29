# Try gpu-blackbox without a GPU

This folder has 15 recorded scenarios. You can replay them on any Linux machine. You do not need root, a GPU or a driver.

## What a scenario is

Each scenario is a small directory with a `scenario.toml`. It lists steps in time order. A step is one of these:

- a recorded block of kernel log lines (the `kmsg` files, for example an NVIDIA Xid line)
- a fake `/proc` and `/sys` tree (the `roots` directories) that the daemon reads as if it were the real machine
- an NVML event, or an end marker

The daemon runs its normal code on this input with a fake clock. It writes the incident bundles it would write on a real host. The folder `scenarios/_shared` holds fake trees that several scenarios use.

## Try it

Run this from the folder where you unpacked the release:

```
./gpu-blackbox replay examples/scenarios/xid79-single --out /tmp/gbb-demo
```

In a plain clone of the repository this folder has only this file. The scenarios live in `tests/fixtures/scenarios/`, so use that path and a binary you built with `cargo build --release --locked`:

```
target/release/gpu-blackbox replay tests/fixtures/scenarios/xid79-single --out /tmp/gbb-demo
```

The command prints nothing on success. Then read the result:

- `/tmp/gbb-demo/state/incidents/*/incident.json` is the incident: triggers, suspect processes, quarantine, timing.
- `/tmp/gbb-demo/state/incidents/*/ring.jsonl` is the samples from before and after the fault, one JSON object per line.
- `/tmp/gbb-demo/state/incidents/*/kmsg-tail.txt` is the kernel log lines around the fault.

Each incident folder also has `environment.json` (host and daemon details). The out dir has an `access.log` that lists every file the daemon read from the fake tree.

Replay is deterministic. The same scenario always gives the same bytes.

## The --out directory

`--out` can be a new path, an empty directory, or the output of an earlier replay.

The runner writes a marker file `.replay-output` into `--out`. Before it writes, it checks for old output (`state/` or `access.log`):

- No old output: it runs.
- Old output and a `.replay-output` marker (an earlier replay made it): it deletes `state/` and `access.log`, then runs again.
- Old output and no marker: it stops with an error and deletes nothing. Pick another path.

## The scenarios

- `xid79-single`: one Xid 79 (GPU fell off the bus). One incident with the pod that held the GPU as suspect.
- `slurm-job`: Xid 79 on a GPU held by a Slurm job step. The candidate has the Slurm job and step, and the allowlisted environment variables with secrets masked.
- `xid45-storm`: 40 Xid 45 lines in a burst. They stay in one incident, and 4 targets are quarantined.
- `xid45-then-154`: 10 Xid 45 lines, then Xid 154. One incident, and the GPU is quarantined until the next Xid 154 reports that no action is needed any more.
- `amdgpu-timeout-pid0`: an AMD ring timeout and a reset where the kernel gives pid 0. Suspects come only from correlation.
- `amdgpu-ras-ue`: an AMD RAS uncorrectable error count rises and makes one trigger. A rise in correctable errors does not.
- `i915-hang-devcd`: an Intel i915 GPU hang. The devcoredump is saved as an attachment in the bundle.
- `mps`: an Xid 48 on a GPU shared through CUDA MPS. The clients are marked as MPS users, the server is not.
- `backfill-boot`: old kernel log lines from before the daemon started become one incident without a pre-fault window. A later live Xid 45 makes a second incident.
- `backfill-then-live-xid79`: an old GPU fault is in the kernel log before the daemon starts, then a live Xid 79 arrives. Each one gets its own incident.
- `exited-culprit`: the process that caused an Xid 79 exited before the line arrived. It still shows up as a suspect.
- `chronic-xid79`: Xid 79 repeats for two hours. It stays one bundle with 359 follow-up records.
- `restart-same-boot`: the daemon restarts on the same boot. The old bundle is marked interrupted and not changed. The new one adds no duplicate.
- `container-renamed-dev`: an Xid 119 where a container renamed the GPU device node. The process is found by the real device minor number.
- `cgroup-v1`: an Xid 31 on a host with cgroup v1. The pod UID and container ID come from the cgroup path.

Each scenario has a reference output in `tests/golden/<name>/` in the source repository.
