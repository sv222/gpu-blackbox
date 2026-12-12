# Performance and sizing

The daemon reads `/proc` every `period_ms` (default 5000) and keeps the last `ring_seconds` (default 120) of snapshots in memory. This page gives measured numbers and a formula to size the memory limit.

## What was measured

Date 2026-12-11, release binary of 0.0.1 (the code path is the same in 0.1.0), x86_64, 8 vCPU virtual machine that other jobs also used, Ubuntu 24.04, kernel 6.8, default config except where noted. The fake `/proc` trees come from `tests/fixtures/scenarios/_shared/roots/basic`. Each extra process is a copy of a process that holds `/dev/nvidia0`, so every extra process is stored in the ring. This is the worst case: on a real node only the processes that hold a GPU are stored.

| Processes holding a GPU | period_ms | Ring | CPU (percent of one core) | RSS |
|---|---|---|---|---|
| 4 | 5000 | filling | 0.23 | 5.8 MB |
| real host, 198 processes, none hold a GPU | 5000 | filling | 0.30 | 6.0 MB |
| 2,004 | 5000 | full (120 s) | 1.75 | 82 MB |
| 5,004 | 5000 | full (120 s) | 3.97 | 192 MB |
| 2,004 | 500 | half full | 15.2 | 311 MB |

"Filling" means the 60 s measurement window was shorter than the ring, so memory was still growing.

## Sizing formula

```
entries = ring_seconds * 1000 / period_ms
RSS     = 8 MB + processes_holding_a_GPU * entries * 1.5 KB
CPU     = (0.25 + processes_holding_a_GPU * 0.00074) percent of one core at period_ms = 5000
```

CPU scales with `5000 / period_ms`. The formula fits the measured rows within 5 percent for the default period. Use it as an estimate, not a guarantee.

Examples with the default config (entries = 24):

| Processes holding a GPU | RSS | CPU |
|---|---|---|
| 50 | about 10 MB | about 0.3 percent |
| 500 | about 26 MB | about 0.6 percent |
| 5,000 | about 190 MB | about 4 percent |
| 10,000 | about 370 MB | about 7.7 percent |

These numbers come from fake `/proc` trees and do not include the NVML library. With fewer than 100 processes that hold a GPU, the process scan alone stays under 15 MB.

## Real GPU with NVML loaded

Date 2026-12-12, release binary of 0.1.0 on a native Ubuntu 24.04 host (4 cores, kernel 6.8) with one old GeForce GTX 860M (Maxwell, 2 GiB) and NVIDIA driver 580.196.07. The daemon ran as root with the default config, plus a metrics file and an `on_incident` hook, so `period_ms` and `telemetry_period_ms` were both 5000. One process held the GPU. The node was idle for 604 seconds.

| Measure | Result |
|---|---|
| RSS | 28.9 MB (28,876 kB at the start, 28,984 kB at the end) |
| CPU | 0.93 percent of one core |
| File descriptors | 18 at the start and at the end |
| Threads | 13 at the start and at the end |

A second 10-minute run on the same host, with a later build and one stored bundle in the state dir, measured 30.1 to 30.2 MB of RSS and 0.92 percent of one core.

This is one machine, one GPU and one process. The result is above the formula for the same case, because the formula does not include NVML. We did not measure a node with more GPUs, so there is no per-GPU figure. The memory request and limit of the Helm chart are not changed by this measurement.

## Memory limit in the Helm chart

The chart sets a memory request of 64Mi and a limit of 512Mi. The limit fits about 10,000 GPU-holding processes at the default period and about 2,000 at `period_ms = 1000`. If your nodes run more, raise `resources.limits.memory`, or raise `period_ms`, or lower `ring_seconds`. A pod that hits the limit is killed by the kernel, and the ring (not the bundles on disk) is lost.

## Bundle size

One incident bundle is limited by `max_bundle_bytes` (default 64 MiB). The state dir is limited by `max_total_bytes` (default 1 GiB) and `max_incidents` (default 50). A storm of 6,000 Xid lines in 12 s gave one incident of about 19 MB and 132 MB RSS with 2,000 extra processes.

## Sizing under a fault storm

The formula above is for an idle node. During a fault storm the daemon opens incidents, so it holds the ring and the bundle buffers too. In a lab soak of 2 h with 303 GPU-holding processes, 2,000 Xid lines per minute and 200 other kernel lines per second, RSS rose to about 85 MB in the first 5 minutes and then stayed flat: the slope over the last hour was 0.2 MB per hour and the peak was 85 MB, well under the 512Mi chart limit. A telemetry daemon (8 GPUs, 500 ms) stayed at 7 MB. CPU, file descriptors, threads and the state dir were flat. State dir size is capped by `max_total_bytes` and `max_incidents`.

An earlier lab soak showed growth of 240 MB per hour. The cause was the hidden `--fixture-fs` test option, which kept a list of every file access in memory. It is bounded now, and the daemon does not keep it at all unless `GBB_ACCESS_LOG` is set. A normal daemon on a real node never used it. The same soak with the old binary on the real file system stayed at 15 to 18 MB. A kernel log line longer than 4,096 bytes is cut in memory and in `kmsg-tail.txt`, so garbage lines cannot fill the tail.

## Measure it yourself

```
cargo build --release --locked
bash scripts/bench.sh target/release/gpu-blackbox 60 0,2000,5000
```

The script starts the daemon on fake `/proc` trees with the given numbers of extra processes, waits 60 seconds per case and prints CPU and RSS. Set `PERIOD_MS` to change the period. Run it on a lab machine, not on a node that does real work.

The scan time of one tick is tested by `cargo test --lib --release -- --ignored scan_budget_256_gpu_2000_other`. It scans 256 GPU-holding processes among 2,000 others and expects a median under 250 ms. The measured median was about 190 ms on the machine above.
