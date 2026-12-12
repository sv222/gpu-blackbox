# Xid classes and trigger budgets

Every trigger has a fault class. The class decides which hourly budget the trigger uses, whether `npd-check` reports it as a node problem, and whether `history` counts it for a `replace` verdict.

| Class | Meaning | Hourly budget (`max_new_incidents_per_hour`) |
|---|---|---|
| `hardware` | The GPU, the link, the driver or the node is at fault. | None. A hardware trigger always opens an incident. |
| `application` | A user program caused it. The GPU is fine. | One budget for this class. |
| `informational` | A record, not a fault. | One budget for this class. |

The budgets are separate. A storm of application Xids can use up the application budget. It cannot block a hardware incident.

A live fault that follows a backfilled bundle of the same GPU and kind opens its own incident, so it uses the budget of its class. After a restart with application faults on several GPUs, the live repeats of those faults can reach `max_new_incidents_per_hour` and go to `suppressed.jsonl`. Backfilled incidents count in the budget too. A hardware fault is never suppressed this way.

Suppressed triggers are not lost. They go to `suppressed.jsonl` in the state dir, one line per GPU, trigger kind and incident with `count`, `at` (first), `last_at`, `class`, `boot_id` and the first `trigger`. The file rotates at 1 MiB to `suppressed.jsonl.1`. The metric `gpu_blackbox_suppressed_triggers_total{class}` counts them. If a hardware trigger is ever dropped (for example by the backfill cap on first install), `npd-check` reports it from `suppressed.jsonl` and the daemon warns `hardware_trigger_suppressed`.

## Source

All classifications come from the NVIDIA Xid catalog, https://docs.nvidia.com/deploy/xid-errors/analyzing-xid-catalog.html, read on 2026-12-11. The catalog gives each code an immediate action and an investigatory action (`RESTART_APP`, `RESET_GPU`, `RESTART_BM`, `CONTACT_SUPPORT`, `IGNORE`, workflow names). The mapping used here:

- `RESTART_APP` with an application cause: `application`.
- `IGNORE` as the immediate action and `IGNORE` or no investigatory action: `informational`.
- `IGNORE` as the immediate action with `CONTACT_SUPPORT` as the investigatory action (Xid 92 and 157): `hardware`. The investigatory action wins, because it says a person has to look.
- `RESET_GPU`, `RESTART_BM`, `CONTACT_SUPPORT`, ECC, NVLink, GSP and fatal-timeout workflows: `hardware`.
- A code that is not in the catalog table, or is added by the user: `hardware`. A missed hardware fault costs more than one extra bundle.

## Default trigger codes

| Xid | Class | Quarantine | Catalog entry (action) |
|---|---|---|---|
| 13 | application | none | Graphics engine exception (restart the application) |
| 31 | application | none | GPU memory page fault (restart the application) |
| 43 | application | none | GPU stopped processing, caused by the application (ignore) |
| 45 | application | none | Robust channel preemptive removal (workflow for Xid 45) |
| 61 | application | none | Unused code in the current catalog, kept for older drivers |
| 48 | hardware | incident | Double bit ECC error (workflow for Xid 48) |
| 62 | hardware | incident | Internal microcontroller halt (reset the GPU) |
| 63 | informational | incident | ECC page retirement or row remap recorded (ignore) |
| 64 | hardware | incident | Row remap failure (reset the GPU, contact support) |
| 74 | hardware | incident | NVLink error (NVLink workflow) |
| 79 | hardware | boot | GPU has fallen off the bus (restart the bare metal node) |
| 92 | hardware | incident | High single-bit ECC error rate (ignore, contact support to investigate) |
| 94 | hardware | incident | Contained ECC error (restart the application) |
| 95 | hardware | incident | Uncontained ECC error (reset the GPU) |
| 119 | hardware | until_recovery | GSP RPC timeout (reset the GPU, investigate the software) |
| 120 | hardware | until_recovery | GSP error (reset the GPU, investigate the software) |
| 140 | hardware | incident | ECC unrecovered error escape (reset the GPU, contact support) |
| 143 | hardware | incident | GPU initialization error (reset the GPU) |
| 144 to 150 | hardware | incident | NVLink5 errors, decoded from `intrInfo` and `errorStatus` (workflow, fatal rows reset the GPU) |
| 154 | by action | none or by action | GPU recovery action changed (informational, see below) |
| 155 | hardware | incident | NVLink software-defined error (reset the GPU) |
| 157 | hardware | incident | Resource retirement failure (ignore, contact support; the catalog says the GPU can still run workloads, so the `incident` scope, which does not stop the GPU probes, is a choice of this tool) |
| 158 | hardware | incident | GPU fatal timeout (reset the GPU) |

NVML critical Xid events without a numeric value are recorded as a hardware trigger with the code `4294967295` and the warning `nvml_xid_unknown`. The Xid number is then missing, and the kernel log line carries it.

Xid 63 is informational because NVIDIA lists it as a record of a successful remap. A failed remap is Xid 64. `history` does not count Xid 63 for a `replace` verdict.

## Xid 154

Xid 154 reports a change of the GPU recovery action. The line looks like `GPU recovery action changed from 0x0 (None) to 0x1 (GPU Reset Required)`. The daemon reads the new action:

| New action | Class | Quarantine |
|---|---|---|
| None | informational | none, and any `until_recovery` quarantine of the GPU is lifted |
| GPU Reset Required, Drain and Reset | hardware | until_recovery |
| Drain P2P | hardware | incident |
| Node Reboot Required, unknown action text | hardware | boot |

`until_recovery` ends when the driver reports `None` again, which it does after a successful reset. An explicit `xid_quarantine` entry for 154 in the config wins over the parsed action. Triggers read from old kernel log lines at first install (`backfilled: true`) that are older than 15 minutes start no `until_recovery` or `incident` quarantine, because the GPU may have been reset since. A backfilled `boot` quarantine (for example Xid 79) always starts: the kernel log holds the current boot only, and a reboot is the one thing that ends it.

## What clears a quarantine

| Scope | Cleared by |
|---|---|
| `incident` | The incident closes. `GPUFault` clears 15 minutes after the fault even if the GPU is still broken: Xid 48, 64, 95, 140, 143, 155 and 158 need a reset, and a remediation controller must act inside that window or watch `gpu_blackbox_incidents_total`. |
| `until_recovery` (119, 120, 154 reset request, AMD and Intel hang) | The daemon reads Xid 154 with the action `None` for that GPU, or an AMD or Intel reset-done line. A reset with `nvidia-smi -r` prints no kernel line of its own, so the lift depends on the driver printing Xid 154 `to 0x0 (None)` afterwards. This is not yet confirmed on a real GPU (open item G6). If it does not print, the GPU stays held and `GPUFault` stays on. Stop the daemon, write `{"boot_id": "<contents of /proc/sys/kernel/random/boot_id>", "entries": []}` into `quarantine.json` in the state dir and start the daemon again, or reboot. When the lift works, `npd-check` clears on its next run. After the lift NVML registers the GPU again and telemetry samples it again. |
| `boot` (79, fatal AER, stalled read) | A reboot. A daemon restart in the same boot restores it from `quarantine.json`. |

## Reviewed codes that are not default triggers

These codes were checked against the catalog and are not triggers by default. They still reach `kmsg-tail.txt`. Add one with `trigger_xids_extra`.

| Xid | Reason |
|---|---|
| 46 | Catalog action: reset the GPU. Not a default: this is a judgement call, add it if your fleet sees it without another trigger. |
| 109, 110 | Context switch timeout and security fault. Catalog action: reset the GPU. Not a default: a user program can cause both (judgement, not from the catalog). |
| 38, 44 | Catalog action: ignore or contact support. No fixed recovery step. |
| 56, 57, 58, 122, 123, 124 | Unused in the current catalog. |
| 121 | Corrected C2C link error (ignore). GB200 only. |
| 137 | Ignore, with its own workflow. |
| 156 | Resource retirement event (reset the GPU or ignore). |
| 171, 172 | Extra detail for Xid 48 (DRAM and SRAM). They follow Xid 48, which is a trigger. |

Config example:

```toml
[policy]
trigger_xids_extra = [46, 109]
application_xids = [13, 31, 43, 45, 61]
```

`trigger_xids_extra` adds codes to the default set. A code is `hardware` unless it is listed in `application_xids`. Setting `application_xids` replaces the default application list.

## Re-checking the catalog

The catalog changes with each driver release. When you update this table, read the catalog page for every code in the table above and in the reviewed list, and write the date here. Last check: 2026-12-11.
