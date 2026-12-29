# Incident schema v1

`incident.json` in every bundle follows this schema. The machine-readable form is `docs/schema/incident-v1.json`, generated from the Rust types in `src/schema/v1.rs` and checked by the `schema_file_matches` test.

## Compatibility rule

Changes inside v1 are additive only: new optional fields, new enum values readers can skip. No field is removed, renamed or changed in meaning. Readers must ignore unknown fields. A breaking change needs `schema_version: 2` and a new schema file.

## Top level

- `schema_version`: always 1.
- `incident_id`: `<first 8 hex of boot_id>-<kmsg seq of first trigger>`, or `<boot8>-x<monotonic ms>` for non-kmsg triggers.
- `status`: `open`, `closed` or `interrupted` (daemon stopped before the incident closed).
- `pinned`: true for the first incident of a boot. Rotation never deletes the pinned incidents of the newest 4 boots. Older pinned incidents rotate like any other. If pinned incidents alone fill `max_incidents` or `max_total_bytes`, the daemon warns `pinned_over_budget` and keeps the newest closed incident.
- `related_to`: for a live fault, id of the last live incident if it closed within `max_incident_seconds`; else id of the previous incident if it closed within that time, else the backfilled incident of the same GPU and kind that a live fault no longer joins, if that fault came within `chronic_seconds` of the kernel timestamp of the backfilled one and its bundle still exists, else null.
- `followup_count`: triggers appended to `followups.jsonl` as followups of this incident. This includes triggers past the 1000-trigger cap of an open incident.
- `last_followup_at`: stamp of the last followup, or null.
- `suppressed_before`: incidents suppressed by the hourly rate limit before this one opened.
- `quarantine[]`: GPUs marked as not to be probed.
- `opened_at`, `closed_at`: stamps. `closed_at` is null while open.
- `node`: `hostname`, `boot_id`, `kernel`.
- `triggers[]`: the events that caused or joined the incident.
- `windows`: the ring window around the incident.
- `attribution`: processes that held a GPU handle.
- `collection`: what was collected and what went wrong.
- `files[]`: names and sizes of the other files in the bundle.

## Stamp

- `mono_us`: monotonic clock in microseconds.
- `wall_ms`: Unix time in milliseconds.

## quarantine[]

- `target`: the quarantined GPU (BDF).
- `reason`: why it was quarantined.
- `until`: when the quarantine ends (`incident`, `until_recovery` or `boot`).

## triggers[]

- `kind`: tagged object. The `kind` key names the variant (`nvidia_xid`, `amd_ring_timeout`, `amd_process_info`, `amd_reset_begin`, `amd_reset_done`, `amd_ras`, `i915_hang`, `xe_hang`, `intel_reset_done`, `pcie_aer`, `amd_ras_counter`, `devcoredump`, `nvml_xid`, `nvml_dbe`). The other keys depend on the variant.
- `code`: Xid code if any, else null.
- `gpu_bdf`: PCI address as a string like `0000:3b:00.0`, or null.
- `source[]`: `kmsg`, `nvml`, `ras`, `devcd`. More than one when sources agree.
- `kmsg_seq`, `kmsg_ts_usec`: kernel log sequence number and timestamp, or null.
- `received_at`: stamp when the daemon saw the event.
- `event_time_us`: event time in microseconds on the monotonic clock.
- `backfilled`: true if the line came from the startup replay of the kernel log.
- `raw[]`: the raw kernel log lines.

## windows

- `pre_count`, `post_count`: ring entries before and after the trigger.
- `period_ms`: sampling period.
- `first_at`, `last_at`: stamps of the first and last entry. Null when the ring was empty (right after daemon start).

## attribution

- `candidates[]`: one entry per (process, faulted GPU) pair, with the best confidence found for that pair. A process on two faulted GPUs has two entries.
  - `pid`, `comm`: process id and command name.
  - `cmdline[]`: command line after redaction.
  - `env`: environment variables of the process, only the keys in the `env_allowlist` config option, after redaction. The field is omitted when `env_allowlist` is empty (the default), when no listed key was found, or when the process could not be read.
  - `container_id`, `pod_uid`: from the cgroup path. Null for host processes (no container) and for containers without a pod.
  - `slurm_job_id`, `slurm_step`, `slurm_uid`: from a Slurm cgroup path. Omitted when the process is not in a Slurm job. `slurm_job_id` is the job number as a string. `slurm_step` is `batch`, `extern`, `interactive` or a step number, and is omitted if the path has no step. `slurm_uid` is the user id and is only set for cgroup v1 paths (`/slurm/uid_<uid>/job_<id>/step_<step>`). cgroup v2 paths (`/system.slice/slurmstepd.scope/job_<id>/step_<step>`) have no user id.
  - `gpu_bdf`: the GPU this candidate held. Null when the handle is on `/dev/nvidiactl` or on a device minor that does not map to a known BDF.
  - `vram_bytes`, `engines`: from fdinfo, or null. `engines` maps engine name to nanoseconds.
  - `confidence`: `line_pid`, `correlation` or `deduced`.
  - `via_mps`: true if the process reached the GPU through MPS.
  - `first_seen`, `last_seen`: stamps from the ring.
  - `exited_before_trigger`: true if the process is absent in the last ring entry. A process that the last entry lists in its `skipped` list as quarantined (`pid:<pid>:<start> quarantined`) counts as present, so this is false for it.
- `unattributed[]`: `gpu` (BDF or null) and `reason` for GPUs with no candidates.

## collection

- `sources[]`: `name`, `state`, `detail` (null or text) for each data source.
- `warnings[]`: `code`, `detail`, `at` (stamp). Warnings recorded since the previous incident closed, plus warnings that stay for the daemon's lifetime (an actor that stays down). The daemon keeps the newest 1000 warnings; `warnings_truncated` says how many older ones were dropped.
- `errors[]`: error texts.
- `redacted[]`: `rule` and `count` for each redaction rule applied.
- `truncated[]`: names of files cut at a size cap.
- `triggers_dropped`: triggers not stored in `triggers[]` because the incident already held 1000. They are written to `followups.jsonl` instead. Omitted when 0.

## files[]

- `name`: file name inside the bundle.
- `bytes`: size in bytes.
