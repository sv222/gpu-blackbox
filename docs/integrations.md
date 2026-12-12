# Integrations

gpu-blackbox does nothing outside the node by default. It makes no network call, opens no listener and runs no command. Each integration below is opt-in. You turn it on in the config file.

Config keys are set in `/etc/gpu-blackbox/config.toml`. On Kubernetes, set them in the `config` value of the Helm chart. See [kubernetes.md](kubernetes.md).

## Prometheus with node-exporter (textfile)

The daemon can write its metrics to a file. node-exporter reads the file with its textfile collector. The daemon opens no port.

1. Find the directory that node-exporter reads. It is the value of `--collector.textfile.directory`. A common value is `/var/lib/node_exporter/textfile_collector`.
2. Set the file path in the config:

```toml
metrics_textfile = "/var/lib/node_exporter/textfile_collector/gpu_blackbox.prom"
```

The file name must end in `.prom`. The daemon rewrites the file on every tick. It writes a temporary file in the same directory and then renames it, so node-exporter never reads half a file.

On Kubernetes, use the chart values. The chart mounts the node-exporter directory from the host and sets the config key for you:

```
helm upgrade --install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox \
  --set metrics.textfile.enabled=true \
  --set metrics.textfile.hostPath=/var/lib/node_exporter/textfile_collector
```

Use the same host path that your node-exporter pods mount. Do not set `metrics_textfile` in `config` as well.

Metrics:

| Metric | Meaning |
|---|---|
| `gpu_blackbox_incidents_total{kind,code,class}` | Incidents opened since the daemon started, by the first trigger and the fault class (`hardware`, `application`, `informational`). Series for every default trigger start at 0. |
| `gpu_blackbox_gpu_incidents_total{gpu,class}` | Incidents opened since the daemon started, by GPU. Series for known GPUs start at 0. |
| `gpu_blackbox_followups_total` | Repeated triggers recorded as followups of an existing incident. |
| `gpu_blackbox_suppressed_triggers_total{class}` | Triggers that opened no incident because the budget of their class was spent. |
| `gpu_blackbox_incident_open` | 1 while an incident is open, else 0. |
| `gpu_blackbox_last_incident_timestamp_seconds{class}` | Unix time of the last incident of a class. Read from the stored bundles at start, so a restart keeps it. |
| `gpu_blackbox_quarantined_gpus` | GPUs the daemon does not query. |
| `gpu_blackbox_source_up{source}` | 1 if a data source works. |
| `gpu_blackbox_warnings` | Warnings in the current state. |
| `gpu_blackbox_bundle_write_failures_total` | Failed bundle writes. |
| `gpu_blackbox_build_info{version}` | Daemon version, value 1. |

A fault that spans a daemon restart can make two incidents: a backfilled one from the startup replay and a live one for the repeat after it (see Incidents in the README). `on_incident` runs for both, `gpu_blackbox_incidents_total` counts both, and `npd-check` sees both. The live incident has `related_to` set to the backfilled one.

Example alert rules:

```yaml
groups:
  - name: gpu-blackbox
    rules:
      - alert: GPUHardwareFaultRecorded
        expr: increase(gpu_blackbox_incidents_total{class="hardware"}[10m]) > 0
        labels:
          severity: page
        annotations:
          summary: "GPU fault {{ $labels.kind }} {{ $labels.code }} on {{ $labels.instance }}"
      - alert: GPUHardwareFaultSuppressed
        expr: increase(gpu_blackbox_suppressed_triggers_total{class="hardware"}[10m]) > 0
        labels:
          severity: page
      - alert: GPURecentHardwareIncident
        expr: time() - gpu_blackbox_last_incident_timestamp_seconds{class="hardware"} < 900
        labels:
          severity: warn
      - alert: GPUBlackboxBundleWriteFailing
        expr: increase(gpu_blackbox_bundle_write_failures_total[15m]) > 0
        labels:
          severity: warn
```

A counter resets when the daemon restarts. `increase()` handles that. The daemon writes every series at 0 from the first tick, so the first incident after a start gives a rise from 0 and `increase()` sees it. The first rule misses an incident that happened while the daemon was down. The third rule needs no history: the last-incident time comes from the stored bundles. Application incidents (`class="application"`) are user program faults. Alert on them with a lower severity, if at all.

## Run a command on each incident (on_incident)

`on_incident` is a command. The daemon runs it when an incident opens and when it closes. It is a list of strings (argv). There is no shell, so a pipe or `$VAR` in the list does nothing. Put such logic in a script.

```toml
on_incident = ["/usr/local/libexec/gbb-hook.sh"]
on_incident_timeout_seconds = 30
```

Each run gets these environment variables:

| Variable | Value |
|---|---|
| `GBB_EVENT` | `opened` or `closed` |
| `GBB_INCIDENT_ID` | for example `6f1c2a9e-2001` |
| `GBB_BUNDLE_DIR` | full path of the bundle directory |
| `GBB_KIND` | fault kind, for example `nvidia_xid` |
| `GBB_CODE` | fault code, for example `79` |
| `GBB_GPU` | PCI address of the GPU |
| `GBB_POD_UID` | pod UID of the first candidate (may be empty) |
| `GBB_CONTAINER_ID` | container ID of the first candidate (may be empty) |
| `GBB_SLURM_JOB_ID` | Slurm job ID of the first candidate (may be empty) |
| `GBB_HOSTNAME` | node name |

The hook runs in its own thread with stdin closed. Its output goes to the daemon log. The daemon kills it after `on_incident_timeout_seconds`. At most 4 hooks run at one time. More events are dropped, with a warning in the log. A slow or broken hook never blocks the daemon.

The hook runs as the same user as the daemon, which is root. The bundle has host names, process names and kernel lines. When your hook sends data off the node, you decide what leaves it.

### Slack webhook with curl

`/usr/local/libexec/gbb-slack.sh`:

```sh
#!/bin/sh
set -eu
. /etc/gpu-blackbox/slack.env
[ "$GBB_EVENT" = "opened" ] || exit 0
text="GPU fault ${GBB_KIND} ${GBB_CODE} on ${GBB_HOSTNAME} (${GBB_GPU}), pod ${GBB_POD_UID:-none}, bundle ${GBB_INCIDENT_ID}"
curl -fsS --max-time 10 -X POST -H 'Content-Type: application/json' \
  --data "{\"text\": \"${text}\"}" "$SLACK_WEBHOOK_URL"
```

`/etc/gpu-blackbox/slack.env` has one line, `SLACK_WEBHOOK_URL=...`, and mode `0600`. Do not put the URL in the config file or in `on_incident`. The URL is a secret.

### Upload the bundle to S3 with aws s3 cp

`/usr/local/libexec/gbb-s3.sh`:

```sh
#!/bin/sh
set -eu
[ "$GBB_EVENT" = "closed" ] || exit 0
aws s3 cp --recursive --only-show-errors "$GBB_BUNDLE_DIR" \
  "s3://my-gpu-bundles/${GBB_HOSTNAME}/${GBB_INCIDENT_ID}/"
```

Upload on `closed`, because the bundle is complete then. Give the timeout enough time for the bundle size, for example `on_incident_timeout_seconds = 120`. Use an instance role or a credentials file outside `/home`. The systemd unit sets `ProtectHome=yes`, so `~/.aws` is not visible.

### Hooks in a container

The stock image has no `curl` and no `aws`. For Kubernetes, build your own image from it and add the tools and the script:

```
FROM ghcr.io/sv222/gpu-blackbox:0.1.0
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY gbb-slack.sh /usr/local/libexec/gbb-slack.sh
```

Set `image.repository` and `image.tag` in the chart values to your image. Put secrets in a Kubernetes Secret and pass them with the `env` value.

## node-problem-detector

node-problem-detector (NPD) can show a GPU fault as a node condition and a node event. The file `deploy/npd/gpu-blackbox-monitor.json` is a custom plugin monitor. Every 30 seconds it runs `gpu-blackbox npd-check`.

`npd-check` reads only the state directory. Its exit codes are:

| Exit code | Meaning |
|---|---|
| 0 | OK. No incident of the chosen class opened in the last 15 minutes (an incident whose `until_recovery` holds were all lifted does not count) and no active `boot`, `until_recovery` or `incident` quarantine. The line `GPU ok, daemon starting` also exits 0: the node booted less than 10 minutes ago and `.heartbeat` is still the file of the last boot, so the daemon has not run its first tick yet. After 10 minutes the same state exits 2. |
| 1 | Problem. The output line names the fault, for example `GPU fault: nvidia_xid 79 on 0000:3b:00.0 pod 1a2b3c4d job 4711 bundle 6f1c2a9e-2001`. |
| 2 | Unknown. The state directory cannot be read, `quarantine.json` does not parse (the daemon moves a corrupt file aside when it starts), the daemon heartbeat file `.heartbeat` is older than 5 minutes (daemon down or state dir unwritable), or the state dir has less than 1 MiB free. |

NPD cuts the output at 80 bytes, so the line is short. Parts that are not known are left out.

`npd-check --class hardware` (the default) looks only at hardware incidents, and at hardware triggers that `suppressed.jsonl` shows as dropped in the window. It prints `GPU fault: ...`. `npd-check --class application` looks only at incidents that user programs caused (Xid 13, 31, 43, 45, 61) and prints `GPU app fault: ...`. An `until_recovery` quarantine (Xid 154 reset request, AMD and Intel hang triggers) holds the check, past the 15 minute window, until the daemon sees the recovery. The daemon writes the active `boot` and `until_recovery` GPU quarantines of the current boot to `quarantine.json` in the state dir, and `npd-check` reads that file. When the daemon lifts the entry, `GPUFault` clears on the next `npd-check` run, not 15 minutes later. This holds when every trigger of the incident was an `until_recovery` quarantine on a GPU that is now lifted, and `quarantine.json` is the file of the current boot. `npd-check` takes an entry that is missing from that file as the lift, so it can clear early when the daemon has not written the entry yet or could not write the file (`quarantine_state_write_failed`). An incident with any other trigger still waits for its 15 minute window. The lift depends on the driver logging Xid 154 with the action `None` after the reset (`nvidia-smi -r`). This is not verified on real hardware until the G6 test. If the driver does not log it, the GPU stays held. To clear it by hand: stop the daemon, write `{"boot_id": "<contents of /proc/sys/kernel/random/boot_id>", "entries": []}` into `quarantine.json` in the state dir, and start the daemon. Rebooting also clears it. After a daemon restart in the same boot every `boot` and `until_recovery` entry of `quarantine.json` is restored. The check also reports a GPU that the daemon quarantined for a stalled read (`GPU fault: quarantined 0000:3b:00.0 stalled_read`), which has no incident bundle. Incidents of an earlier boot never hold the check. A quarantine holds only the incident whose own trigger started it, so a hardware quarantine on one GPU does not hold the application check for an incident on another. Alert on `gpu_blackbox_bundle_write_failures_total` as well: when the state dir is full or read-only the daemon cannot write a bundle, and the check can then only show exit 2 by the free-space and heartbeat tests above. When several GPUs are held, the line names all of them, also when they belong to different incidents (the newest held incident first, each GPU once), and `+N` counts the ones that do not fit in 80 bytes. If `quarantine.json` does not parse when the daemon starts, the daemon logs an error, keeps the file as `quarantine.json.corrupt-<unix ms>` in the state dir and starts without its holds; an `until_recovery` hold that the file listed is not restored, so look at the kept file. `GPUFault` clears 15 minutes after an `incident` scope fault; see [Xid classes](xid-classes.md#what-clears-a-quarantine).

The shipped monitor file has two rules. The permanent rule runs the hardware check. When it returns 1, NPD sets the node condition `GPUFault` to `True` with the reason `GPUFaultRecorded`. Drain and remediation controllers watch this condition. The temporary rule runs the application check and sends a node event `GPUApplicationFault`. It never changes the condition, so a user program that crashes with Xid 31 cannot make a controller cordon the node.

For the hardware rule: The message is the output line. When it returns 0, the condition goes back to `False`. See it with `kubectl describe node <node>`.

To install it:

1. Make `gpu-blackbox` and the state directory visible to NPD. The binary path in the monitor is `/usr/local/bin/gpu-blackbox`. The state directory `/var/lib/gpu-blackbox` is readable by root only, so NPD must run as root.
2. Copy the JSON to the NPD config directory, for example `/etc/node-problem-detector/gpu-blackbox-monitor.json`.
3. Add the file to the NPD flag `--config.custom-plugin-monitor`. The flag takes a comma-separated list.

If NPD runs as a pod, mount the host binary and the host state directory into the NPD pod as read-only host paths. Put the JSON into the NPD ConfigMap. The NPD image needs glibc 2.28 or newer to run the binary. If it has none, run NPD on the host with systemd.

## Slurm

Run the daemon on each compute node as a systemd service. The unit is `deploy/systemd/gpu-blackbox.service`:

```
sudo install -m 0644 deploy/systemd/gpu-blackbox.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gpu-blackbox
```

Notes for the unit:

- `ProtectSystem=strict` makes the file system read-only for the daemon. The unit allows writes to the state dir and, if it exists, to `/var/lib/node_exporter/textfile_collector` (`ReadWritePaths=-...`). For another textfile directory, add a drop-in with `ReadWritePaths=/your/dir`.
- The daemon runs as root with only `CAP_SYSLOG`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. It can write into a textfile directory only when root owns it or when the directory is writable for group or others. If `node_exporter` owns the directory with mode 0755, either make it root owned or add a drop-in with `CapabilityBoundingSet=CAP_SYSLOG CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE`.
- `scripts/systemd-smoke.sh <binary>` installs a copy of the unit under another name on a test host, starts it with a textfile directory and checks that the file appears. It needs `sudo` and a systemd host.

Notes for Slurm nodes:

- The daemon reads the cgroup path of each process that holds a GPU. With Slurm cgroup plugins, the path holds the job and step, for example `job_4711/step_0`. The incident then names the Slurm job. This needs `ProctrackType=proctrack/cgroup` in `slurm.conf`.
- To keep rank data of training jobs, set `env_allowlist` in the config. The daemon reads `environ` only when this list is not empty, and it keeps only the listed variable names. A good list is:

```toml
env_allowlist = ["RANK", "LOCAL_RANK", "WORLD_SIZE", "LOCAL_WORLD_SIZE", "GROUP_RANK", "TORCHELASTIC_RUN_ID", "SLURM_JOB_ID", "SLURM_PROCID", "SLURM_LOCALID", "CUDA_VISIBLE_DEVICES", "NCCL_DEBUG_FILE"]
```

- A node with a fault is often drained by hand. The `on_incident` hook can do it for you: `scontrol update nodename="$GBB_HOSTNAME" state=drain reason="gpu-blackbox $GBB_INCIDENT_ID"`. Test this on one node first. A drain after a fault that has no effect on jobs (Xid 13, 31, 43, 45) costs capacity.
