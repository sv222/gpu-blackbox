# Run gpu-blackbox on Kubernetes

gpu-blackbox runs as a DaemonSet: one pod on each GPU node. The pod writes incident bundles to a host directory, so they survive a pod restart and a node reboot.

You need Kubernetes 1.24 or newer. For NVIDIA nodes you also need the NVIDIA container runtime and a `RuntimeClass` named `nvidia`. The NVIDIA GPU Operator installs both. AMD and Intel nodes need no runtime class.

## Install with Helm

Install from a checkout of the repository:

```
git clone https://github.com/sv222/gpu-blackbox
helm install gpu-blackbox ./gpu-blackbox/deploy/helm/gpu-blackbox --namespace gpu-blackbox --create-namespace
```

The chart is not published to a chart registry. The image is published to `ghcr.io/sv222/gpu-blackbox` on each release tag.

Check that a pod runs on each GPU node:

```
kubectl -n gpu-blackbox get pods -o wide
kubectl -n gpu-blackbox logs ds/gpu-blackbox
```

Both profiles need a namespace that allows privileged pods. If your cluster enforces Pod Security Standards, label the namespace with `pod-security.kubernetes.io/enforce=privileged`. The `unprivileged` profile (section "Unprivileged profile" below) does not remove this need: the pod still uses `hostPID` and hostPath volumes, which `baseline` refuses.

To check what works on your nodes, run `doctor` once instead of the daemon:

```
helm upgrade --install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox --set 'args={doctor}'
```

`doctor` prints its table and exits, so Kubernetes restarts the pod. Read the table with `kubectl logs`, then go back to the default arguments.

## Install with kubectl

`deploy/kubernetes/daemonset.yaml` is the output of `helm template gpu-blackbox deploy/helm/gpu-blackbox` with the default values. It uses the release name `gpu-blackbox` and no namespace, so it goes to the namespace you choose with `-n`. CI renders the chart with Helm v4.3.3 and compares it with this file.

```
kubectl apply -n gpu-blackbox -f https://raw.githubusercontent.com/sv222/gpu-blackbox/main/deploy/kubernetes/daemonset.yaml
```

Edit the file first if your GPU nodes use other labels or a runtime class with another name.

## Values

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `image.tag` | `ghcr.io/sv222/gpu-blackbox`, chart `appVersion` | Image to run. |
| `runtimeClassName` | `nvidia` | Runtime class that gives the pod `libnvidia-ml.so`. Set `""` for AMD, Intel or no NVML. |
| `nodeSelector` | `nvidia.com/gpu.present: "true"` | Which nodes get a pod. GPU Feature Discovery sets this label. |
| `tolerations` | `nvidia.com/gpu` `Exists` | Lets the pod run on tainted GPU nodes. |
| `args` | `run --state-dir /var/lib/gpu-blackbox` | Container arguments. |
| `stateHostPath` | `/var/lib/gpu-blackbox` | Host directory for bundles. |
| `config` | empty | Text of `config.toml`. Keys are in the [README](../README.md#config). |
| `metrics.textfile.enabled` | `false` | Write a Prometheus textfile. See [integrations](integrations.md). |
| `metrics.textfile.hostPath` | `/var/lib/node_exporter/textfile_collector` | Host directory that node-exporter reads. |
| `resources` | 50m CPU and 64Mi memory requests, 512Mi memory limit (fits about 10,000 processes on a node, see [Performance](performance.md)) | Pod resources. |
| `priorityClassName` | `system-node-critical` | The recorder should stay alive when the node is under pressure. |

Set the config from a file:

```
helm upgrade --install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox --set-file config=config.toml
```

A config change restarts the pods. The chart puts a hash of the ConfigMap into a pod annotation.

When `metrics.textfile.enabled` is true, the chart writes the `metrics_textfile` key at the top of the config. Do not set that key in `config` too, because a repeated key is a TOML error.

The state directory in the container is always `/var/lib/gpu-blackbox`. If you change `args`, keep `--state-dir /var/lib/gpu-blackbox`.

## Why the pod needs these privileges

The daemon is a node agent. It reads kernel and host state that a normal container cannot see. Each setting below has one reason. If you remove one, a data source stops working, and `doctor` shows which one.

| Setting | Why |
|---|---|
| `hostPID: true` | The daemon must find out which process holds the GPU. It reads `/proc/<pid>/fd`, `cgroup` and `comm` of the processes on the node. Without `hostPID`, `/proc` shows only the pod's own processes. The pod UID and container ID come from the cgroup path of the host process. |
| `privileged: true` (default profile) | Reading `/proc/<pid>/fd` of other users' processes needs `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. Reading the kernel log needs `CAP_SYSLOG`. These three are all the capabilities the daemon uses. The reason the default is still privileged: the device cgroup of a normal container does not allow the host `/dev/kmsg`, so `open` fails with `Operation not permitted` even with a hostPath mount and `CAP_SYSLOG`. Privileged mode lifts the device cgroup. A privileged container also sees the pstore device `/dev/pmsg0`, and no seccomp or AppArmor profile blocks ptrace. |
| `readOnlyRootFilesystem: true` | The daemon writes only to the state dir (and the textfile dir if enabled). Both are mounted from the host. |
| hostPath `/var/lib/gpu-blackbox` (read and write) | Bundles must survive a pod restart and a node reboot. This is the only path the daemon writes to. The kubelet creates the top directory with mode `0755`. The daemon creates everything inside it with mode `0700` (directories) and `0600` (files), so only root can read a bundle. |
| hostPath `/dev/kmsg` (read only, `CharDevice`) | The kernel log is the main trigger source. Xid, AER, ring timeout and GPU hang lines come from there. A container has its own `/dev`, so the host device is mounted. Not used in the unprivileged profile, where a device plugin gives the device. |
| hostPath `/sys` (read only) | The daemon reads `/sys/class/drm`, AMD RAS counters, `/sys/class/devcoredump` and the PCI tree. The container's own `/sys` view hides parts of them. |
| ConfigMap at `/etc/gpu-blackbox` (read only) | Holds `config.toml`. It is not a host path. |
| `runtimeClassName: nvidia`, `NVIDIA_VISIBLE_DEVICES=all`, `NVIDIA_DRIVER_CAPABILITIES=utility` | The NVIDIA runtime then mounts `libnvidia-ml.so` into the pod, so the daemon can load NVML. `utility` is the capability for NVML and `nvidia-smi`. |
| No `nvidia.com/gpu` resource request | The pod only observes. It must not take a GPU from the scheduler. With `NVIDIA_VISIBLE_DEVICES=all` it sees all GPUs on the node, and no workload loses a GPU. |
| `automountServiceAccountToken: false` | The daemon makes no API calls. The pod gets no token, and the service account needs no RBAC rules. |

By default the daemon makes no network call and opens no listener. The pod has no `Service`, no probes and no ports. Read the pod logs to see its state.

## Unprivileged profile

`--set securityContext.profile=unprivileged` removes privileged mode only:

- `privileged: false`, `allowPrivilegeEscalation: false`
- capabilities: drop `ALL`, add `SYSLOG`, `SYS_PTRACE`, `DAC_READ_SEARCH`
- `readOnlyRootFilesystem: true`
- `seccompProfile: RuntimeDefault`
- `hostPID: true` stays, as in the table above

The profile does not make the pod admissible under Pod Security Standards `baseline`. In a `baseline` namespace the API server refuses the pod with `violates PodSecurity "baseline:latest": non-default capabilities (... "DAC_READ_SEARCH", "SYSLOG", "SYS_PTRACE" ...), host namespaces (hostPID=true), hostPath volumes (volumes "state", "sys")`. The daemon needs all three: the capabilities for `/proc/<pid>/fd` and the kernel log, `hostPID` to see the processes of other pods, and hostPath for the state dir and `/sys`. The only label that admits the pod, with either profile, is:

```
kubectl label namespace gpu-blackbox pod-security.kubernetes.io/enforce=privileged
```

The profile still helps: the container has no privileged mode, no extra device access, a seccomp profile and fewer capabilities than a privileged container.

An unprivileged pod cannot open a hostPath `/dev/kmsg` (see the table). The pod needs the device from a node device plugin that exposes `/dev/kmsg` as an extended resource, for example smarter-device-manager. Set the resource name:

```
helm upgrade --install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox \
  --set securityContext.profile=unprivileged \
  --set kmsgDevice.resourceName=smarter-devices/kmsg
```

The chart adds the resource to `resources.limits` and does not mount the hostPath. The chart fails to render when `kmsgDevice.resourceName` is empty.

If the AppArmor profile of your runtime blocks `ptrace` reads of other pods, set `--set securityContext.appArmorProfileType=Unconfined` (Kubernetes 1.30 or later). On Ubuntu with the Docker and containerd default profile the unprivileged profile read `/proc/<pid>/fd` of other containers without this setting.

The pod can write the state dir only when the host directory belongs to root, because the profile has no `CAP_DAC_OVERRIDE`. The kubelet creates the directory as root with mode 0755.

How this was checked: `scripts/hardened-pod-smoke.sh <binary>` runs the same profile with `docker run` (`--cap-drop ALL`, the three capabilities, `--read-only`, `--device /dev/kmsg`, host PID, default seccomp) and checks that `doctor` shows `kmsg`, `proc_fd` and `state_dir` as `yes` and that the daemon keeps running. The device-plugin step itself was not run on a cluster. NVML in this profile is not tested on a cluster either. The chart keeps `runtimeClassName: nvidia` and the `NVIDIA_VISIBLE_DEVICES` and `NVIDIA_DRIVER_CAPABILITIES` variables in both profiles, so the NVIDIA runtime injects `libnvidia-ml.so` and the device nodes the same way as for any GPU pod, with no privileged mode. If it does not on your nodes, the daemon reports the source `nvml` as unavailable and retries with a back-off. Kernel log triggers keep working. Only NVML events and telemetry are missing. Test it on your own nodes with `doctor` before you roll it out.

A privileged pod can read process data of every pod on the node. The daemon stores only what [Data and privacy](../README.md#data-and-privacy) lists. Bundles are readable by root only.

## Where the bundles are

Bundles are on the node, not in the pod. To read one, use a node debug pod. It mounts the node root file system at `/host`:

```
kubectl debug node/<node> -it --image=debian:bookworm-slim -- ls /host/var/lib/gpu-blackbox/incidents
```

## Nodes without GPUs

For a test on a node without GPUs, clear the runtime class and the node selector:

```
helm install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox --create-namespace \
  --set runtimeClassName= --set nodeSelector=null --set 'args={doctor}'
```

## Uninstall

```
helm uninstall gpu-blackbox -n gpu-blackbox
```

The bundles stay on the nodes. Delete `/var/lib/gpu-blackbox` on each node to remove them. See [Delete stored data](../README.md#delete-stored-data).
