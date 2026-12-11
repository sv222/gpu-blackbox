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

The namespace must allow privileged pods. If your cluster enforces Pod Security Standards, label the namespace with `pod-security.kubernetes.io/enforce=privileged`.

To check what works on your nodes, run `doctor` once instead of the daemon:

```
helm upgrade --install gpu-blackbox ./deploy/helm/gpu-blackbox -n gpu-blackbox --set 'args={doctor}'
```

`doctor` prints its table and exits, so Kubernetes restarts the pod. Read the table with `kubectl logs`, then go back to the default arguments.

## Install with kubectl

`deploy/kubernetes/daemonset.yaml` is the output of `helm template gpu-blackbox deploy/helm/gpu-blackbox` with the default values. It uses the release name `gpu-blackbox` and no namespace, so it goes to the namespace you choose with `-n`.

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
| `privileged: true` | Reading `/proc/<pid>/fd` of other users' processes needs `CAP_SYS_PTRACE`. Reading the kernel log needs `CAP_SYSLOG`. A privileged container also sees the `/dev/nvidia*` nodes and the pstore device `/dev/pmsg0`, and no seccomp or AppArmor profile blocks ptrace. A smaller capability set can work on some clusters, but this chart does not try to guess. |
| hostPath `/var/lib/gpu-blackbox` (read and write) | Bundles must survive a pod restart and a node reboot. This is the only path the daemon writes to. The kubelet creates the top directory with mode `0755`. The daemon creates everything inside it with mode `0700` (directories) and `0600` (files), so only root can read a bundle. |
| hostPath `/dev/kmsg` (read only, `CharDevice`) | The kernel log is the main trigger source. Xid, AER, ring timeout and GPU hang lines come from there. A container has its own `/dev`, so the host device is mounted. |
| hostPath `/sys` (read only) | The daemon reads `/sys/class/drm`, AMD RAS counters, `/sys/class/devcoredump` and the PCI tree. The container's own `/sys` view hides parts of them. |
| ConfigMap at `/etc/gpu-blackbox` (read only) | Holds `config.toml`. It is not a host path. |
| `runtimeClassName: nvidia`, `NVIDIA_VISIBLE_DEVICES=all`, `NVIDIA_DRIVER_CAPABILITIES=utility` | The NVIDIA runtime then mounts `libnvidia-ml.so` into the pod, so the daemon can load NVML. `utility` is the capability for NVML and `nvidia-smi`. |
| No `nvidia.com/gpu` resource request | The pod only observes. It must not take a GPU from the scheduler. With `NVIDIA_VISIBLE_DEVICES=all` it sees all GPUs on the node, and no workload loses a GPU. |
| `automountServiceAccountToken: false` | The daemon makes no API calls. The pod gets no token, and the service account needs no RBAC rules. |

By default the daemon makes no network call and opens no listener. The pod has no `Service`, no probes and no ports. Read the pod logs to see its state.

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
