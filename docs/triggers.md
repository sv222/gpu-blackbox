# Default trigger Xids

Every code below is in `PolicyConfig::default().trigger_xids`. A code not listed is classified as info and only reaches the kmsg tail. Quarantine scope is the default from the design spec, section 5.2.

Source for all codes: NVIDIA Xid catalog, https://docs.nvidia.com/deploy/xid-errors/index.html (anchor per code: `#xid-<code>`).

| Xid | Quarantine | Meaning | Source |
|---|---|---|---|
| 13 | none | Graphics engine exception, application fault | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-13 |
| 31 | none | GPU memory page fault, application fault | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-31 |
| 43 | none | GPU stopped processing, application-level | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-43 |
| 45 | none | Robust channel preemptive removal, application-level | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-45 |
| 48 | incident | Double bit ECC error | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-48 |
| 61 | none | Internal microcontroller breakpoint or warning | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-61 |
| 62 | incident | Internal microcontroller halt | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-62 |
| 63 | incident | ECC page retirement or row remapping recorded | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-63 |
| 64 | incident | ECC page retirement or row remapper failure | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-64 |
| 74 | incident | NVLink error | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-74 |
| 79 | boot | GPU has fallen off the bus (k8s-device-plugin#2038) | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-79 |
| 92 | incident | High single-bit ECC error rate | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-92 |
| 94 | incident | Contained ECC error | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-94 |
| 95 | incident | Uncontained ECC error | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-95 |
| 119 | boot | GSP RPC timeout (vllm#40652) | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-119 |
| 120 | boot | GSP error | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-120 |
| 154 | boot | GPU recovery action changed (vllm#40652) | https://docs.nvidia.com/deploy/xid-errors/index.html#xid-154 |

# Other kinds

| Kind | Severity | Quarantine | Role |
|---|---|---|---|
| AmdRingTimeout, AmdResetBegin, I915Hang, XeHang | trigger | until_recovery | trigger |
| AmdResetDone, IntelResetDone | info | none | recovery |
| AmdProcessInfo | info | none | enrichment |
| AmdRasCounter, AmdRas, NvmlDbe | trigger | incident | trigger |
| PcieAer fatal | trigger | boot | trigger |
| PcieAer non-fatal | warn | none | ignore |
| Devcoredump | trigger | none | trigger |
| NvmlXid | same as NvidiaXid with the same code | | |

Corrected PCIe AER lines are not classified.

## Fatal PCIe AER and GPUs

A fatal AER line is mapped to GPUs by the error source, not by the port that reported it.

- The source is the BDF in `received from <BDF>` or `received: <BDF>`. On kernels before 4.17 it is `received: id=XXXX`, read as `bus<<8 | devfn` in domain 0000. The reporting port (`DEVICE=` or the text before `AER:`) is used only when the line names no source.
- A GPU matches when the source is the GPU or one of the upstream PCI ports above it. The port chains are in `gpu_pci_paths` in `environment.json`. They are read once at startup. A GPU that the daemon already knows matches when it is the source. A fatal AER through an upstream port of a GPU added later is not matched.
- No match gives no trigger and a warning. The warning is `pcie_aer_non_gpu` only when the line names a source, the source differs from the reporting port, and the PCI topology was read. Every other no-match gives `pcie_aer_unmapped`, for example no topology, an unknown device, or a port that reports an error about itself.

AmdRasCounter is matched only on the verified amdgpu_umc.c string "N uncorrectable hardware errors detected in <BLOCK> block" (optionally "and M deferred hardware errors"). Correctable lines and other RAS wording are not classified. The AmdRas kind is kept in the enum but the classifier does not emit it.
