# Default trigger Xids

The default trigger set, the fault class of each code and the NVIDIA catalog entry behind it are in [xid-classes.md](xid-classes.md). A code that is not a trigger is classified as info and only reaches the kmsg tail. Add codes with `trigger_xids_extra` in the config.

Quarantine scopes for the defaults: `none` for 13, 31, 43, 45, 61 and 154 (154 follows the new recovery action, see xid-classes.md). `boot` for 79. `until_recovery` for 119, 120. `incident` for 48, 62, 63, 64, 74, 92, 94, 95, 140, 143, 144 to 150, 155, 157, 158.

# Other kinds

| Kind | Severity | Quarantine | Role |
|---|---|---|---|
| AmdRingTimeout, AmdResetBegin, I915Hang, XeHang | trigger, hardware | until_recovery | trigger |
| AmdResetDone, IntelResetDone | info | none | recovery |
| AmdProcessInfo | info | none | enrichment |
| AmdRasCounter, AmdRas, NvmlDbe | trigger | incident | trigger |
| PcieAer fatal | trigger | boot | trigger |
| PcieAer non-fatal | warn | none | ignore |
| Devcoredump | trigger | none | trigger |
| NvmlXid | same as NvidiaXid with the same code. An event without a numeric code is a hardware trigger with code 4294967295. | | |

Corrected PCIe AER lines are not classified.

## Fatal PCIe AER and GPUs

A fatal AER line is mapped to GPUs by the error source, not by the port that reported it.

- The source is the BDF in `received from <BDF>` or `received: <BDF>`. On kernels before 4.17 it is `received: id=XXXX`, read as `bus<<8 | devfn` in domain 0000. The reporting port (`DEVICE=` or the text before `AER:`) is used only when the line names no source.
- A GPU matches when the source is the GPU or one of the upstream PCI ports above it. The port chains are in `gpu_pci_paths` in `environment.json`. They are read once at startup. A GPU that the daemon already knows matches when it is the source. A fatal AER through an upstream port of a GPU added later is not matched.
- No match gives no trigger and a warning. The warning is `pcie_aer_non_gpu` only when the line names a source, the source differs from the reporting port, and the PCI topology was read. Every other no-match gives `pcie_aer_unmapped`, for example no topology, an unknown device, or a port that reports an error about itself.

AmdRasCounter is matched only on the verified amdgpu_umc.c string "N uncorrectable hardware errors detected in <BLOCK> block" (optionally "and M deferred hardware errors"). Correctable lines and other RAS wording are not classified. The AmdRas kind is kept in the enum but the classifier does not emit it.
