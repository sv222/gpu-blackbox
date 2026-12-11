use serde::Serialize;

use crate::classify::policy::NVML_UNKNOWN_XID;
use crate::classify::{FaultClass, PolicyConfig, TriggerKind, policy_for};
use crate::schema::v1::TriggerRec;

pub const XID_CATALOG_URL: &str = "https://docs.nvidia.com/deploy/xid-errors/";

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub title: String,
    pub meaning: String,
    pub likely_cause: String,
    pub next_action: String,
    pub known: bool,
}

struct XidRow {
    code: u32,
    title: &'static str,
    meaning: &'static str,
    cause: &'static str,
    action: &'static str,
}

const XIDS: &[XidRow] = &[
    XidRow {
        code: 13,
        title: "Graphics engine exception",
        meaning: "An app made an illegal GPU operation, such as an out-of-bounds access or an illegal instruction. Rarely a driver or hardware bug.",
        cause: "application",
        action: "Restart the app. Run it under Compute Sanitizer or cuda-gdb. If many different apps fail the same way, suspect the driver or hardware and ask NVIDIA.",
    },
    XidRow {
        code: 31,
        title: "GPU memory page fault",
        meaning: "The GPU memory unit blocked an illegal address access.",
        cause: "application",
        action: "Restart the app and debug it with Compute Sanitizer. If that finds nothing, report a bug to NVIDIA. A driver or hardware cause is possible but rare.",
    },
    XidRow {
        code: 43,
        title: "GPU stopped processing",
        meaning: "A channel did not finish its work and the driver reset it.",
        cause: "application",
        action: "Restart the app. If it repeats on many apps, check the driver version and contact NVIDIA support.",
    },
    XidRow {
        code: 45,
        title: "Preemptive channel removal",
        meaning: "The driver tore down GPU work after an app was aborted or killed, after a GPU reset, or after an earlier error.",
        cause: "application",
        action: "Often harmless. If it follows another Xid, act on that Xid first.",
    },
    XidRow {
        code: 48,
        title: "Double-bit ECC error",
        meaning: "The GPU found a memory error that ECC cannot correct. The app that used the memory also gets an error.",
        cause: "hardware",
        action: "Reset the GPU or reboot the node to clear it. Check `nvidia-smi -q -d ECC`. If it repeats or an SRAM threshold is exceeded, follow the RMA flow and contact NVIDIA support.",
    },
    XidRow {
        code: 61,
        title: "Internal microcontroller breakpoint or warning",
        meaning: "The current NVIDIA catalog lists this code as unused. Older drivers used it for an internal microcontroller event.",
        cause: "unknown",
        action: "If it repeats, attach this bundle and contact your hardware vendor.",
    },
    XidRow {
        code: 62,
        title: "Internal microcontroller halt",
        meaning: "A microcontroller on the GPU (the PMU) halted.",
        cause: "hardware",
        action: "Reset the GPU. If it returns, drain the node and contact NVIDIA support.",
    },
    XidRow {
        code: 63,
        title: "Memory row remapping event",
        meaning: "The GPU recorded a memory error and remapped a row. Older GPUs retire a page instead. NVIDIA lists the immediate and the investigatory action as ignore.",
        cause: "informational",
        action: "No action now. Check `nvidia-smi -q -d ROW_REMAPPER`. A pending remap needs a GPU reset to take effect. Xid 64 or Xid 140 means the remap failed or the pages could not be handled.",
    },
    XidRow {
        code: 64,
        title: "Memory row remapping failure",
        meaning: "The GPU could not record a row remap or a page retirement.",
        cause: "hardware",
        action: "Reset the GPU. If it repeats, drain the node and contact NVIDIA support about an RMA.",
    },
    XidRow {
        code: 68,
        title: "NVDEC0 exception",
        meaning: "Video decoder engine 0 reported an error.",
        cause: "application",
        action: "Restart the app. If it repeats with valid input, contact NVIDIA support.",
    },
    XidRow {
        code: 69,
        title: "Graphics engine class error",
        meaning: "An app sent a graphics method that the engine rejected.",
        cause: "application",
        action: "Restart the app. Check the app and the CUDA version.",
    },
    XidRow {
        code: 74,
        title: "NVLink error",
        meaning: "A problem on an NVLink between this GPU and another GPU or an NVSwitch. The device at the other end can be the cause.",
        cause: "interconnect",
        action: "Reset the GPU or reboot the node. Check `nvidia-smi nvlink` on this GPU and on its peers. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 79,
        title: "GPU has fallen off the bus",
        meaning: "The driver can no longer reach the GPU over PCI Express. Often a failed PCIe link, sometimes failing GPU hardware.",
        cause: "hardware",
        action: "Drain the node and reboot it. Check the PCIe link and the system event log. If it repeats, contact your hardware vendor.",
    },
    XidRow {
        code: 92,
        title: "High single-bit ECC error rate",
        meaning: "The GPU corrected many single-bit memory errors in a short time.",
        cause: "hardware",
        action: "No immediate action. Watch the counts with `nvidia-smi -q -d ECC`. Contact NVIDIA support if the rate stays high.",
    },
    XidRow {
        code: 94,
        title: "Contained memory error",
        meaning: "A memory error hit one app only. The driver contained it.",
        cause: "hardware",
        action: "Restart the affected app. Reset the GPU when it is convenient. Xid 45 can follow.",
    },
    XidRow {
        code: 95,
        title: "Uncontained memory error",
        meaning: "A memory error may have affected several apps on the GPU.",
        cause: "hardware",
        action: "Stop work on the GPU, drain the node and reset the GPU before new jobs start.",
    },
    XidRow {
        code: 119,
        title: "GSP RPC timeout",
        meaning: "The GPU system processor (GSP) did not answer a driver call in time.",
        cause: "driver",
        action: "Reset the GPU or power cycle the node. If it comes back, follow the NVIDIA GPU debug guidelines and check the driver and firmware versions.",
    },
    XidRow {
        code: 120,
        title: "GSP error",
        meaning: "Code running on the GSP core of the GPU reported an error.",
        cause: "driver",
        action: "Reset the GPU or power cycle the node. If it comes back, follow the NVIDIA GPU debug guidelines and check the driver and firmware versions.",
    },
    XidRow {
        code: 140,
        title: "Unrecovered ECC error escape",
        meaning: "The GPU saw uncorrectable memory errors in a way that stopped the driver from remapping or retiring the pages.",
        cause: "hardware",
        action: "Reset the GPU. If it persists, contact your hardware vendor.",
    },
    XidRow {
        code: 143,
        title: "GPU initialization error",
        meaning: "The GPU did not initialize correctly.",
        cause: "hardware",
        action: "Reset the GPU. If it persists, contact your hardware vendor.",
    },
    XidRow {
        code: 144,
        title: "NVLink5 SAW error",
        meaning: "The GPU reported an NVLink error in the SAW unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 145,
        title: "NVLink5 RLW error",
        meaning: "The GPU reported an NVLink error in the RLW unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 146,
        title: "NVLink5 TLW error",
        meaning: "The GPU reported an NVLink error in the TLW unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 147,
        title: "NVLink5 TREX error",
        meaning: "The GPU reported an NVLink error in the TREX unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 148,
        title: "NVLink5 NVLPW_CTRL error",
        meaning: "The GPU reported an NVLink error in the NVLPW_CTRL unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 149,
        title: "NVLink5 NETIR error",
        meaning: "The GPU reported an NVLink error in the NETIR unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 150,
        title: "NVLink5 MSE error",
        meaning: "The GPU reported an NVLink error in the MSE unit. NVIDIA decodes these Xids from the intrInfo and errorStatus values in the log line: a non-fatal row is ignorable, a fatal row needs a GPU reset.",
        cause: "hardware",
        action: "Read the intrInfo and errorStatus values in the log line and decode them with the NVIDIA Xid 144-150 table. A fatal error needs a GPU reset. If it repeats after a reset, contact your hardware vendor.",
    },
    XidRow {
        code: 154,
        title: "GPU recovery action changed",
        meaning: "Information only. The GPU names the recovery it now needs because of another Xid: none, drain P2P, drain and reset, GPU reset or node reboot.",
        cause: "see the Xid that came first",
        action: "Read the new action in the log line and do it. Then handle the Xid that came first.",
    },
    XidRow {
        code: 155,
        title: "NVLink software-defined error",
        meaning: "The driver raised a software-defined NVLink error. NVIDIA lists a GPU reset as the immediate action.",
        cause: "hardware",
        action: "Reset the GPU. Check `nvidia-smi nvlink` on this GPU and on its peers. If it repeats, contact your hardware vendor.",
    },
    XidRow {
        code: 157,
        title: "Resource retirement failure",
        meaning: "The GPU could not retire a memory resource, because no repair resources are left. Workloads can still run, but the same error can come back.",
        cause: "hardware",
        action: "Watch for repeats. Drain the node and contact NVIDIA support about an RMA if it persists.",
    },
    XidRow {
        code: 158,
        title: "GPU fatal timeout",
        meaning: "The GPU hit a fatal timeout.",
        cause: "hardware",
        action: "Reset the GPU. If it persists, contact your hardware vendor.",
    },
];

pub fn xid_codes() -> impl Iterator<Item = u32> {
    XIDS.iter().map(|r| r.code)
}

pub fn xid_fault(code: u32) -> Fault {
    if code == NVML_UNKNOWN_XID {
        return Fault {
            title: "NVML critical Xid event".to_string(),
            meaning: "NVML reported a critical Xid event but gave no Xid number.".to_string(),
            likely_cause: "unknown".to_string(),
            next_action: format!(
                "Read the kernel log for the matching Xid line and look it up in the NVIDIA Xid catalog at {XID_CATALOG_URL}. Attach this bundle to the vendor ticket."
            ),
            known: false,
        };
    }
    match XIDS.iter().find(|r| r.code == code) {
        Some(row) => Fault {
            title: format!("Xid {code}: {}", row.title),
            meaning: row.meaning.to_string(),
            likely_cause: row.cause.to_string(),
            next_action: row.action.to_string(),
            known: true,
        },
        None => Fault {
            title: format!("Xid {code}"),
            meaning: "This code is not in the built-in table.".to_string(),
            likely_cause: "unknown".to_string(),
            next_action: format!(
                "Look up Xid {code} in the NVIDIA Xid catalog at {XID_CATALOG_URL} and attach this bundle to the vendor ticket."
            ),
            known: false,
        },
    }
}

fn generic(title: &str, meaning: &str, cause: &str, action: &str) -> Fault {
    Fault {
        title: title.to_string(),
        meaning: meaning.to_string(),
        likely_cause: cause.to_string(),
        next_action: action.to_string(),
        known: true,
    }
}

pub fn kind_name(kind: &TriggerKind) -> &'static str {
    match kind {
        TriggerKind::NvidiaXid { .. } => "nvidia_xid",
        TriggerKind::AmdRingTimeout { .. } => "amd_ring_timeout",
        TriggerKind::AmdProcessInfo { .. } => "amd_process_info",
        TriggerKind::AmdResetBegin => "amd_reset_begin",
        TriggerKind::AmdResetDone => "amd_reset_done",
        TriggerKind::AmdRas { .. } => "amd_ras",
        TriggerKind::I915Hang { .. } => "i915_hang",
        TriggerKind::XeHang => "xe_hang",
        TriggerKind::IntelResetDone => "intel_reset_done",
        TriggerKind::PcieAer { .. } => "pcie_aer",
        TriggerKind::AmdRasCounter { .. } => "amd_ras_counter",
        TriggerKind::Devcoredump => "devcoredump",
        TriggerKind::NvmlXid { .. } => "nvml_xid",
        TriggerKind::NvmlDbe => "nvml_dbe",
    }
}

pub fn kind_code(kind: &TriggerKind) -> Option<u32> {
    match kind {
        TriggerKind::NvidiaXid { code, .. } | TriggerKind::NvmlXid { code } => Some(*code),
        _ => None,
    }
}

pub fn family(kind: &TriggerKind) -> &'static str {
    match kind {
        TriggerKind::NvmlXid { .. } => "nvidia_xid",
        other => kind_name(other),
    }
}

pub fn is_nvidia(kind: &TriggerKind) -> bool {
    matches!(
        kind,
        TriggerKind::NvidiaXid { .. } | TriggerKind::NvmlXid { .. } | TriggerKind::NvmlDbe
    )
}

pub fn trigger_class(rec: &TriggerRec) -> FaultClass {
    rec.class
        .unwrap_or_else(|| policy_for(&rec.kind, &PolicyConfig::default()).class)
}

pub fn is_hardware(kind: &TriggerKind) -> bool {
    matches!(kind, TriggerKind::PcieAer { fatal: true })
        || fault_for(kind).likely_cause == "hardware"
}

pub fn is_amd(kind: &TriggerKind) -> bool {
    matches!(
        kind,
        TriggerKind::AmdRingTimeout { .. }
            | TriggerKind::AmdProcessInfo { .. }
            | TriggerKind::AmdResetBegin
            | TriggerKind::AmdResetDone
            | TriggerKind::AmdRas { .. }
            | TriggerKind::AmdRasCounter { .. }
    )
}

pub fn is_intel(kind: &TriggerKind) -> bool {
    matches!(
        kind,
        TriggerKind::I915Hang { .. } | TriggerKind::XeHang | TriggerKind::IntelResetDone
    )
}

pub fn label(kind: &TriggerKind) -> String {
    match kind {
        TriggerKind::NvmlXid { code } if *code == NVML_UNKNOWN_XID => {
            "NVML critical Xid event (no code)".to_string()
        }
        TriggerKind::NvidiaXid { code, .. } | TriggerKind::NvmlXid { code } => {
            format!("NVIDIA Xid {code}")
        }
        TriggerKind::AmdRingTimeout { ring } => format!("AMD ring timeout ({ring})"),
        TriggerKind::AmdProcessInfo { .. } => "AMD process info".to_string(),
        TriggerKind::AmdResetBegin => "AMD GPU reset started".to_string(),
        TriggerKind::AmdResetDone => "AMD GPU reset finished".to_string(),
        TriggerKind::AmdRas { .. } => "AMD RAS error".to_string(),
        TriggerKind::I915Hang { .. } => "Intel i915 GPU hang".to_string(),
        TriggerKind::XeHang => "Intel Xe GPU hang".to_string(),
        TriggerKind::IntelResetDone => "Intel GPU reset finished".to_string(),
        TriggerKind::PcieAer { fatal: true } => "Fatal PCIe AER error".to_string(),
        TriggerKind::PcieAer { fatal: false } => "Non-fatal PCIe AER error".to_string(),
        TriggerKind::AmdRasCounter { block, .. } => {
            format!("AMD RAS uncorrectable errors ({block} block)")
        }
        TriggerKind::Devcoredump => "Device core dump".to_string(),
        TriggerKind::NvmlDbe => "NVML double-bit ECC error".to_string(),
    }
}

pub fn fault_for(kind: &TriggerKind) -> Fault {
    match kind {
        TriggerKind::NvidiaXid { code, .. } | TriggerKind::NvmlXid { code } => xid_fault(*code),
        TriggerKind::NvmlDbe => generic(
            "NVML double-bit ECC error",
            "NVML reported an ECC error that the GPU cannot correct. It is the same condition as Xid 48.",
            "hardware",
            "Reset the GPU or reboot the node. Check `nvidia-smi -q -d ECC`. If it repeats, contact NVIDIA support about an RMA.",
        ),
        TriggerKind::AmdRingTimeout { .. } => generic(
            "AMD ring timeout",
            "The amdgpu driver waited too long for a job on a GPU ring and usually resets the GPU.",
            "application, driver or hardware",
            "Check which process held the GPU. Look for a finished GPU reset after this event. If it repeats on one GPU, drain the node and contact your hardware vendor.",
        ),
        TriggerKind::AmdResetBegin => generic(
            "AMD GPU reset started",
            "The amdgpu driver started a GPU reset, usually after a ring timeout.",
            "see the event that came first",
            "Wait for the reset to finish. Check the events before it for the cause.",
        ),
        TriggerKind::AmdResetDone => generic(
            "AMD GPU reset finished",
            "The amdgpu driver finished a GPU reset.",
            "see the event that came first",
            "Check that jobs on the GPU recovered. Check the events before it for the cause.",
        ),
        TriggerKind::AmdProcessInfo { .. } => generic(
            "AMD process information",
            "The driver named the process that was on the GPU at a fault.",
            "see the event that came first",
            "Use it with the candidates table.",
        ),
        TriggerKind::AmdRas { .. } | TriggerKind::AmdRasCounter { .. } => generic(
            "AMD RAS uncorrectable error",
            "An amdgpu hardware block reported errors that it cannot correct.",
            "hardware",
            "Drain the node. Read the RAS files under /sys/class/drm/card*/device/ras/. Reset the GPU or reboot. If it repeats, contact your hardware vendor.",
        ),
        TriggerKind::I915Hang { .. } | TriggerKind::XeHang => generic(
            "Intel GPU hang",
            "The Intel graphics driver found a hung GPU job and reset the engine.",
            "application or driver",
            "Check which process held the GPU. Keep the device core dump if one exists. If it repeats across apps, update the kernel and firmware and contact the vendor.",
        ),
        TriggerKind::IntelResetDone => generic(
            "Intel GPU reset finished",
            "The Intel graphics driver finished a GPU reset.",
            "see the event that came first",
            "Check that jobs on the GPU recovered. Check the events before it for the cause.",
        ),
        TriggerKind::PcieAer { fatal } => generic(
            if *fatal {
                "Fatal PCIe error"
            } else {
                "Non-fatal PCIe error"
            },
            "The PCI Express advanced error reporting (AER) logged an error on the link of the GPU or a port above it.",
            "interconnect",
            "Check the PCIe link with `lspci -vv` and the system event log. Reseat the GPU or the riser if it repeats, then contact your hardware vendor.",
        ),
        TriggerKind::Devcoredump => generic(
            "Device core dump",
            "The driver saved a core dump of the device after a fault.",
            "driver or hardware",
            "Attach the dump files in the bundle to the vendor ticket.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::PolicyConfig;

    #[test]
    fn every_default_trigger_xid_has_a_row() {
        for code in PolicyConfig::default().trigger_xids {
            assert!(xid_fault(code).known, "Xid {code} has no row");
        }
    }

    #[test]
    fn the_planned_common_codes_have_rows() {
        for code in [
            13, 31, 43, 45, 48, 61, 62, 63, 64, 68, 69, 74, 79, 92, 94, 95, 119, 120, 140, 154,
        ] {
            assert!(xid_fault(code).known, "Xid {code} has no row");
        }
    }

    #[test]
    fn rows_are_sorted_and_unique() {
        let codes: Vec<u32> = xid_codes().collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn hardware_means_a_hardware_cause_or_a_fatal_aer() {
        let nvidia = |code| TriggerKind::NvidiaXid {
            code,
            pid: None,
            name: None,
        };
        assert!(is_hardware(&nvidia(79)));
        assert!(is_hardware(&nvidia(48)));
        assert!(!is_hardware(&nvidia(13)));
        assert!(!is_hardware(&nvidia(63)));
        assert!(!is_hardware(&nvidia(154)));
        assert!(!is_hardware(&nvidia(74)));
        assert!(!is_hardware(&nvidia(9999)));
        assert!(is_hardware(&TriggerKind::NvmlXid { code: 95 }));
        assert!(is_hardware(&TriggerKind::NvmlDbe));
        assert!(is_hardware(&TriggerKind::AmdRas {
            detail: String::new()
        }));
        assert!(is_hardware(&TriggerKind::AmdRasCounter {
            block: "umc".to_string(),
            ue_delta: 1
        }));
        assert!(is_hardware(&TriggerKind::PcieAer { fatal: true }));
        assert!(!is_hardware(&TriggerKind::PcieAer { fatal: false }));
        assert!(!is_hardware(&TriggerKind::AmdRingTimeout {
            ring: "sdma0".to_string()
        }));
        assert!(!is_hardware(&TriggerKind::XeHang));
    }

    #[test]
    fn an_unknown_code_is_said_to_be_unknown() {
        let fault = xid_fault(9999);
        assert!(!fault.known);
        assert_eq!(fault.likely_cause, "unknown");
        assert!(fault.next_action.contains(XID_CATALOG_URL));
    }
}
