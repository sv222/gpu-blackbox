use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use super::TriggerKind;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
    Trigger,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineScope {
    None,
    Incident,
    UntilRecovery,
    Boot,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Trigger,
    Enrichment,
    Recovery,
    Ignore,
}

#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    Hardware,
    Informational,
    Application,
}

impl FaultClass {
    pub fn as_str(self) -> &'static str {
        match self {
            FaultClass::Hardware => "hardware",
            FaultClass::Informational => "informational",
            FaultClass::Application => "application",
        }
    }

    pub fn is_budgeted(self) -> bool {
        self != FaultClass::Hardware
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub severity: Severity,
    pub quarantine: QuarantineScope,
    pub role: Role,
    pub class: FaultClass,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub trigger_xids: BTreeSet<u32>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub trigger_xids_extra: BTreeSet<u32>,
    pub application_xids: BTreeSet<u32>,
    #[serde(deserialize_with = "merge_xid_quarantine")]
    pub xid_quarantine: BTreeMap<u32, QuarantineScope>,
}

pub const BOOT_XIDS: &[u32] = &[79];
pub const RESET_XIDS: &[u32] = &[119, 120];
pub const INCIDENT_XIDS: &[u32] = &[
    48, 62, 63, 64, 74, 92, 94, 95, 140, 143, 144, 145, 146, 147, 148, 149, 150, 155, 157, 158,
];
pub const APPLICATION_XIDS: &[u32] = &[13, 31, 43, 45, 61];
pub const INFORMATIONAL_XIDS: &[u32] = &[63, 154];
pub const RECOVERY_ACTION_XID: u32 = 154;
pub const NVML_UNKNOWN_XID: u32 = u32::MAX;

fn default_xid_quarantine() -> BTreeMap<u32, QuarantineScope> {
    let mut table = BTreeMap::new();
    for code in BOOT_XIDS {
        table.insert(*code, QuarantineScope::Boot);
    }
    for code in RESET_XIDS {
        table.insert(*code, QuarantineScope::UntilRecovery);
    }
    for code in INCIDENT_XIDS {
        table.insert(*code, QuarantineScope::Incident);
    }
    for code in APPLICATION_XIDS {
        table.insert(*code, QuarantineScope::None);
    }
    table.insert(RECOVERY_ACTION_XID, QuarantineScope::None);
    table
}

fn merge_xid_quarantine<'de, D>(deserializer: D) -> Result<BTreeMap<u32, QuarantineScope>, D::Error>
where
    D: Deserializer<'de>,
{
    let overrides = BTreeMap::<u32, QuarantineScope>::deserialize(deserializer)?;
    let mut table = default_xid_quarantine();
    table.extend(overrides);
    Ok(table)
}

impl Default for PolicyConfig {
    fn default() -> Self {
        let xid_quarantine = default_xid_quarantine();
        PolicyConfig {
            trigger_xids: xid_quarantine.keys().copied().collect(),
            trigger_xids_extra: BTreeSet::new(),
            application_xids: APPLICATION_XIDS.iter().copied().collect(),
            xid_quarantine,
        }
    }
}

fn policy(
    severity: Severity,
    quarantine: QuarantineScope,
    role: Role,
    class: FaultClass,
) -> Policy {
    Policy {
        severity,
        quarantine,
        role,
        class,
    }
}

fn hardware(severity: Severity, quarantine: QuarantineScope, role: Role) -> Policy {
    policy(severity, quarantine, role, FaultClass::Hardware)
}

fn passive(severity: Severity, role: Role) -> Policy {
    policy(
        severity,
        QuarantineScope::None,
        role,
        FaultClass::Informational,
    )
}

impl PolicyConfig {
    pub fn is_trigger_xid(&self, code: u32) -> bool {
        self.trigger_xids.contains(&code) || self.trigger_xids_extra.contains(&code)
    }

    pub fn xid_class(&self, code: u32) -> FaultClass {
        if INFORMATIONAL_XIDS.contains(&code) {
            FaultClass::Informational
        } else if self.application_xids.contains(&code) {
            FaultClass::Application
        } else {
            FaultClass::Hardware
        }
    }
}

fn xid_policy(code: u32, cfg: &PolicyConfig) -> Policy {
    if code == NVML_UNKNOWN_XID {
        hardware(Severity::Trigger, QuarantineScope::Incident, Role::Trigger)
    } else if cfg.is_trigger_xid(code) {
        let quarantine = cfg
            .xid_quarantine
            .get(&code)
            .copied()
            .unwrap_or(QuarantineScope::None);
        policy(
            Severity::Trigger,
            quarantine,
            Role::Trigger,
            cfg.xid_class(code),
        )
    } else {
        passive(Severity::Info, Role::Ignore)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    GpuReset,
    DrainAndReset,
    DrainP2p,
    NodeReboot,
    Unknown,
}

static RECOVERY_CHANGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)recovery action changed from 0x[0-9a-f]+ \([^)]*\) to 0x[0-9a-f]+ \(([^)]*)\)")
        .expect("recovery action pattern is valid")
});

pub fn parse_recovery_action(message: &str) -> Option<RecoveryAction> {
    let text = RECOVERY_CHANGE.captures(message)?[1].to_ascii_lowercase();
    let action = if text.contains("reboot") {
        RecoveryAction::NodeReboot
    } else if text.contains("drain") && text.contains("reset") {
        RecoveryAction::DrainAndReset
    } else if text.contains("drain") {
        RecoveryAction::DrainP2p
    } else if text.contains("reset") {
        RecoveryAction::GpuReset
    } else if text.contains("none") {
        RecoveryAction::None
    } else {
        RecoveryAction::Unknown
    };
    Some(action)
}

pub fn refine_recovery_action(base: Policy, message: &str, cfg: &PolicyConfig) -> Policy {
    let configured = cfg.xid_quarantine.get(&RECOVERY_ACTION_XID).copied();
    if base.role != Role::Trigger || configured != Some(QuarantineScope::None) {
        return base;
    }
    let Some(action) = parse_recovery_action(message) else {
        return base;
    };
    let (quarantine, class) = match action {
        RecoveryAction::None => (QuarantineScope::None, FaultClass::Informational),
        RecoveryAction::GpuReset | RecoveryAction::DrainAndReset => {
            (QuarantineScope::UntilRecovery, FaultClass::Hardware)
        }
        RecoveryAction::DrainP2p => (QuarantineScope::Incident, FaultClass::Hardware),
        RecoveryAction::NodeReboot | RecoveryAction::Unknown => {
            (QuarantineScope::Boot, FaultClass::Hardware)
        }
    };
    Policy {
        quarantine,
        class,
        ..base
    }
}

pub fn policy_for(kind: &TriggerKind, cfg: &PolicyConfig) -> Policy {
    use QuarantineScope as Q;
    use Severity as S;
    match kind {
        TriggerKind::NvidiaXid { code, .. } | TriggerKind::NvmlXid { code } => {
            xid_policy(*code, cfg)
        }
        TriggerKind::AmdRingTimeout { .. }
        | TriggerKind::AmdResetBegin
        | TriggerKind::I915Hang { .. }
        | TriggerKind::XeHang => hardware(S::Trigger, Q::UntilRecovery, Role::Trigger),
        TriggerKind::AmdResetDone | TriggerKind::IntelResetDone => passive(S::Info, Role::Recovery),
        TriggerKind::AmdProcessInfo { .. } => passive(S::Info, Role::Enrichment),
        TriggerKind::AmdRas { .. } | TriggerKind::AmdRasCounter { .. } | TriggerKind::NvmlDbe => {
            hardware(S::Trigger, Q::Incident, Role::Trigger)
        }
        TriggerKind::PcieAer { fatal: true } => hardware(S::Trigger, Q::Boot, Role::Trigger),
        TriggerKind::PcieAer { fatal: false } => passive(S::Warn, Role::Ignore),
        TriggerKind::Devcoredump => hardware(S::Trigger, Q::None, Role::Trigger),
    }
}
