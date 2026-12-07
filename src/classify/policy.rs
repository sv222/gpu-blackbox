use std::collections::{BTreeMap, BTreeSet};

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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub severity: Severity,
    pub quarantine: QuarantineScope,
    pub role: Role,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub trigger_xids: BTreeSet<u32>,
    #[serde(deserialize_with = "merge_xid_quarantine")]
    pub xid_quarantine: BTreeMap<u32, QuarantineScope>,
}

pub const BOOT_XIDS: [u32; 4] = [79, 119, 120, 154];
pub const INCIDENT_XIDS: [u32; 8] = [48, 62, 63, 64, 74, 92, 94, 95];
pub const NONE_XIDS: [u32; 5] = [13, 31, 43, 45, 61];

fn default_xid_quarantine() -> BTreeMap<u32, QuarantineScope> {
    let mut table = BTreeMap::new();
    for code in BOOT_XIDS {
        table.insert(code, QuarantineScope::Boot);
    }
    for code in INCIDENT_XIDS {
        table.insert(code, QuarantineScope::Incident);
    }
    for code in NONE_XIDS {
        table.insert(code, QuarantineScope::None);
    }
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
            xid_quarantine,
        }
    }
}

fn policy(severity: Severity, quarantine: QuarantineScope, role: Role) -> Policy {
    Policy {
        severity,
        quarantine,
        role,
    }
}

fn xid_policy(code: u32, cfg: &PolicyConfig) -> Policy {
    if cfg.trigger_xids.contains(&code) {
        let quarantine = cfg
            .xid_quarantine
            .get(&code)
            .copied()
            .unwrap_or(QuarantineScope::None);
        policy(Severity::Trigger, quarantine, Role::Trigger)
    } else {
        policy(Severity::Info, QuarantineScope::None, Role::Ignore)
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
        | TriggerKind::XeHang => policy(S::Trigger, Q::UntilRecovery, Role::Trigger),
        TriggerKind::AmdResetDone | TriggerKind::IntelResetDone => {
            policy(S::Info, Q::None, Role::Recovery)
        }
        TriggerKind::AmdProcessInfo { .. } => policy(S::Info, Q::None, Role::Enrichment),
        TriggerKind::AmdRas { .. } | TriggerKind::AmdRasCounter { .. } | TriggerKind::NvmlDbe => {
            policy(S::Trigger, Q::Incident, Role::Trigger)
        }
        TriggerKind::PcieAer { fatal: true } => policy(S::Trigger, Q::Boot, Role::Trigger),
        TriggerKind::PcieAer { fatal: false } => policy(S::Warn, Q::None, Role::Ignore),
        TriggerKind::Devcoredump => policy(S::Trigger, Q::None, Role::Trigger),
    }
}
