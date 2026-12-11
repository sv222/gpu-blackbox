use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::classify::{Bdf, FaultClass, TriggerKind};
use crate::clock::Stamp;

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Closed,
    Interrupted,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct NodeInfo {
    pub hostname: String,
    pub boot_id: String,
    pub kernel: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct TriggerRec {
    pub kind: TriggerKind,
    pub code: Option<u32>,
    pub gpu_bdf: Option<Bdf>,
    pub source: Vec<String>,
    pub kmsg_seq: Option<u64>,
    pub kmsg_ts_usec: Option<u64>,
    pub received_at: Stamp,
    pub event_time_us: u64,
    pub backfilled: bool,
    pub raw: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<FaultClass>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Windows {
    pub pre_count: u64,
    pub post_count: u64,
    pub period_ms: u64,
    pub first_at: Option<Stamp>,
    pub last_at: Option<Stamp>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    LinePid,
    Correlation,
    Deduced,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Candidate {
    pub pid: u32,
    pub comm: String,
    pub cmdline: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_uid: Option<u32>,
    pub gpu_bdf: Option<Bdf>,
    pub vram_bytes: Option<u64>,
    pub engines: Option<BTreeMap<String, u64>>,
    pub confidence: Confidence,
    pub via_mps: bool,
    pub first_seen: Stamp,
    pub last_seen: Stamp,
    pub exited_before_trigger: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Unattributed {
    pub gpu: Option<Bdf>,
    pub reason: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Attribution {
    pub candidates: Vec<Candidate>,
    pub unattributed: Vec<Unattributed>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct SourceState {
    pub name: String,
    pub state: String,
    pub detail: Option<String>,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Warning {
    pub code: String,
    pub detail: String,
    pub at: Stamp,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct RedactionCount {
    pub rule: String,
    pub count: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Collection {
    pub sources: Vec<SourceState>,
    pub warnings: Vec<Warning>,
    pub errors: Vec<String>,
    pub redacted: Vec<RedactionCount>,
    pub truncated: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub triggers_dropped: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct QuarantineRec {
    pub target: String,
    pub reason: String,
    pub until: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct FileRec {
    pub name: String,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct Incident {
    pub schema_version: u32,
    pub incident_id: String,
    pub status: IncidentStatus,
    pub pinned: bool,
    pub related_to: Option<String>,
    pub followup_count: u64,
    pub last_followup_at: Option<Stamp>,
    pub suppressed_before: u64,
    pub quarantine: Vec<QuarantineRec>,
    pub opened_at: Stamp,
    pub closed_at: Option<Stamp>,
    pub node: NodeInfo,
    pub triggers: Vec<TriggerRec>,
    pub windows: Windows,
    pub attribution: Attribution,
    pub collection: Collection,
    pub files: Vec<FileRec>,
}
