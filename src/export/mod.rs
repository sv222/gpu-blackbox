use std::path::PathBuf;

use crate::classify::TriggerKind;
use crate::clock::Stamp;
use crate::schema::v1::Incident;

const UNKNOWN_KIND: &str = "unknown";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Opened,
    Closed,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Opened => "opened",
            EventKind::Closed => "closed",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IncidentEvent {
    pub event: EventKind,
    pub incident_id: String,
    pub bundle_dir: PathBuf,
    pub kind: String,
    pub code: Option<u32>,
    pub gpu: Option<String>,
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
    pub at: Stamp,
}

impl IncidentEvent {
    pub fn from_incident(event: EventKind, incident: &Incident, bundle_dir: PathBuf) -> Self {
        let first = incident.triggers.first();
        let candidate = incident.attribution.candidates.first();
        let at = match event {
            EventKind::Opened => incident.opened_at,
            EventKind::Closed => incident.closed_at.unwrap_or(incident.opened_at),
        };
        IncidentEvent {
            event,
            incident_id: incident.incident_id.clone(),
            bundle_dir,
            kind: first.map_or_else(|| UNKNOWN_KIND.to_string(), |t| kind_tag(&t.kind)),
            code: first.and_then(|t| t.code),
            gpu: first
                .and_then(|t| t.gpu_bdf.as_ref())
                .map(|bdf| bdf.as_str().to_string()),
            container_id: candidate.and_then(|c| c.container_id.clone()),
            pod_uid: candidate.and_then(|c| c.pod_uid.clone()),
            at,
        }
    }
}

fn kind_tag(kind: &TriggerKind) -> String {
    if matches!(kind, TriggerKind::NvmlXid { .. }) {
        return "nvidia_xid".to_string();
    }
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.get("kind")?.as_str().map(str::to_string))
        .unwrap_or_else(|| UNKNOWN_KIND.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kind_label_is_the_trigger_tag_used_in_the_bundle() {
        let tag = |kind: TriggerKind| kind_tag(&kind);
        assert_eq!(
            tag(TriggerKind::NvidiaXid {
                code: 79,
                pid: None,
                name: None
            }),
            "nvidia_xid"
        );
        assert_eq!(tag(TriggerKind::NvmlXid { code: 79 }), "nvidia_xid");
        assert_eq!(
            tag(TriggerKind::AmdRingTimeout {
                ring: "sdma0".to_string()
            }),
            "amd_ring_timeout"
        );
        assert_eq!(tag(TriggerKind::PcieAer { fatal: true }), "pcie_aer");
        assert_eq!(tag(TriggerKind::Devcoredump), "devcoredump");
        assert_eq!(tag(TriggerKind::XeHang), "xe_hang");
    }

    #[test]
    fn event_kinds_have_stable_names() {
        assert_eq!(EventKind::Opened.as_str(), "opened");
        assert_eq!(EventKind::Closed.as_str(), "closed");
    }
}
