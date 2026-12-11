use serde::Serialize;

use crate::classify::{Bdf, TriggerKind};
use crate::clock::Stamp;
use crate::kmsg::KmsgRecord;
use crate::scan::devcd::DevcdDump;
use crate::scan::nvidia::NvidiaTable;
use crate::scan::proc::ProcSnapshot;
use crate::scan::ras::RasReading;
use crate::scan::telemetry::GpuTelemetry;
use crate::schema::v1::SourceState;

pub const PARSE_ERROR_CODE: &str = "parse_error";

#[derive(Clone, Debug, PartialEq)]
pub struct NvmlEvent {
    pub bdf: Option<Bdf>,
    pub kind: TriggerKind,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StallRecord {
    pub actor: String,
    pub target: Option<String>,
    pub since: Stamp,
    pub replaced: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Kmsg(KmsgRecord),
    KmsgDrainComplete,
    KmsgIssue { code: String, detail: String },
    Proc(ProcSnapshot),
    Nvidia(NvidiaTable),
    Ras(RasReading),
    Telemetry(Vec<GpuTelemetry>),
    Devcd(DevcdDump),
    Nvml(NvmlEvent),
    Stall(StallRecord),
    SourceState(SourceState),
    Tick,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Envelope {
    pub at: Stamp,
    pub event: Event,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Part<T> {
    Fresh { data: T, age_ms: u64 },
    Stale { age_ms: u64 },
    Missing,
}

impl<T> Part<T> {
    pub fn is_missing(&self) -> bool {
        matches!(self, Part::Missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_serializes_with_state_tag() {
        let fresh = Part::Fresh {
            data: vec![1u8],
            age_ms: 7,
        };
        assert_eq!(
            serde_json::to_string(&fresh).unwrap(),
            r#"{"state":"fresh","data":[1],"age_ms":7}"#
        );
        let stale: Part<Vec<u8>> = Part::Stale { age_ms: 9 };
        assert_eq!(
            serde_json::to_string(&stale).unwrap(),
            r#"{"state":"stale","age_ms":9}"#
        );
        let missing: Part<Vec<u8>> = Part::Missing;
        assert_eq!(
            serde_json::to_string(&missing).unwrap(),
            r#"{"state":"missing"}"#
        );
    }
}
