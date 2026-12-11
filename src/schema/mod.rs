pub mod v1;

pub use v1::*;

pub const SCHEMA_VERSION: u32 = 1;

pub fn schema_json() -> String {
    let schema = schemars::schema_for!(Incident);
    let mut text = serde_json::to_string_pretty(&schema).expect("schema serializes to JSON");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::Bdf;
    use crate::clock::Stamp;

    fn stamp(mono_us: u64, wall_ms: i64) -> Stamp {
        Stamp { mono_us, wall_ms }
    }

    fn sample_incident() -> Incident {
        Incident {
            schema_version: SCHEMA_VERSION,
            incident_id: "a1b2c3d4-1234".into(),
            status: IncidentStatus::Closed,
            pinned: true,
            related_to: Some("a1b2c3d4-1000".into()),
            followup_count: 2,
            last_followup_at: Some(stamp(9_000_000, 1_700_000_009_000)),
            suppressed_before: 1,
            quarantine: vec![QuarantineRec {
                target: "0000:3b:00.0".into(),
                reason: "xid 79".into(),
                until: "boot".into(),
            }],
            opened_at: stamp(1_000_000, 1_700_000_001_000),
            closed_at: Some(stamp(12_000_000, 1_700_000_012_000)),
            node: NodeInfo {
                hostname: "gpu01".into(),
                boot_id: "a1b2c3d4-0000-0000-0000-000000000000".into(),
                kernel: "6.8.0".into(),
            },
            triggers: vec![TriggerRec {
                kind: crate::classify::TriggerKind::NvidiaXid {
                    code: 79,
                    pid: Some(42),
                    name: None,
                },
                code: Some(79),
                gpu_bdf: Bdf::parse("0000:3b:00.0"),
                source: vec!["kmsg".into(), "nvml".into()],
                kmsg_seq: Some(1234),
                kmsg_ts_usec: Some(55_000_000),
                received_at: stamp(1_000_000, 1_700_000_001_000),
                event_time_us: 55_000_000,
                backfilled: false,
                raw: vec!["NVRM: Xid (PCI:0000:3b:00): 79".into()],
                class: None,
            }],
            windows: Windows {
                pre_count: 24,
                post_count: 3,
                period_ms: 5000,
                first_at: Some(stamp(500_000, 1_700_000_000_500)),
                last_at: Some(stamp(11_000_000, 1_700_000_011_000)),
            },
            attribution: Attribution {
                candidates: vec![Candidate {
                    pid: 42,
                    comm: "python".into(),
                    cmdline: vec!["/usr/bin/python".into()],
                    env: None,
                    container_id: None,
                    pod_uid: Some("pod-1".into()),
                    slurm_job_id: None,
                    slurm_step: None,
                    slurm_uid: None,
                    gpu_bdf: Bdf::parse("0000:3b:00.0"),
                    vram_bytes: Some(1 << 30),
                    engines: Some([("gfx".to_string(), 5000u64)].into_iter().collect()),
                    confidence: Confidence::LinePid,
                    via_mps: false,
                    first_seen: stamp(500_000, 1_700_000_000_500),
                    last_seen: stamp(950_000, 1_700_000_000_950),
                    exited_before_trigger: true,
                }],
                unattributed: vec![Unattributed {
                    gpu: Bdf::parse("0000:3c:00.0"),
                    reason: "no process held a handle".into(),
                }],
            },
            collection: Collection {
                sources: vec![SourceState {
                    name: "nvml".into(),
                    state: "unavailable".into(),
                    detail: Some("library not found".into()),
                }],
                warnings: vec![Warning {
                    code: "ring_stall".into(),
                    detail: "tick late".into(),
                    at: stamp(2_000_000, 1_700_000_002_000),
                }],
                errors: vec!["read failed".into()],
                redacted: vec![RedactionCount {
                    rule: "home".into(),
                    count: 3,
                }],
                truncated: vec!["kmsg.txt".into()],
                triggers_dropped: 0,
            },
            files: vec![FileRec {
                name: "ring.jsonl".into(),
                bytes: 4096,
            }],
        }
    }

    #[test]
    fn incident_roundtrip() {
        let incident = sample_incident();
        let text = serde_json::to_string(&incident).unwrap();
        let back: Incident = serde_json::from_str(&text).unwrap();
        assert_eq!(incident, back);
    }

    #[test]
    fn unknown_incident_fields_are_ignored() {
        let mut value = serde_json::to_value(sample_incident()).unwrap();
        value["x"] = serde_json::json!(1);
        value["node"]["extra"] = serde_json::json!("y");
        value["triggers"][0]["extra"] = serde_json::json!([1]);
        let back: Incident = serde_json::from_value(value).unwrap();
        assert_eq!(back, sample_incident());
    }

    #[test]
    fn empty_window_roundtrips() {
        let mut incident = sample_incident();
        incident.windows.first_at = None;
        incident.windows.last_at = None;
        incident.windows.pre_count = 0;
        let text = serde_json::to_string(&incident).unwrap();
        let back: Incident = serde_json::from_str(&text).unwrap();
        assert_eq!(incident, back);
    }

    #[test]
    fn missing_window_stamps_deserialize_as_none() {
        let mut value = serde_json::to_value(sample_incident()).unwrap();
        let windows = value["windows"].as_object_mut().unwrap();
        windows.remove("first_at");
        windows.remove("last_at");
        let back: Incident = serde_json::from_value(value).unwrap();
        assert_eq!(back.windows.first_at, None);
        assert_eq!(back.windows.last_at, None);
    }

    #[test]
    fn bdf_serializes_as_string() {
        let value = serde_json::to_value(sample_incident()).unwrap();
        assert_eq!(value["triggers"][0]["gpu_bdf"], "0000:3b:00.0");
    }

    #[test]
    fn schema_has_string_bdf() {
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        assert!(schema["$defs"].get("Bdf").is_none());
        let kinds = &schema["$defs"]["TriggerRec"]["properties"]["gpu_bdf"]["type"];
        assert_eq!(kinds, &serde_json::json!(["string", "null"]));
    }

    #[test]
    fn schema_file_matches() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/schema/incident-v1.json");
        let generated = schema_json();
        if std::env::var("BLESS").as_deref() == Ok("1") {
            std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
            std::fs::write(path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(path).unwrap();
        assert_eq!(generated, committed);
    }
}
