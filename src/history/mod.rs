pub mod summary;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::report::faults;
use crate::safe_read::{DirState, FileRead, dir_state, read_regular_capped};
use crate::schema::v1::Incident;

pub const LEDGER_FILE: &str = "gpu-history.jsonl";
pub const ROTATED_FILE: &str = "gpu-history.jsonl.1";
pub const LEDGER_MAX_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_DAYS: u64 = 30;

const INCIDENTS_DIR: &str = "incidents";
const INCIDENT_FILE: &str = "incident.json";
const ENVIRONMENT_FILE: &str = "environment.json";
const UNKNOWN_KIND: &str = "unknown";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Line {
    pub at_ms: i64,
    pub boot_id: String,
    pub incident_id: String,
    pub gpu_bdf: Option<String>,
    pub gpu_uuid: Option<String>,
    pub model: Option<String>,
    pub kind: String,
    pub code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<bool>,
}

impl Line {
    pub fn is_hardware(&self) -> bool {
        self.hardware
            .unwrap_or_else(|| kind_is_hardware(&self.kind, self.code))
    }
}

fn kind_is_hardware(kind: &str, code: Option<u32>) -> bool {
    match kind {
        "nvidia_xid" | "nvml_xid" => {
            code.is_some_and(|c| faults::xid_fault(c).likely_cause == "hardware")
        }
        "nvml_dbe" | "amd_ras" | "amd_ras_counter" => true,
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TriggerBrief {
    pub gpu: Option<String>,
    pub kind: String,
    pub code: Option<u32>,
    pub hardware: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GpuIdentity {
    pub uuid: Option<String>,
    pub model: Option<String>,
}

pub fn lines_for_incident(
    incident_id: &str,
    boot_id: &str,
    at_ms: i64,
    triggers: &[TriggerBrief],
    identities: &BTreeMap<String, GpuIdentity>,
    fallback: (&str, Option<u32>),
) -> Vec<Line> {
    let mut order: Vec<&Option<String>> = Vec::new();
    for trigger in triggers {
        if !order.contains(&&trigger.gpu) {
            order.push(&trigger.gpu);
        }
    }
    if order.iter().any(|gpu| gpu.is_some()) {
        order.retain(|gpu| gpu.is_some());
    }
    if order.is_empty() {
        order.push(&None);
    }
    order
        .into_iter()
        .map(|gpu| {
            let of_gpu: Vec<&TriggerBrief> = triggers.iter().filter(|t| &t.gpu == gpu).collect();
            let pick = of_gpu
                .iter()
                .find(|t| t.hardware)
                .or_else(|| of_gpu.first())
                .copied();
            let (kind, code, hardware) = match pick {
                Some(t) => (t.kind.clone(), t.code, t.hardware),
                None => (
                    fallback.0.to_string(),
                    fallback.1,
                    kind_is_hardware(fallback.0, fallback.1),
                ),
            };
            let identity = gpu.as_ref().and_then(|bdf| identities.get(bdf));
            Line {
                at_ms,
                boot_id: boot_id.to_string(),
                incident_id: incident_id.to_string(),
                gpu_bdf: gpu.clone(),
                gpu_uuid: identity.and_then(|i| i.uuid.clone()),
                model: identity.and_then(|i| i.model.clone()),
                kind,
                code,
                hardware: Some(hardware),
            }
        })
        .collect()
}

#[derive(Debug, Default, PartialEq)]
pub struct Loaded {
    pub lines: Vec<Line>,
    pub skipped: u64,
}

pub use crate::safe_read::BUNDLE_FILE_CAP;
pub const LEDGER_FILE_CAP: u64 = 16 * 1024 * 1024;

fn read_ledger_file(path: &Path, loaded: &mut Loaded) {
    let text = match read_regular_capped(path, LEDGER_FILE_CAP) {
        FileRead::Text(text) => text,
        FileRead::Missing => return,
        FileRead::Skipped => {
            loaded.skipped += 1;
            return;
        }
    };
    for raw in text.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str::<Line>(raw) {
            Ok(line) => loaded.lines.push(line),
            Err(_) => loaded.skipped += 1,
        }
    }
}

fn environment_identities(dir: &Path, skipped: &mut u64) -> BTreeMap<String, GpuIdentity> {
    let mut map = BTreeMap::new();
    let text = match read_regular_capped(&dir.join(ENVIRONMENT_FILE), BUNDLE_FILE_CAP) {
        FileRead::Text(text) => text,
        FileRead::Missing => return map,
        FileRead::Skipped => {
            *skipped += 1;
            return map;
        }
    };
    let Ok(env) = serde_json::from_str::<Value>(&text) else {
        return map;
    };
    let text_of = |gpu: &Value, key: &str| {
        gpu.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    for gpu in env
        .get("gpus")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(bdf) = text_of(gpu, "bdf") {
            map.insert(
                bdf,
                GpuIdentity {
                    uuid: text_of(gpu, "uuid"),
                    model: text_of(gpu, "model"),
                },
            );
        }
    }
    map
}

fn brief_of(incident: &Incident) -> Vec<TriggerBrief> {
    incident
        .triggers
        .iter()
        .map(|t| TriggerBrief {
            gpu: t.gpu_bdf.as_ref().map(|b| b.as_str().to_string()),
            kind: crate::export::kind_tag(&t.kind),
            code: faults::kind_code(&t.kind),
            hardware: faults::is_hardware(&t.kind),
        })
        .collect()
}

fn read_bundles(state_dir: &Path, loaded: &mut Loaded) {
    let dir = state_dir.join(INCIDENTS_DIR);
    match dir_state(&dir) {
        DirState::Missing => return,
        DirState::Other => {
            loaded.skipped += 1;
            return;
        }
        DirState::Plain => {}
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        loaded.skipped += 1;
        return;
    };
    let known: BTreeSet<String> = loaded.lines.iter().map(|l| l.incident_id.clone()).collect();
    for entry in entries {
        let Ok(entry) = entry else {
            loaded.skipped += 1;
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let text = match read_regular_capped(&entry.path().join(INCIDENT_FILE), BUNDLE_FILE_CAP) {
            FileRead::Text(text) => text,
            FileRead::Missing => continue,
            FileRead::Skipped => {
                loaded.skipped += 1;
                continue;
            }
        };
        let Ok(incident) = serde_json::from_str::<Incident>(&text) else {
            loaded.skipped += 1;
            continue;
        };
        if known.contains(&incident.incident_id) {
            continue;
        }
        let identities = environment_identities(&entry.path(), &mut loaded.skipped);
        loaded.lines.extend(lines_for_incident(
            &incident.incident_id,
            &incident.node.boot_id,
            incident.opened_at.wall_ms,
            &brief_of(&incident),
            &identities,
            (UNKNOWN_KIND, None),
        ));
    }
}

pub fn load(state_dir: &Path) -> Result<Loaded, String> {
    let meta = fs::metadata(state_dir).map_err(|e| {
        format!(
            "{}: {e}. Pass the daemon state dir with --state-dir",
            state_dir.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!(
            "{} is not a directory. Pass the daemon state dir with --state-dir",
            state_dir.display()
        ));
    }
    let mut loaded = Loaded::default();
    read_ledger_file(&state_dir.join(ROTATED_FILE), &mut loaded);
    read_ledger_file(&state_dir.join(LEDGER_FILE), &mut loaded);
    read_bundles(state_dir, &mut loaded);
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brief(gpu: Option<&str>, kind: &str, code: Option<u32>, hardware: bool) -> TriggerBrief {
        TriggerBrief {
            gpu: gpu.map(str::to_string),
            kind: kind.to_string(),
            code,
            hardware,
        }
    }

    fn identities() -> BTreeMap<String, GpuIdentity> {
        BTreeMap::from([
            (
                "0000:3b:00.0".to_string(),
                GpuIdentity {
                    uuid: Some("GPU-aaa".to_string()),
                    model: Some("NVIDIA H100".to_string()),
                },
            ),
            ("0000:86:00.0".to_string(), GpuIdentity::default()),
        ])
    }

    #[test]
    fn one_line_per_distinct_gpu_with_identity() {
        let triggers = [
            brief(Some("0000:3b:00.0"), "nvidia_xid", Some(79), true),
            brief(Some("0000:86:00.0"), "nvidia_xid", Some(45), false),
            brief(Some("0000:3b:00.0"), "nvidia_xid", Some(45), false),
        ];
        let lines = lines_for_incident("i1", "b1", 5, &triggers, &identities(), ("unknown", None));
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].gpu_bdf.as_deref(), Some("0000:3b:00.0"));
        assert_eq!(lines[0].gpu_uuid.as_deref(), Some("GPU-aaa"));
        assert_eq!(lines[0].model.as_deref(), Some("NVIDIA H100"));
        assert_eq!(lines[0].code, Some(79));
        assert_eq!(lines[0].hardware, Some(true));
        assert_eq!(lines[1].gpu_bdf.as_deref(), Some("0000:86:00.0"));
        assert_eq!(lines[1].gpu_uuid, None);
        assert_eq!(lines[1].code, Some(45));
    }

    #[test]
    fn a_hardware_trigger_wins_over_an_earlier_one_on_the_same_gpu() {
        let triggers = [
            brief(Some("0000:3b:00.0"), "nvidia_xid", Some(45), false),
            brief(Some("0000:3b:00.0"), "nvidia_xid", Some(79), true),
        ];
        let lines = lines_for_incident("i1", "b1", 5, &triggers, &identities(), ("unknown", None));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].code, Some(79));
    }

    #[test]
    fn an_incident_without_a_gpu_gets_one_line_with_a_null_bdf() {
        let triggers = [brief(None, "devcoredump", None, false)];
        let lines = lines_for_incident("i1", "b1", 5, &triggers, &identities(), ("unknown", None));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].gpu_bdf, None);
        assert_eq!(lines[0].kind, "devcoredump");
        let none = lines_for_incident("i1", "b1", 5, &[], &identities(), ("pcie_aer", None));
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].kind, "pcie_aer");
    }

    #[test]
    fn a_gpu_less_trigger_is_dropped_when_other_triggers_name_a_gpu() {
        let triggers = [
            brief(None, "pcie_aer", None, false),
            brief(Some("0000:3b:00.0"), "nvidia_xid", Some(79), true),
        ];
        let lines = lines_for_incident("i1", "b1", 5, &triggers, &identities(), ("unknown", None));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].gpu_bdf.as_deref(), Some("0000:3b:00.0"));
    }

    #[test]
    fn the_line_has_the_documented_keys() {
        let line = Line {
            at_ms: 1,
            boot_id: "b".to_string(),
            incident_id: "i".to_string(),
            gpu_bdf: Some("0000:3b:00.0".to_string()),
            gpu_uuid: None,
            model: None,
            kind: "nvidia_xid".to_string(),
            code: Some(79),
            hardware: Some(true),
        };
        assert_eq!(
            serde_json::to_string(&line).unwrap(),
            r#"{"at_ms":1,"boot_id":"b","incident_id":"i","gpu_bdf":"0000:3b:00.0","gpu_uuid":null,"model":null,"kind":"nvidia_xid","code":79,"hardware":true}"#
        );
    }

    #[test]
    fn a_line_without_the_hardware_field_is_judged_by_kind_and_code() {
        let parse = |text: &str| serde_json::from_str::<Line>(text).unwrap();
        let base = |kind: &str, code: &str| {
            format!(
                r#"{{"at_ms":1,"boot_id":"b","incident_id":"i","gpu_bdf":null,"gpu_uuid":null,"model":null,"kind":"{kind}","code":{code}}}"#
            )
        };
        assert!(parse(&base("nvidia_xid", "79")).is_hardware());
        assert!(!parse(&base("nvidia_xid", "13")).is_hardware());
        assert!(!parse(&base("nvidia_xid", "null")).is_hardware());
        assert!(parse(&base("amd_ras", "null")).is_hardware());
        assert!(!parse(&base("amd_ring_timeout", "null")).is_hardware());
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use serde_json::{Value, json};

    pub fn incident_json(
        id: &str,
        boot_id: &str,
        opened_ms: i64,
        triggers: &[(Value, Option<&str>)],
    ) -> Value {
        let stamp = |ms: i64| json!({"mono_us": 1, "wall_ms": ms});
        let triggers: Vec<Value> = triggers
            .iter()
            .map(|(kind, bdf)| {
                json!({
                    "kind": kind,
                    "code": kind.get("code").cloned().unwrap_or(Value::Null),
                    "gpu_bdf": bdf,
                    "source": ["kmsg"],
                    "kmsg_seq": null,
                    "kmsg_ts_usec": null,
                    "received_at": stamp(opened_ms),
                    "event_time_us": 0,
                    "backfilled": false,
                    "raw": [],
                })
            })
            .collect();
        json!({
            "schema_version": 1,
            "incident_id": id,
            "status": "closed",
            "pinned": false,
            "related_to": null,
            "followup_count": 0,
            "last_followup_at": null,
            "suppressed_before": 0,
            "quarantine": [],
            "opened_at": stamp(opened_ms),
            "closed_at": stamp(opened_ms + 1000),
            "node": {"hostname": "h", "boot_id": boot_id, "kernel": "6.8"},
            "triggers": triggers,
            "windows": {
                "pre_count": 0, "post_count": 0, "period_ms": 5000,
                "first_at": null, "last_at": null
            },
            "attribution": {"candidates": [], "unattributed": []},
            "collection": {
                "sources": [], "warnings": [], "errors": [], "redacted": [], "truncated": []
            },
            "files": [],
        })
    }
}

#[cfg(test)]
mod load_tests {
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::testutil::incident_json;
    use super::*;

    const T0: i64 = 1_800_000_000_000;

    fn xid(code: u32) -> Value {
        json!({"kind": "nvidia_xid", "code": code, "pid": null, "name": null})
    }

    fn write_bundle(state: &Path, id: &str, incident: &Value, environment: Option<&Value>) {
        let dir = state.join("incidents").join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("incident.json"), incident.to_string()).unwrap();
        if let Some(env) = environment {
            fs::write(dir.join("environment.json"), env.to_string()).unwrap();
        }
    }

    fn ledger_line(id: &str, boot: &str, uuid: Option<&str>) -> String {
        serde_json::to_string(&Line {
            at_ms: T0,
            boot_id: boot.to_string(),
            incident_id: id.to_string(),
            gpu_bdf: Some("0000:3b:00.0".to_string()),
            gpu_uuid: uuid.map(str::to_string),
            model: None,
            kind: "nvidia_xid".to_string(),
            code: Some(79),
            hardware: Some(true),
        })
        .unwrap()
    }

    #[test]
    fn an_empty_state_dir_loads_nothing() {
        let state = TempDir::new().unwrap();
        assert_eq!(load(state.path()).unwrap(), Loaded::default());
    }

    #[test]
    fn a_missing_state_dir_is_an_error() {
        let state = TempDir::new().unwrap();
        assert!(load(&state.path().join("nope")).is_err());
        let file = state.path().join("plain");
        fs::write(&file, "x").unwrap();
        assert!(load(&file).is_err());
    }

    #[test]
    fn both_ledger_files_are_read_oldest_first() {
        let state = TempDir::new().unwrap();
        fs::write(
            state.path().join(ROTATED_FILE),
            format!("{}\n", ledger_line("old", "b0", Some("GPU-1"))),
        )
        .unwrap();
        fs::write(
            state.path().join(LEDGER_FILE),
            format!("{}\n", ledger_line("new", "b1", Some("GPU-1"))),
        )
        .unwrap();
        let loaded = load(state.path()).unwrap();
        let ids: Vec<&str> = loaded
            .lines
            .iter()
            .map(|l| l.incident_id.as_str())
            .collect();
        assert_eq!(ids, ["old", "new"]);
        assert_eq!(loaded.skipped, 0);
    }

    #[test]
    fn bad_ledger_lines_are_skipped_and_counted() {
        let state = TempDir::new().unwrap();
        fs::write(
            state.path().join(LEDGER_FILE),
            format!(
                "not json\n{}\n\n{{\"at_ms\": 1}}\n",
                ledger_line("ok", "b1", None)
            ),
        )
        .unwrap();
        let loaded = load(state.path()).unwrap();
        assert_eq!(loaded.lines.len(), 1);
        assert_eq!(loaded.skipped, 2);
    }

    #[test]
    fn a_bundle_not_in_the_ledger_is_backfilled_with_the_environment_uuid() {
        let state = TempDir::new().unwrap();
        let incident = incident_json("inc-1", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        let env =
            json!({"gpus": [{"bdf": "0000:3b:00.0", "model": "NVIDIA H100", "uuid": "GPU-1"}]});
        write_bundle(state.path(), "inc-1", &incident, Some(&env));
        let loaded = load(state.path()).unwrap();
        assert_eq!(loaded.lines.len(), 1);
        let line = &loaded.lines[0];
        assert_eq!(line.incident_id, "inc-1");
        assert_eq!(line.boot_id, "boot-a");
        assert_eq!(line.at_ms, T0);
        assert_eq!(line.gpu_uuid.as_deref(), Some("GPU-1"));
        assert_eq!(line.model.as_deref(), Some("NVIDIA H100"));
        assert_eq!(line.code, Some(79));
        assert!(line.is_hardware());
    }

    #[test]
    fn a_bundle_without_environment_has_no_uuid() {
        let state = TempDir::new().unwrap();
        let incident = incident_json("inc-1", "boot-a", T0, &[(xid(13), Some("0000:3b:00.0"))]);
        write_bundle(state.path(), "inc-1", &incident, None);
        let loaded = load(state.path()).unwrap();
        assert_eq!(loaded.lines[0].gpu_uuid, None);
        assert!(!loaded.lines[0].is_hardware());
    }

    #[test]
    fn a_bundle_already_in_the_ledger_is_not_counted_twice() {
        let state = TempDir::new().unwrap();
        fs::write(
            state.path().join(LEDGER_FILE),
            format!("{}\n", ledger_line("inc-1", "boot-a", Some("GPU-1"))),
        )
        .unwrap();
        let dup = incident_json("inc-1", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        let fresh = incident_json("inc-2", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        write_bundle(state.path(), "inc-1", &dup, None);
        write_bundle(state.path(), "inc-2", &fresh, None);
        let loaded = load(state.path()).unwrap();
        let mut ids: Vec<&str> = loaded
            .lines
            .iter()
            .map(|l| l.incident_id.as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, ["inc-1", "inc-2"]);
    }

    #[test]
    fn an_unparsable_bundle_is_skipped_and_counted() {
        let state = TempDir::new().unwrap();
        let dir = state.path().join("incidents/bad");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("incident.json"), "{").unwrap();
        fs::create_dir_all(state.path().join("incidents/empty")).unwrap();
        fs::write(state.path().join("incidents/stray.txt"), "x").unwrap();
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 1);
    }

    fn fifo(path: &Path) {
        nix::unistd::mkfifo(path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    }

    #[test]
    fn a_fifo_as_incident_json_is_skipped_without_blocking() {
        let state = TempDir::new().unwrap();
        let dir = state.path().join("incidents/bad");
        fs::create_dir_all(&dir).unwrap();
        fifo(&dir.join("incident.json"));
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 1);
    }

    #[test]
    fn a_fifo_as_the_ledger_is_skipped_without_blocking() {
        let state = TempDir::new().unwrap();
        fifo(&state.path().join(LEDGER_FILE));
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 1);
    }

    #[test]
    fn symlinked_files_and_dirs_are_not_followed() {
        let state = TempDir::new().unwrap();
        let elsewhere = TempDir::new().unwrap();
        let incident = incident_json("inc-1", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        write_bundle(elsewhere.path(), "inc-1", &incident, None);
        let incidents = state.path().join("incidents");
        fs::create_dir_all(incidents.join("linked-file")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("incidents/inc-1/incident.json"),
            incidents.join("linked-file/incident.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("incidents/inc-1"),
            incidents.join("linked-dir"),
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/zero", state.path().join(LEDGER_FILE)).unwrap();
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 2);
    }

    #[test]
    fn an_oversize_incident_json_or_ledger_is_skipped() {
        let state = TempDir::new().unwrap();
        let dir = state.path().join("incidents/big");
        fs::create_dir_all(&dir).unwrap();
        let big = fs::File::create(dir.join("incident.json")).unwrap();
        big.set_len(BUNDLE_FILE_CAP + 1).unwrap();
        let ledger = fs::File::create(state.path().join(LEDGER_FILE)).unwrap();
        ledger.set_len(LEDGER_FILE_CAP + 1).unwrap();
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 2);
    }

    #[test]
    fn a_fifo_as_environment_json_costs_a_skip_but_keeps_the_bundle() {
        let state = TempDir::new().unwrap();
        let incident = incident_json("inc-1", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        write_bundle(state.path(), "inc-1", &incident, None);
        fifo(&state.path().join("incidents/inc-1/environment.json"));
        let loaded = load(state.path()).unwrap();
        assert_eq!(loaded.lines.len(), 1);
        assert_eq!(loaded.skipped, 1);
    }

    #[test]
    fn a_socket_at_the_ledger_path_is_skipped_not_an_error() {
        let state = TempDir::new().unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(state.path().join(LEDGER_FILE)).unwrap();
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 1);
    }

    #[test]
    fn a_symlinked_incidents_dir_is_not_followed() {
        let state = TempDir::new().unwrap();
        let elsewhere = TempDir::new().unwrap();
        let incident = incident_json("inc-1", "boot-a", T0, &[(xid(79), Some("0000:3b:00.0"))]);
        write_bundle(elsewhere.path(), "inc-1", &incident, None);
        std::os::unix::fs::symlink(
            elsewhere.path().join("incidents"),
            state.path().join("incidents"),
        )
        .unwrap();
        let loaded = load(state.path()).unwrap();
        assert!(loaded.lines.is_empty());
        assert_eq!(loaded.skipped, 1);
    }

    #[test]
    fn a_bundle_with_two_gpus_gives_two_lines() {
        let state = TempDir::new().unwrap();
        let incident = incident_json(
            "inc-1",
            "boot-a",
            T0,
            &[
                (xid(79), Some("0000:3b:00.0")),
                (xid(79), Some("0000:86:00.0")),
                (json!({"kind": "pcie_aer", "fatal": true}), None),
            ],
        );
        write_bundle(state.path(), "inc-1", &incident, None);
        let loaded = load(state.path()).unwrap();
        assert_eq!(loaded.lines.len(), 2);
    }

    #[test]
    fn a_fatal_aer_bundle_counts_as_hardware_and_a_ring_timeout_does_not() {
        let state = TempDir::new().unwrap();
        let aer = incident_json(
            "aer",
            "b",
            T0,
            &[(
                json!({"kind": "pcie_aer", "fatal": true}),
                Some("0000:3b:00.0"),
            )],
        );
        let ring = incident_json(
            "ring",
            "b",
            T0,
            &[(
                json!({"kind": "amd_ring_timeout", "ring": "sdma0"}),
                Some("0000:44:00.0"),
            )],
        );
        write_bundle(state.path(), "aer", &aer, None);
        write_bundle(state.path(), "ring", &ring, None);
        let loaded = load(state.path()).unwrap();
        let hw = |id: &str| {
            loaded
                .lines
                .iter()
                .find(|l| l.incident_id == id)
                .unwrap()
                .is_hardware()
        };
        assert!(hw("aer"));
        assert!(!hw("ring"));
    }
}
