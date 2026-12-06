#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use gpu_blackbox::replay::run_scenario;
use serde_json::Value;
use tempfile::TempDir;

const SHARED: &str = "_shared";

fn scenarios_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios")
}

fn golden_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name)
}

fn bless_requested() -> bool {
    std::env::var("BLESS").is_ok_and(|v| v == "1")
}

fn replay(name: &str) -> TempDir {
    let out = TempDir::new().unwrap();
    run_scenario(&scenarios_dir().join(name), out.path()).unwrap();
    out
}

fn collect(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    collect_into(root, root, &mut files);
    files
}

fn collect_into(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_into(root, &path, files);
        } else {
            let rel = path.strip_prefix(root).unwrap();
            let key: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            files.insert(key.join("/"), fs::read(&path).unwrap());
        }
    }
}

fn write_golden(name: &str, produced: &BTreeMap<String, Vec<u8>>) {
    let dir = golden_dir(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    for (rel, bytes) in produced {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

fn first_difference(golden: &[u8], produced: &[u8]) -> String {
    let golden = String::from_utf8_lossy(golden);
    let produced = String::from_utf8_lossy(produced);
    let mut want = golden.lines();
    let mut got = produced.lines();
    let mut number = 1;
    loop {
        let (w, g) = (want.next(), got.next());
        if w != g {
            return format!(
                "first difference at line {number}
  golden:   {}
  produced: {}",
                w.unwrap_or("<end of file>"),
                g.unwrap_or("<end of file>")
            );
        }
        if w.is_none() {
            return "files differ only in line endings or a final newline".to_string();
        }
        number += 1;
    }
}

fn check_golden(name: &str) {
    let out = replay(name);
    let produced = collect(out.path());
    if bless_requested() {
        write_golden(name, &produced);
        return;
    }
    let golden = collect(&golden_dir(name));
    let produced_names: Vec<&String> = produced.keys().collect();
    let golden_names: Vec<&String> = golden.keys().collect();
    assert_eq!(produced_names, golden_names, "{name}: file lists differ");
    for (rel, bytes) in &produced {
        if bytes != &golden[rel] {
            panic!(
                "{name}: {rel} differs from golden (run with BLESS=1 to update)
{}",
                first_difference(&golden[rel], bytes)
            );
        }
    }
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn incident_ids(out: &Path) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(out.join("state/incidents"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    ids.sort();
    ids
}

fn only_incident(out: &Path) -> Value {
    let ids = incident_ids(out);
    assert_eq!(ids.len(), 1, "{ids:?}");
    json(
        &out.join("state/incidents")
            .join(&ids[0])
            .join("incident.json"),
    )
}

fn access_lines(out: &Path) -> Vec<(usize, String)> {
    fs::read_to_string(out.join("access.log"))
        .unwrap()
        .lines()
        .map(|l| {
            let (index, path) = l.split_once(' ').unwrap();
            (index.parse().unwrap(), path.to_string())
        })
        .collect()
}

fn touches_gpu(path: &str, bdf: &str) -> bool {
    path.contains(&format!("/gpus/{bdf}/")) || path.contains(&format!("/gpus/{bdf}"))
}

fn assert_no_gpu_access_after(out: &Path, bdf: &str, trigger_step: usize) {
    let lines = access_lines(out);
    assert!(
        lines
            .iter()
            .any(|(i, p)| *i <= trigger_step && touches_gpu(p, bdf)),
        "the GPU was never read before the trigger, the check would be vacuous"
    );
    let late: Vec<&(usize, String)> = lines
        .iter()
        .filter(|(i, p)| *i > trigger_step && touches_gpu(p, bdf))
        .collect();
    assert!(late.is_empty(), "{late:?}");
}

fn triggers(incident: &Value) -> &Vec<Value> {
    incident["triggers"].as_array().unwrap()
}

fn kind_codes(incident: &Value) -> Vec<u64> {
    triggers(incident)
        .iter()
        .filter_map(|t| t["code"].as_u64())
        .collect()
}

macro_rules! scenario_tests {
    ($($test:ident => $name:literal),+ $(,)?) => {
        const COVERED: &[&str] = &[$($name),+];
        $(
            #[test]
            fn $test() {
                check_golden($name);
            }
        )+
    };
}

scenario_tests! {
    xid79_single => "xid79-single",
    xid45_storm => "xid45-storm",
    xid45_then_154 => "xid45-then-154",
}

#[test]
fn every_scenario_directory_has_a_test() {
    let mut on_disk: Vec<String> = fs::read_dir(scenarios_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != SHARED)
        .collect();
    on_disk.sort();
    let mut covered: Vec<String> = COVERED.iter().map(|s| s.to_string()).collect();
    covered.sort();
    assert_eq!(on_disk, covered);
}

#[test]
fn replay_twice_gives_identical_output() {
    let first = replay("xid45-then-154");
    let second = replay("xid45-then-154");
    assert!(collect(first.path()) == collect(second.path()));
}

#[test]
fn xid79_single_has_one_closed_incident_with_pod_candidate() {
    let out = replay("xid79-single");
    let incident = only_incident(out.path());
    assert_eq!(incident["incident_id"], "6f1c2a9e-2001");
    assert_eq!(incident["status"], "closed");
    assert_eq!(triggers(&incident).len(), 1);
    assert_eq!(
        triggers(&incident)[0]["source"],
        serde_json::json!(["kmsg", "nvml"])
    );
    let candidates = incident["attribution"]["candidates"].as_array().unwrap();
    assert!(
        candidates
            .iter()
            .any(|c| c["pid"] == 4100 && c["pod_uid"].is_string()),
        "{candidates:?}"
    );
    let environment = json(
        &out.path()
            .join("state/incidents/6f1c2a9e-2001/environment.json"),
    );
    assert_eq!(environment["daemon_version"], "replay");
    assert!(
        environment["config_hash"]
            .as_str()
            .is_some_and(|h| h.len() == 16)
    );
    assert_no_gpu_access_after(out.path(), "0000:3b:00.0", 1);
}

#[test]
fn xid45_storm_is_one_incident_dir() {
    let out = replay("xid45-storm");
    assert_eq!(incident_ids(out.path()).len(), 1);
    let incident = only_incident(out.path());
    assert_eq!(incident["status"], "closed");
    assert_eq!(triggers(&incident).len(), 40);
    let quarantine = incident["quarantine"].as_array().unwrap();
    assert_eq!(quarantine.len(), 4, "{quarantine:?}");
    assert!(quarantine.iter().all(|q| q["until"] == "incident"));
    assert!(quarantine.iter().all(|q| q["reason"] == "nvidia_xid:74"));
}

#[test]
fn xid45_then_154_is_one_incident_with_boot_quarantine() {
    let out = replay("xid45-then-154");
    let incident = only_incident(out.path());
    assert_eq!(incident["status"], "closed");
    let codes = kind_codes(&incident);
    assert_eq!(codes.iter().filter(|c| **c == 45).count(), 10);
    assert_eq!(codes.last(), Some(&154));
    let quarantine = incident["quarantine"].as_array().unwrap();
    assert!(
        quarantine
            .iter()
            .any(|q| q["target"] == "gpu:0000:4c:00.0" && q["until"] == "boot"),
        "{quarantine:?}"
    );
    assert_no_gpu_access_after(out.path(), "0000:4c:00.0", 5);
}

fn write_scenario(toml: &str, kmsg: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("kmsg")).unwrap();
    fs::write(dir.path().join("scenario.toml"), toml).unwrap();
    fs::write(dir.path().join("kmsg/x.txt"), kmsg).unwrap();
    dir
}

const XID79_LINE: &str =
    "# comment\n4,10,5000000,-;NVRM: Xid (PCI:0000:3b:00): 79, GPU has fallen off the bus.\n";
const HEAD: &str =
    "boot_id = \"abcdef01-0000-4000-8000-000000000001\"\nstart_wall_ms = 1000\nperiod_ms = 5000\n";

#[test]
fn records_before_drain_complete_are_backfilled_when_asked() {
    let toml = format!(
        "{HEAD}backfill_until_drain = true\n[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n[[step]]\nat_ms = 2000\ndrain_complete = true\n[[step]]\nat_ms = 30000\nend = true\n"
    );
    let dir = write_scenario(&toml, XID79_LINE);
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident)[0]["backfilled"], true);
    assert_eq!(incident["status"], "closed");
}

#[test]
fn records_are_live_when_drain_is_not_deferred() {
    let toml = format!("{HEAD}[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n");
    let dir = write_scenario(&toml, XID79_LINE);
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident)[0]["backfilled"], false);
    assert_eq!(incident["status"], "closed");
}

#[test]
fn missing_snapshot_root_is_an_error() {
    let toml = format!("{HEAD}[[step]]\nat_ms = 0\nsnapshot = \"roots/nope\"\n");
    let dir = write_scenario(&toml, XID79_LINE);
    let out = TempDir::new().unwrap();
    assert!(run_scenario(dir.path(), out.path()).is_err());
}

#[test]
fn state_seed_is_copied_before_the_run() {
    let toml = format!("{HEAD}state_seed = \"seed\"\n[[step]]\nat_ms = 0\nend = true\n");
    let dir = write_scenario(&toml, XID79_LINE);
    fs::create_dir_all(dir.path().join("seed/marker")).unwrap();
    fs::write(dir.path().join("seed/marker/file"), "1").unwrap();
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    assert!(out.path().join("state/marker/file").is_file());
}

#[test]
fn existing_output_without_marker_is_not_deleted() {
    let toml = format!("{HEAD}[[step]]\nat_ms = 0\nend = true\n");
    let dir = write_scenario(&toml, XID79_LINE);
    let out = TempDir::new().unwrap();
    fs::create_dir_all(out.path().join("state")).unwrap();
    fs::write(out.path().join("state/precious"), "keep").unwrap();
    assert!(run_scenario(dir.path(), out.path()).is_err());
    assert_eq!(
        fs::read_to_string(out.path().join("state/precious")).unwrap(),
        "keep"
    );
}

#[test]
fn rerun_over_its_own_output_replaces_it() {
    let toml = format!("{HEAD}[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n");
    let dir = write_scenario(&toml, XID79_LINE);
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    fs::write(out.path().join("state/stale"), "x").unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    assert!(!out.path().join("state/stale").exists());
    assert_eq!(incident_ids(out.path()).len(), 1);
}

#[test]
fn mismatch_message_names_line_and_both_texts() {
    let message = first_difference(b"a\nb\nc\n", b"a\nX\nc\n");
    assert!(message.contains("line 2"), "{message}");
    assert!(message.contains("golden:   b"), "{message}");
    assert!(message.contains("produced: X"), "{message}");
}
