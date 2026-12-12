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
    amdgpu_timeout_pid0 => "amdgpu-timeout-pid0",
    amdgpu_ras_ue => "amdgpu-ras-ue",
    i915_hang_devcd => "i915-hang-devcd",
    mps => "mps",
    backfill_boot => "backfill-boot",
    backfill_then_live_xid79 => "backfill-then-live-xid79",
    exited_culprit => "exited-culprit",
    chronic_xid79 => "chronic-xid79",
    restart_same_boot => "restart-same-boot",
    container_renamed_dev => "container-renamed-dev",
    cgroup_v1 => "cgroup-v1",
    slurm_job => "slurm-job",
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
fn xid45_then_154_is_one_incident_with_recovery_quarantine() {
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
            .any(|q| q["target"] == "gpu:0000:4c:00.0" && q["until"] == "until_recovery"),
        "{quarantine:?}"
    );
    assert_no_gpu_access_after(out.path(), "0000:4c:00.0", 5);
}

fn incident_dir(out: &Path, id: &str) -> PathBuf {
    out.join("state/incidents").join(id)
}

fn candidates(incident: &Value) -> &Vec<Value> {
    incident["attribution"]["candidates"].as_array().unwrap()
}

fn candidate(incident: &Value, pid: u64) -> &Value {
    candidates(incident)
        .iter()
        .find(|c| c["pid"] == pid)
        .unwrap_or_else(|| panic!("no candidate for pid {pid}"))
}

fn quarantine_entry<'a>(incident: &'a Value, target: &str) -> &'a Value {
    incident["quarantine"]
        .as_array()
        .unwrap()
        .iter()
        .find(|q| q["target"] == target)
        .unwrap_or_else(|| panic!("no quarantine entry for {target}"))
}

fn jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn assert_no_fdinfo_read_after(out: &Path, trigger_step: usize) {
    let lines = access_lines(out);
    assert!(
        lines
            .iter()
            .any(|(i, p)| *i <= trigger_step && p.contains("/fdinfo/")),
        "no fdinfo was read before the trigger, the check would be vacuous"
    );
    let late: Vec<&(usize, String)> = lines
        .iter()
        .filter(|(i, p)| *i > trigger_step && p.contains("/fdinfo/"))
        .collect();
    assert!(late.is_empty(), "{late:?}");
}

#[test]
fn amdgpu_timeout_with_pid_zero_has_only_correlation_candidates() {
    let out = replay("amdgpu-timeout-pid0");
    let incident = only_incident(out.path());
    let kinds: Vec<&Value> = triggers(&incident)
        .iter()
        .map(|t| &t["kind"]["kind"])
        .collect();
    assert_eq!(kinds, ["amd_ring_timeout", "amd_reset_begin"]);
    assert!(
        triggers(&incident)[0]["raw"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap().contains("Process information")),
        "the pid 0 process line is kept as raw text of the timeout"
    );
    let found = candidates(&incident);
    let mut pids: Vec<u64> = found.iter().map(|c| c["pid"].as_u64().unwrap()).collect();
    pids.sort();
    assert_eq!(pids, [7100, 7200]);
    assert!(
        found.iter().all(|c| c["confidence"] == "correlation"),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|c| c["gpu_bdf"] == "0000:c1:00.0" && c["exited_before_trigger"] == false)
    );
    assert!(candidate(&incident, 7100)["container_id"].is_string());
    let entry = quarantine_entry(&incident, "gpu:0000:c1:00.0");
    assert_eq!(entry["until"], "until_recovery");
    assert_no_fdinfo_read_after(out.path(), 4);
}

#[test]
fn amdgpu_ras_ue_rise_is_one_ras_trigger_and_ce_rise_is_not() {
    let out = replay("amdgpu-ras-ue");
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident).len(), 1);
    let trigger = &triggers(&incident)[0];
    assert_eq!(trigger["kind"]["kind"], "amd_ras_counter");
    assert_eq!(trigger["kind"]["block"], "umc");
    assert_eq!(trigger["kind"]["ue_delta"], 1);
    assert_eq!(trigger["source"], serde_json::json!(["ras"]));
    assert_eq!(trigger["gpu_bdf"], "0000:03:00.0");
    let entry = quarantine_entry(&incident, "gpu:0000:03:00.0");
    assert_eq!(entry["until"], "incident");
    let id = incident["incident_id"].as_str().unwrap();
    let ring = jsonl(&incident_dir(out.path(), id).join("ring.jsonl"));
    assert!(
        ring.iter()
            .any(|e| e["phase"] == "post" && e["ras"].to_string().contains("quarantined")),
        "post-fault entries must say the RAS read was skipped"
    );
}

#[test]
fn i915_hang_keeps_the_devcoredump_as_attachment() {
    let out = replay("i915-hang-devcd");
    let incident = only_incident(out.path());
    let kinds: Vec<&Value> = triggers(&incident)
        .iter()
        .map(|t| &t["kind"]["kind"])
        .collect();
    assert_eq!(kinds, ["i915_hang", "devcoredump"]);
    let id = incident["incident_id"].as_str().unwrap();
    let attachment = incident_dir(out.path(), id).join("attachments/devcd-devcd1.bin");
    let expected = fs::read(
        scenarios_dir().join("i915-hang-devcd/roots/i915-after/sys/class/devcoredump/devcd1/data"),
    )
    .unwrap();
    assert_eq!(fs::read(attachment).unwrap(), expected);
    let files = incident["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .any(|f| f["name"] == "attachments/devcd-devcd1.bin"),
        "{files:?}"
    );
}

#[test]
fn mps_clients_are_marked_via_mps_and_the_server_is_not() {
    let out = replay("mps");
    let incident = only_incident(out.path());
    assert_eq!(candidates(&incident).len(), 3);
    assert_eq!(candidate(&incident, 8100)["via_mps"], false);
    assert_eq!(candidate(&incident, 8200)["via_mps"], true);
    assert_eq!(candidate(&incident, 8300)["via_mps"], true);
    assert!(
        candidates(&incident)
            .iter()
            .all(|c| c["confidence"] == "correlation")
    );
    assert_eq!(candidate(&incident, 8100)["gpu_bdf"], "0000:3b:00.0");
    assert_eq!(
        candidate(&incident, 8200)["pod_uid"],
        "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"
    );
}

#[test]
fn backfilled_trigger_has_no_pre_fault_window_and_the_live_one_has() {
    let out = replay("backfill-boot");
    let ids = incident_ids(out.path());
    assert_eq!(ids.len(), 2, "{ids:?}");
    let first = json(&incident_dir(out.path(), &ids[0]).join("incident.json"));
    assert_eq!(first["incident_id"], "e2b6af63-102");
    assert_eq!(first["status"], "closed");
    assert_eq!(first["pinned"], true);
    assert_eq!(triggers(&first).len(), 1);
    assert_eq!(triggers(&first)[0]["backfilled"], true);
    assert_eq!(first["windows"]["pre_count"], 0);
    assert_eq!(first["windows"]["post_count"], 0);
    let tail = fs::read_to_string(incident_dir(out.path(), &ids[0]).join("kmsg-tail.txt")).unwrap();
    assert_eq!(tail.lines().count(), 3, "{tail}");
    let second = json(&incident_dir(out.path(), &ids[1]).join("incident.json"));
    assert_eq!(second["incident_id"], "e2b6af63-104");
    assert_eq!(triggers(&second)[0]["backfilled"], false);
    assert!(second["windows"]["pre_count"].as_u64().unwrap() > 0);
    assert_eq!(second["pinned"], false);
    assert!(second["related_to"].is_null());
    let late: Vec<(usize, String)> = access_lines(out.path())
        .into_iter()
        .filter(|(_, p)| touches_gpu(p, "0000:3b:00.0"))
        .collect();
    assert!(
        late.is_empty(),
        "the GPU of a backfilled Xid 79 is never probed: {late:?}"
    );
}

#[test]
fn a_live_fault_after_a_backfilled_one_of_the_same_gpu_has_its_own_ring_and_links_to_it() {
    let out = replay("backfill-then-live-xid79");
    let ids = incident_ids(out.path());
    assert_eq!(ids, vec!["7a2d5c93-102", "7a2d5c93-104"]);
    let old = json(&incident_dir(out.path(), &ids[0]).join("incident.json"));
    assert_eq!(triggers(&old)[0]["backfilled"], true);
    assert_eq!(old["followup_count"], 0);
    assert!(
        !incident_dir(out.path(), &ids[0])
            .join("followups.jsonl")
            .exists()
    );
    let live = json(&incident_dir(out.path(), &ids[1]).join("incident.json"));
    assert_eq!(triggers(&live)[0]["backfilled"], false);
    assert_eq!(triggers(&live)[0]["gpu_bdf"], "0000:3b:00.0");
    assert!(live["windows"]["pre_count"].as_u64().unwrap() > 0);
    assert_eq!(live["related_to"], "7a2d5c93-102");
    let ring = fs::read_to_string(incident_dir(out.path(), &ids[1]).join("ring.jsonl")).unwrap();
    assert!(
        ring.lines().any(|l| l.contains("\"phase\":\"pre\"")),
        "{ring}"
    );
}

#[test]
fn process_that_exited_before_the_trigger_stays_a_candidate() {
    let out = replay("exited-culprit");
    let incident = only_incident(out.path());
    assert_eq!(candidates(&incident).len(), 2);
    assert_eq!(candidate(&incident, 5100)["exited_before_trigger"], true);
    assert_eq!(candidate(&incident, 5200)["exited_before_trigger"], false);
    assert!(
        candidates(&incident)
            .iter()
            .all(|c| c["confidence"] == "correlation")
    );
    assert_eq!(candidate(&incident, 5100)["comm"], "gemm-bench");
}

#[test]
fn two_hours_of_xid79_make_one_bundle_with_followups() {
    let out = replay("chronic-xid79");
    assert_eq!(incident_ids(out.path()).len(), 1);
    let incident = only_incident(out.path());
    assert_eq!(incident["status"], "closed");
    assert_eq!(incident["pinned"], true);
    assert_eq!(triggers(&incident).len(), 1);
    assert_eq!(incident["followup_count"], 359);
    assert!(incident["last_followup_at"].is_object());
    assert_eq!(
        quarantine_entry(&incident, "gpu:0000:3b:00.0")["until"],
        "boot"
    );
    let id = incident["incident_id"].as_str().unwrap();
    let followups = jsonl(&incident_dir(out.path(), id).join("followups.jsonl"));
    assert_eq!(followups.len(), 359);
    assert!(followups.iter().all(|f| f["trigger"]["code"] == 79));
    assert!(
        !out.path().join("state/suppressed.jsonl").exists(),
        "followups are not suppressed triggers"
    );
    assert_no_gpu_access_after(out.path(), "0000:3b:00.0", 3);
}

#[test]
fn restart_on_the_same_boot_interrupts_the_old_bundle_and_adds_no_duplicate() {
    let out = replay("restart-same-boot");
    assert_eq!(incident_ids(out.path()), ["6f1c2a9e-2001", "6f1c2a9e-2004"]);
    let seed = scenarios_dir().join("restart-same-boot/state/incidents/6f1c2a9e-2001");
    let old_dir = incident_dir(out.path(), "6f1c2a9e-2001");
    let old = json(&old_dir.join("incident.json"));
    assert_eq!(old["status"], "interrupted");
    let seeded = json(&seed.join("incident.json"));
    assert_eq!(old["triggers"], seeded["triggers"]);
    assert_eq!(old["pinned"], true);
    for name in ["ring.jsonl", "kmsg-tail.txt", "environment.json"] {
        assert_eq!(
            fs::read(old_dir.join(name)).unwrap(),
            fs::read(seed.join(name)).unwrap(),
            "{name} of the old bundle must stay untouched"
        );
    }
    let new = json(&incident_dir(out.path(), "6f1c2a9e-2004").join("incident.json"));
    assert_eq!(new["status"], "closed");
    assert_eq!(new["pinned"], false);
    assert_eq!(triggers(&new).len(), 2);
    assert!(triggers(&new).iter().all(|t| t["backfilled"] == true));
    assert_eq!(new["windows"]["pre_count"], 0);
    let warnings = new["collection"]["warnings"].as_array().unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let tail = fs::read_to_string(incident_dir(out.path(), "6f1c2a9e-2004").join("kmsg-tail.txt"))
        .unwrap();
    let seqs: Vec<&str> = tail.lines().map(|l| l.split(',').nth(1).unwrap()).collect();
    assert_eq!(seqs, ["2003", "2004", "2005"]);
}

#[test]
fn renamed_device_node_is_attributed_by_its_real_minor() {
    let out = replay("container-renamed-dev");
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident)[0]["gpu_bdf"], "0000:5e:00.0");
    let found = candidates(&incident);
    assert_eq!(found.len(), 1, "{found:?}");
    let container_proc = &found[0];
    assert_eq!(container_proc["pid"], 6100);
    assert_eq!(container_proc["gpu_bdf"], "0000:5e:00.0");
    assert_eq!(container_proc["confidence"], "correlation");
    assert_eq!(
        container_proc["container_id"],
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    );
    assert!(
        found.iter().all(|c| c["pid"] != 6200),
        "the host process on /dev/nvidia0 holds minor 0, not minor 3"
    );
}

#[test]
fn cgroup_v1_paths_give_pod_uid_and_container_id() {
    let out = replay("cgroup-v1");
    let incident = only_incident(out.path());
    let pod = candidate(&incident, 9100);
    assert_eq!(pod["confidence"], "line_pid");
    assert_eq!(pod["pod_uid"], "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d");
    assert_eq!(
        pod["container_id"],
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    let id = incident["incident_id"].as_str().unwrap();
    let ring = jsonl(&incident_dir(out.path(), id).join("ring.jsonl"));
    let scanned = ring[0]["procs"]["data"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pid"] == 9100)
        .unwrap();
    assert_eq!(scanned["container"]["qos"], "burstable");
    assert!(
        scanned["container"]["cgroup_path"]
            .as_str()
            .unwrap()
            .starts_with("/kubepods/burstable/pod")
    );
    let docker = candidate(&incident, 9200);
    assert!(docker["pod_uid"].is_null());
    assert_eq!(
        docker["container_id"],
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    );
}

#[test]
fn slurm_job_candidate_has_job_fields_and_allowlisted_redacted_env() {
    let out = replay("slurm-job");
    let incident = only_incident(out.path());
    assert_eq!(candidates(&incident).len(), 1);
    let c = candidate(&incident, 6100);
    assert_eq!(c["confidence"], "correlation");
    assert_eq!(c["slurm_job_id"], "4711");
    assert_eq!(c["slurm_step"], "0");
    assert!(c.get("slurm_uid").is_none());
    assert!(c["pod_uid"].is_null());
    assert_eq!(
        c["env"],
        serde_json::json!({
            "API_TOKEN": "<redacted>",
            "CUDA_VISIBLE_DEVICES": "0",
            "LOCAL_RANK": "0",
            "NCCL_DEBUG_FILE": "/home/<redacted>/nccl/%h.%p.log",
            "RANK": "2",
            "SLURM_JOB_ID": "4711",
            "SLURM_PROCID": "2",
            "WORLD_SIZE": "8"
        })
    );
    let id = incident["incident_id"].as_str().unwrap();
    let dir = incident_dir(out.path(), id);
    let ring = jsonl(&dir.join("ring.jsonl"));
    let scanned = ring[0]["procs"]["data"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pid"] == 6100)
        .unwrap();
    assert_eq!(scanned["container"]["slurm_job_id"], "4711");
    assert_eq!(scanned["env"]["API_TOKEN"], "<redacted>");
    assert_eq!(scanned["env"]["RANK"], "2");
}

#[test]
fn slurm_job_bundle_never_holds_secrets_or_unlisted_env() {
    let out = replay("slurm-job");
    for (name, bytes) in collect(out.path()) {
        let text = String::from_utf8_lossy(&bytes);
        for needle in ["tok-1234567890", "hunter2", "s3cr3t-value", "/usr/bin:/bin"] {
            assert!(!text.contains(needle), "{name} holds {needle}");
        }
    }
}

#[test]
fn slurm_job_reads_environ_only_for_gpu_holders() {
    let out = replay("slurm-job");
    let paths: Vec<String> = access_lines(out.path())
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    assert!(
        paths.contains(&"/proc/6100/environ".to_string()),
        "{paths:?}"
    );
    assert!(
        paths.contains(&"/proc/6200/environ".to_string()),
        "{paths:?}"
    );
    assert!(
        !paths.contains(&"/proc/6300/environ".to_string()),
        "{paths:?}"
    );
}

#[test]
fn default_config_never_reads_environ() {
    for name in ["xid79-single", "cgroup-v1", "mps", "container-renamed-dev"] {
        let out = replay(name);
        let paths: Vec<String> = access_lines(out.path())
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert!(!paths.iter().any(|p| p.contains("environ")), "{name}");
    }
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

const TWO_XID45: &str = "4,10,5000000,-;NVRM: Xid (PCI:0000:3b:00): 45, pid=1, name=a, channel 0x1\n4,11,100000000,-;NVRM: Xid (PCI:0000:3b:00): 45, pid=1, name=a, channel 0x2\n";

#[test]
fn unpaced_kmsg_step_runs_no_ticks_between_records() {
    let toml = format!(
        "{HEAD}[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n[[step]]\nat_ms = 200000\nend = true\n"
    );
    let dir = write_scenario(&toml, TWO_XID45);
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(incident["followup_count"], 0);
    assert_eq!(triggers(&incident).len(), 2);
    assert_eq!(incident["windows"]["post_count"], 3);
}

#[test]
fn paced_kmsg_step_runs_ticks_between_records() {
    let toml = format!(
        "{HEAD}[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\npaced = true\n[[step]]\nat_ms = 200000\nend = true\n"
    );
    let dir = write_scenario(&toml, TWO_XID45);
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(incident["status"], "closed");
    assert_eq!(triggers(&incident).len(), 1);
    assert_eq!(incident["followup_count"], 1);
    assert!(incident["windows"]["post_count"].as_u64().unwrap() > 0);
}

#[test]
fn records_at_or_below_the_seeded_cursor_are_skipped() {
    let toml = format!(
        "{HEAD}state_seed = \"seed\"\n[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n[[step]]\nat_ms = 200000\nend = true\n"
    );
    let dir = write_scenario(&toml, TWO_XID45);
    fs::create_dir_all(dir.path().join("seed")).unwrap();
    fs::write(
        dir.path().join("seed/kmsg-cursor.json"),
        "{\"boot_id\":\"abcdef01-0000-4000-8000-000000000001\",\"last_seq\":10}\n",
    )
    .unwrap();
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident).len(), 1);
    assert_eq!(triggers(&incident)[0]["kmsg_seq"], 11);
}

#[test]
fn cursor_of_another_boot_skips_nothing() {
    let toml = format!(
        "{HEAD}state_seed = \"seed\"\n[[step]]\nat_ms = 1000\nkmsg = \"kmsg/x.txt\"\n[[step]]\nat_ms = 200000\nend = true\n"
    );
    let dir = write_scenario(&toml, TWO_XID45);
    fs::create_dir_all(dir.path().join("seed")).unwrap();
    fs::write(
        dir.path().join("seed/kmsg-cursor.json"),
        "{\"boot_id\":\"11111111-0000-4000-8000-000000000001\",\"last_seq\":10}\n",
    )
    .unwrap();
    let out = TempDir::new().unwrap();
    run_scenario(dir.path(), out.path()).unwrap();
    let incident = only_incident(out.path());
    assert_eq!(triggers(&incident)[0]["kmsg_seq"], 10);
    assert_eq!(triggers(&incident).len(), 2);
}
