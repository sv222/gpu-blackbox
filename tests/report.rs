#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use gpu_blackbox::report::npd::{self, MAX_LINE_BYTES, Verdict};
use gpu_blackbox::report::render::render_markdown;
use gpu_blackbox::report::{load, render_json};
use serde_json::{Value, json};
use tempfile::TempDir;

const BUNDLE: &str = "tests/golden/xid79-single/state/incidents/6f1c2a9e-2001";
const OPENED_MS: i64 = 1_765_180_812_000;
const GOLDEN_BOOT: &str = "6f1c2a9e-0000-4000-8000-000000000001";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn golden_state_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root().join("tests/golden"))
        .unwrap()
        .map(|e| e.unwrap().path().join("state"))
        .filter(|p| p.join("incidents").is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn bundle_copy() -> TempDir {
    let dir = TempDir::new().unwrap();
    copy_tree(&root().join(BUNDLE), dir.path());
    dir
}

fn edit_incident(dir: &Path, edit: impl FnOnce(&mut Value)) {
    let path = dir.join("incident.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut value);
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn state_copy(edit: impl FnOnce(&mut Value)) -> TempDir {
    let state = TempDir::new().unwrap();
    let target = state.path().join("incidents/6f1c2a9e-2001");
    copy_tree(&root().join(BUNDLE), &target);
    edit_incident(&target, edit);
    state
}

fn bless_requested() -> bool {
    std::env::var("BLESS").is_ok_and(|v| v == "1")
}

fn check_golden(name: &str, produced: &str) {
    let path = root().join("tests/golden-report").join(name);
    if bless_requested() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, produced).unwrap();
        return;
    }
    let want = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(want, produced, "{name} differs, run with BLESS=1");
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gpu-blackbox"))
        .args(args)
        .output()
        .unwrap()
}

fn path_arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[test]
fn markdown_report_matches_the_golden() {
    let report = load(&root().join(BUNDLE)).unwrap();
    check_golden("xid79-single.md", &render_markdown(&report));
}

#[test]
fn json_report_matches_the_golden() {
    let report = load(&root().join(BUNDLE)).unwrap();
    check_golden("xid79-single.json", &render_json(&report));
}

#[test]
fn the_cli_prints_markdown_by_default_and_json_on_request() {
    let bundle = root().join(BUNDLE);
    let md = run(&["report", path_arg(&bundle)]);
    assert_eq!(md.status.code(), Some(0), "{md:?}");
    let report = load(&bundle).unwrap();
    assert_eq!(
        String::from_utf8(md.stdout).unwrap(),
        render_markdown(&report)
    );
    let json = run(&["report", path_arg(&bundle), "--format", "json"]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    let parsed: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(parsed["incident_id"], "6f1c2a9e-2001");
}

#[test]
fn the_cli_writes_to_a_file_with_out() {
    let bundle = root().join(BUNDLE);
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("postmortem.md");
    let result = run(&["report", path_arg(&bundle), "--out", path_arg(&out)]);
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    assert!(result.stdout.is_empty());
    let text = fs::read_to_string(out).unwrap();
    assert!(text.starts_with("# GPU incident 6f1c2a9e-2001\n"));
}

#[test]
fn the_cli_fails_on_a_directory_without_incident_json() {
    let dir = TempDir::new().unwrap();
    let result = run(&["report", path_arg(dir.path())]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("incident.json"));
}

#[test]
fn an_unknown_xid_code_is_reported_as_unknown() {
    let dir = bundle_copy();
    edit_incident(dir.path(), |v| {
        v["triggers"][0]["code"] = json!(9999);
        v["triggers"][0]["kind"]["code"] = json!(9999);
    });
    let report = load(dir.path()).unwrap();
    let finding = &report.faults[0];
    assert!(!finding.known);
    assert_eq!(finding.likely_cause, "unknown");
    let md = render_markdown(&report);
    assert!(md.contains("### Xid 9999\n"), "{md}");
    assert!(md.contains("not in the built-in table"));
    assert!(md.contains("https://docs.nvidia.com/deploy/xid-errors/"));
    let json: Value = serde_json::from_str(&render_json(&report)).unwrap();
    assert_eq!(json["faults"][0]["known"], false);
}

#[test]
fn a_bundle_without_environment_json_still_reports() {
    let dir = bundle_copy();
    fs::remove_file(dir.path().join("environment.json")).unwrap();
    let report = load(dir.path()).unwrap();
    let md = render_markdown(&report);
    assert!(md.contains("environment.json is missing"), "{md}");
    assert!(md.contains("0000:3b:00.0 (model unknown)"), "{md}");
    assert!(!md.contains("NVIDIA driver"));
    let json: Value = serde_json::from_str(&render_json(&report)).unwrap();
    assert_eq!(json["data_quality"]["environment_file"], "missing");
    assert!(json["summary"]["nvidia_driver"].is_null());
}

#[test]
fn an_unreadable_environment_json_is_called_unreadable() {
    let dir = bundle_copy();
    fs::write(dir.path().join("environment.json"), "{not json").unwrap();
    let report = load(dir.path()).unwrap();
    assert_eq!(report.data_quality.environment_file, "unreadable");
}

#[test]
fn a_slurm_job_shows_up_when_the_bundle_has_one() {
    let dir = bundle_copy();
    edit_incident(dir.path(), |v| {
        let c = &mut v["attribution"]["candidates"][0];
        c["slurm_job_id"] = json!("48213");
        c["slurm_step"] = json!("batch");
        c["env"] = json!({"RANK": "3", "WORLD_SIZE": "8"});
    });
    let md = render_markdown(&load(dir.path()).unwrap());
    assert!(md.contains("| Slurm job |"), "{md}");
    assert!(md.contains("48213 (step batch)"));
    assert!(md.contains("`RANK=3 WORLD_SIZE=8`"));
}

#[test]
fn the_slurm_column_is_absent_without_the_field() {
    let md = render_markdown(&load(&root().join(BUNDLE)).unwrap());
    assert!(!md.contains("Slurm"));
}

#[test]
fn a_newer_schema_version_is_refused() {
    let dir = bundle_copy();
    edit_incident(dir.path(), |v| v["schema_version"] = json!(2));
    let error = load(dir.path()).unwrap_err().to_string();
    assert!(error.contains("schema_version 2"), "{error}");
}

#[test]
fn every_golden_bundle_renders() {
    for state in golden_state_dirs() {
        for entry in fs::read_dir(state.join("incidents")).unwrap() {
            let bundle = entry.unwrap().path();
            let report = load(&bundle).unwrap_or_else(|e| panic!("{}: {e}", bundle.display()));
            let md = render_markdown(&report);
            assert!(
                md.contains("## For the vendor ticket"),
                "{}",
                bundle.display()
            );
            serde_json::from_str::<Value>(&render_json(&report)).unwrap();
        }
    }
}

#[test]
fn npd_reports_a_fresh_incident_with_pod_and_bundle() {
    let state = root().join("tests/golden/xid79-single/state");
    let verdict = npd::check(&state, 900, OPENED_MS + 100_000, Some(GOLDEN_BOOT));
    assert_eq!(
        verdict,
        Verdict::Problem(
            "GPU fault: nvidia_xid 79 on 0000:3b:00.0 pod 1a2b3c4d bundle 6f1c2a9e-2001"
                .to_string()
        )
    );
    assert_eq!(verdict.exit_code(), 1);
}

#[test]
fn npd_is_ok_when_the_incident_is_old_and_the_boot_changed() {
    let state = root().join("tests/golden/xid79-single/state");
    let verdict = npd::check(&state, 900, OPENED_MS + 901_000, Some("another-boot"));
    assert_eq!(verdict, Verdict::Ok);
    assert_eq!(verdict.exit_code(), 0);
}

#[test]
fn npd_keeps_reporting_while_a_boot_quarantine_is_active() {
    let state = root().join("tests/golden/xid79-single/state");
    let verdict = npd::check(&state, 900, OPENED_MS + 86_400_000, Some(GOLDEN_BOOT));
    assert_eq!(verdict.exit_code(), 1);
    assert!(verdict.line().contains("nvidia_xid 79"));
}

#[test]
fn npd_without_a_boot_id_uses_the_boot_of_the_newest_incident() {
    let state = root().join("tests/golden/xid79-single/state");
    let verdict = npd::check(&state, 900, OPENED_MS + 86_400_000, None);
    assert_eq!(verdict.exit_code(), 1);
}

#[test]
fn npd_ignores_an_until_incident_quarantine_once_the_incident_closed() {
    let state = state_copy(|v| {
        v["quarantine"][0]["until"] = json!("incident");
    });
    let verdict = npd::check(state.path(), 900, OPENED_MS + 86_400_000, Some(GOLDEN_BOOT));
    assert_eq!(verdict, Verdict::Ok);
}

#[test]
fn npd_counts_an_until_incident_quarantine_of_an_open_incident() {
    let state = state_copy(|v| {
        v["quarantine"][0]["until"] = json!("incident");
        v["status"] = json!("open");
        v["closed_at"] = Value::Null;
    });
    let verdict = npd::check(state.path(), 900, OPENED_MS + 86_400_000, Some(GOLDEN_BOOT));
    assert_eq!(verdict.exit_code(), 1);
}

#[test]
fn npd_is_unknown_when_the_state_dir_is_unreadable() {
    let dir = TempDir::new().unwrap();
    let verdict = npd::check(&dir.path().join("missing"), 900, 0, None);
    assert_eq!(verdict.exit_code(), 2);
    assert!(verdict.line().starts_with("GPU state unknown: "));
    assert!(verdict.line().len() <= MAX_LINE_BYTES);
}

#[test]
fn npd_is_ok_on_an_empty_incidents_dir() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("incidents")).unwrap();
    assert_eq!(npd::check(dir.path(), 900, now_ms(), None), Verdict::Ok);
}

#[test]
fn npd_skips_unreadable_bundles() {
    let dir = TempDir::new().unwrap();
    let broken = dir.path().join("incidents/aa-1");
    fs::create_dir_all(&broken).unwrap();
    fs::write(broken.join("incident.json"), "{").unwrap();
    assert_eq!(npd::check(dir.path(), 900, now_ms(), None), Verdict::Ok);
}

#[test]
fn npd_adds_the_slurm_job_and_stays_within_80_bytes() {
    let state = state_copy(|v| {
        v["attribution"]["candidates"][0]["slurm_job_id"] = json!("4821377");
    });
    let verdict = npd::check(state.path(), 900, OPENED_MS + 1_000, Some(GOLDEN_BOOT));
    let line = verdict.line();
    assert!(line.contains(" job 4821377 "), "{line}");
    assert!(line.len() <= MAX_LINE_BYTES, "{line}");
    assert!(line.ends_with("bundle 6f1c2a9e-2001"));
}

#[test]
fn npd_drops_pod_before_job_when_the_line_is_too_long() {
    let state = state_copy(|v| {
        v["attribution"]["candidates"][0]["slurm_job_id"] = json!("48213770001");
    });
    let line = npd::check(state.path(), 900, OPENED_MS + 1_000, Some(GOLDEN_BOOT)).line();
    assert!(line.len() <= MAX_LINE_BYTES, "{line}");
    assert!(line.contains("job 48213770001"), "{line}");
    assert!(!line.contains("pod "), "{line}");
}

#[test]
fn npd_lines_for_every_golden_state_dir_fit_80_bytes() {
    let dirs = golden_state_dirs();
    assert!(dirs.len() >= 10);
    for state in dirs {
        let hardware = npd::check_class(
            &state,
            10_000_000_000,
            now_ms(),
            None,
            npd::NpdClass::Hardware,
        );
        let application = npd::check_class(
            &state,
            10_000_000_000,
            now_ms(),
            None,
            npd::NpdClass::Application,
        );
        assert!(
            hardware.exit_code() == 1 || application.exit_code() == 1,
            "{}",
            state.display()
        );
        for verdict in [hardware, application] {
            let line = verdict.line();
            assert!(line.len() <= MAX_LINE_BYTES, "{line}");
            assert!(!line.contains('\n'));
        }
    }
}

#[test]
fn npd_check_cli_is_ok_on_a_golden_state_dir_with_the_default_window() {
    let state = root().join("tests/golden/xid79-single/state");
    let out = run(&["npd-check", "--state-dir", path_arg(&state)]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "GPU ok\n");
}

#[test]
fn npd_check_cli_reports_a_fresh_incident_in_a_temp_dir() {
    let now = now_ms();
    let boot = npd::current_boot_id().expect("a Linux host has a boot id");
    let state = state_copy(|v| {
        v["opened_at"]["wall_ms"] = json!(now - 5_000);
        v["closed_at"]["wall_ms"] = json!(now - 1_000);
        v["quarantine"] = json!([]);
        v["node"]["boot_id"] = json!(boot);
    });
    let out = run(&["npd-check", "--state-dir", path_arg(state.path())]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.len() <= MAX_LINE_BYTES + 1);
    assert!(text.starts_with("GPU fault: nvidia_xid 79 on 0000:3b:00.0"));
    let narrow = run(&[
        "npd-check",
        "--state-dir",
        path_arg(state.path()),
        "--since",
        "1",
    ]);
    assert_eq!(narrow.status.code(), Some(0), "{narrow:?}");
}

#[test]
fn npd_check_cli_reports_an_active_quarantine_of_the_current_boot() {
    let boot = npd::current_boot_id().expect("a Linux host has a boot id");
    let state = state_copy(|v| {
        v["node"]["boot_id"] = json!(boot);
    });
    let out = run(&["npd-check", "--state-dir", path_arg(state.path())]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .starts_with("GPU fault: nvidia_xid 79")
    );
}

#[test]
fn npd_check_cli_exits_2_on_a_missing_state_dir() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("nothing");
    let out = run(&["npd-check", "--state-dir", path_arg(&missing)]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.len() <= MAX_LINE_BYTES + 1);
}

#[test]
fn npd_hardware_check_ignores_an_application_incident_and_the_application_check_reports_it() {
    let state = state_copy(|v| {
        v["triggers"][0]["kind"] =
            json!({"kind": "nvidia_xid", "code": 45, "pid": null, "name": null});
        v["triggers"][0]["code"] = json!(45);
        v["triggers"][0]["class"] = json!("application");
        v["quarantine"] = json!([]);
    });
    let now = OPENED_MS + 100_000;
    let hardware = npd::check(state.path(), 900, now, Some(GOLDEN_BOOT));
    assert_eq!(hardware, Verdict::Ok);
    let application = npd::check_class(
        state.path(),
        900,
        now,
        Some(GOLDEN_BOOT),
        npd::NpdClass::Application,
    );
    assert_eq!(application.exit_code(), 1);
    assert!(
        application
            .line()
            .starts_with("GPU app fault: nvidia_xid 45"),
        "{}",
        application.line()
    );
}

#[test]
fn npd_until_recovery_quarantine_does_not_hold_the_node_forever() {
    let state = state_copy(|v| {
        v["quarantine"][0]["until"] = json!("until_recovery");
    });
    let verdict = npd::check(state.path(), 900, OPENED_MS + 86_400_000, Some(GOLDEN_BOOT));
    assert_eq!(verdict, Verdict::Ok);
}

#[test]
fn npd_reports_a_suppressed_hardware_trigger() {
    let state = TempDir::new().unwrap();
    fs::create_dir_all(state.path().join("incidents")).unwrap();
    let line = json!({
        "at": {"mono_us": 1, "wall_ms": OPENED_MS},
        "last_at": {"mono_us": 2, "wall_ms": OPENED_MS + 1000},
        "count": 3,
        "class": "hardware",
        "incident": null,
        "trigger": {
            "kind": {"kind": "nvidia_xid", "code": 79, "pid": null, "name": null},
            "code": 79,
            "gpu_bdf": "0000:3b:00.0",
            "source": ["kmsg"],
            "kmsg_seq": 5,
            "kmsg_ts_usec": 1,
            "received_at": {"mono_us": 1, "wall_ms": OPENED_MS},
            "event_time_us": 1,
            "backfilled": false,
            "raw": ["x"]
        }
    });
    fs::write(state.path().join("suppressed.jsonl"), format!("{line}\n")).unwrap();
    let verdict = npd::check(state.path(), 900, OPENED_MS + 10_000, Some("x"));
    assert_eq!(
        verdict,
        Verdict::Problem("GPU fault: nvidia_xid 79 on 0000:3b:00.0 suppressed".to_string())
    );
    let later = npd::check(state.path(), 900, OPENED_MS + 2_000_000, Some("x"));
    assert_eq!(later, Verdict::Ok);
}
