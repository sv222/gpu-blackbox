#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

fn basic_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios/_shared/roots/basic")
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

fn root_with_kmsg() -> TempDir {
    let dir = TempDir::new().unwrap();
    copy_tree(&basic_root(), dir.path());
    fs::create_dir_all(dir.path().join("dev")).unwrap();
    fs::write(dir.path().join("dev/kmsg"), "6,1,100,-;hello\n").unwrap();
    dir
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

#[test]
fn doctor_exit_code() {
    let with_kmsg = root_with_kmsg();
    let ok = run(&[
        "doctor",
        "--root",
        path_arg(with_kmsg.path()),
        "--fixture-fs",
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let table = String::from_utf8(ok.stdout).unwrap();
    assert!(table.starts_with("NAME"));
    assert!(table.lines().any(|l| l.starts_with("kmsg")));

    let missing = run(&["doctor", "--root", path_arg(&basic_root()), "--fixture-fs"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stdout).unwrap().contains("kmsg"));
}

#[test]
fn no_subcommand_prints_help_and_exits_2() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Usage"));
    assert!(text.contains("doctor"));
}

#[test]
fn snapshot_cli_json() {
    let out = run(&[
        "snapshot",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["procs"]["state"], "fresh");
    assert_eq!(
        json["procs"]["data"]["processes"].as_array().unwrap().len(),
        3
    );
}

#[test]
fn schema_cli_matches_file() {
    let out = run(&["schema"]);
    assert_eq!(out.status.code(), Some(0));
    let committed = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/schema/incident-v1.json"
    ))
    .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), committed);
}

#[test]
fn replay_writes_state_and_access_log() {
    let scenario =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios/xid79-single");
    let out = TempDir::new().unwrap();
    let result = run(&["replay", path_arg(&scenario), "--out", path_arg(out.path())]);
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    assert!(out.path().join("access.log").is_file());
    assert!(out.path().join("state/incidents").is_dir());

    let missing = run(&[
        "replay",
        path_arg(&scenario.join("nope")),
        "--out",
        path_arg(out.path()),
    ]);
    assert_eq!(missing.status.code(), Some(2));
}
