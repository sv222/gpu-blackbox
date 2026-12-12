#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const NO_NVML: &str = "nvml_lib = \"/nonexistent/libnvidia-ml.so.1\"\n";
const SECRET: &str = "SEKRET";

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

fn root_with_cmdline(argv: &[&str]) -> TempDir {
    let dir = TempDir::new().unwrap();
    copy_tree(&basic_root(), dir.path());
    let mut raw = Vec::new();
    for arg in argv {
        raw.extend_from_slice(arg.as_bytes());
        raw.push(0);
    }
    fs::write(dir.path().join("proc/100/cmdline"), raw).unwrap();
    dir
}

fn config_file(dir: &Path, extra: &str) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(&path, format!("{NO_NVML}{extra}")).unwrap();
    path
}

fn run(args: &[&str]) -> Output {
    if matches!(args.first(), Some(&("doctor" | "snapshot" | "run"))) {
        assert!(
            args.contains(&"--config"),
            "{args:?} would read the host config, pass --config"
        );
    }
    Command::new(env!("CARGO_BIN_EXE_gpu-blackbox"))
        .args(args)
        .output()
        .unwrap()
}

fn path_arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn snapshot(root: &Path, config: &Path) -> Output {
    run(&[
        "snapshot",
        "--root",
        path_arg(root),
        "--fixture-fs",
        "--config",
        path_arg(config),
    ])
}

fn cmdline_of_pid_100(out: &Output) -> Vec<String> {
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let procs = json["procs"]["data"]["processes"].as_array().unwrap();
    let process = procs.iter().find(|p| p["pid"] == 100).unwrap();
    process["cmdline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn doctor_exit_code() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let with_kmsg = root_with_kmsg();
    let ok = run(&[
        "doctor",
        "--root",
        path_arg(with_kmsg.path()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let table = String::from_utf8(ok.stdout).unwrap();
    assert!(table.starts_with("NAME"));
    assert!(table.lines().any(|l| l.starts_with("kmsg")));

    let missing = run(&[
        "doctor",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stdout).unwrap().contains("kmsg"));
}

#[test]
fn doctor_probes_the_configured_nvml_lib() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let with_kmsg = root_with_kmsg();
    let out = run(&[
        "doctor",
        "--root",
        path_arg(with_kmsg.path()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
    ]);
    let table = String::from_utf8(out.stdout).unwrap();
    let nvml = table.lines().find(|l| l.starts_with("nvml")).unwrap();
    assert!(nvml.contains("no"), "{nvml}");
    assert!(nvml.contains("/nonexistent/libnvidia-ml.so.1"), "{nvml}");
}

#[test]
fn doctor_with_a_bad_config_exits_2() {
    let cfg_dir = TempDir::new().unwrap();
    let config = cfg_dir.path().join("config.toml");
    fs::write(&config, "perod_ms = 1\n").unwrap();
    let out = run(&[
        "doctor",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
    ]);
    assert_eq!(out.status.code(), Some(2));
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
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let out = snapshot(&basic_root(), &config);
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["procs"]["state"], "fresh");
    assert_eq!(
        json["procs"]["data"]["processes"].as_array().unwrap().len(),
        3
    );
}

#[test]
fn snapshot_default_policy_prints_only_argv0() {
    let root = root_with_cmdline(&[
        "/home/alice/venv/bin/python3",
        "train.py",
        "--token",
        SECRET,
        "HF_TOKEN=SEKRET",
    ]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let out = snapshot(root.path(), &config);
    assert_eq!(
        cmdline_of_pid_100(&out),
        ["/home/<redacted>/venv/bin/python3"]
    );
    assert!(!String::from_utf8(out.stdout).unwrap().contains(SECRET));
}

#[test]
fn snapshot_full_policy_masks_secrets_and_home() {
    let root = root_with_cmdline(&[
        "python3",
        "train.py",
        "--token",
        SECRET,
        "--api-key=SEKRET",
        "HF_TOKEN=SEKRET",
        "--data=/home/alice/d",
        "postgres://u:SEKRET@db/app",
        "--epochs",
        "10",
    ]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "cmdline_policy = \"full\"\n");
    let out = snapshot(root.path(), &config);
    let cmdline = cmdline_of_pid_100(&out);
    assert_eq!(
        cmdline,
        [
            "python3",
            "train.py",
            "--token",
            "<redacted>",
            "--api-key=<redacted>",
            "HF_TOKEN=<redacted>",
            "--data=/home/<redacted>/d",
            "postgres://u:<redacted>@db/app",
            "--epochs",
            "10",
        ]
    );
    assert!(!String::from_utf8(out.stdout).unwrap().contains(SECRET));
}

#[test]
fn snapshot_none_policy_prints_no_cmdline() {
    let root = root_with_cmdline(&["python3", "--token", SECRET]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "cmdline_policy = \"none\"\n");
    let out = snapshot(root.path(), &config);
    assert!(cmdline_of_pid_100(&out).is_empty());
    assert!(!String::from_utf8(out.stdout).unwrap().contains(SECRET));
}

#[test]
fn snapshot_masks_a_secret_inside_a_rewritten_argv0() {
    let root = root_with_cmdline(&["python3 train.py --token SEKRET --lr 3"]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let out = snapshot(root.path(), &config);
    assert_eq!(
        cmdline_of_pid_100(&out),
        ["python3 train.py --token <redacted> --lr 3"]
    );
}

#[test]
fn snapshot_applies_redact_extra() {
    let root = root_with_cmdline(&["python3", "s3://bucket/key-SEKRET"]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(
        cfg_dir.path(),
        "cmdline_policy = \"full\"\nredact_extra = [\"s3://\\\\S+\"]\n",
    );
    let out = snapshot(root.path(), &config);
    assert_eq!(cmdline_of_pid_100(&out), ["python3", "<redacted>"]);
}

#[test]
fn snapshot_keeps_home_when_redact_home_is_off() {
    let root = root_with_cmdline(&["/home/alice/bin/python3"]);
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "redact_home = false\n");
    let out = snapshot(root.path(), &config);
    assert_eq!(cmdline_of_pid_100(&out), ["/home/alice/bin/python3"]);
}

#[test]
fn snapshot_with_a_bad_redact_extra_regex_exits_2() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "redact_extra = [\"(\"]\n");
    let out = snapshot(&basic_root(), &config);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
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

fn make_fifo(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    nix::unistd::mkfifo(path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
}

#[test]
fn snapshot_stops_after_the_timeout_when_a_driver_read_is_stuck() {
    let root = TempDir::new().unwrap();
    copy_tree(&basic_root(), root.path());
    make_fifo(
        &root
            .path()
            .join("proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information"),
    );
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let started = std::time::Instant::now();
    let out = run(&[
        "snapshot",
        "--root",
        path_arg(root.path()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
        "--timeout",
        "1",
    ]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap().trim(),
        "snapshot timed out after 1 s: a GPU driver read is stuck"
    );
}

#[test]
fn doctor_reports_a_stuck_check_and_exits_3_after_the_table() {
    let root = root_with_kmsg();
    make_fifo(&root.path().join("dev/pmsg0"));
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let state = TempDir::new().unwrap();
    let out = run(&[
        "doctor",
        "--root",
        path_arg(root.path()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
        "--state-dir",
        path_arg(state.path()),
        "--timeout",
        "1",
    ]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let table = String::from_utf8(out.stdout).unwrap();
    let pmsg = table.lines().find(|l| l.starts_with("pmsg")).unwrap();
    assert!(pmsg.contains("no"), "{pmsg}");
    assert!(pmsg.contains("timed out (driver read stuck)"), "{pmsg}");
    assert!(
        pmsg.contains("check dmesg for GPU errors; the driver may need a reset"),
        "{pmsg}"
    );
    let kmsg = table.lines().find(|l| l.starts_with("kmsg")).unwrap();
    assert!(kmsg.contains("yes"), "{kmsg}");
    let state_dir = table.lines().find(|l| l.starts_with("state_dir")).unwrap();
    assert!(
        state_dir.contains("not run: timeout reached"),
        "{state_dir}"
    );
}

#[test]
fn a_zero_timeout_is_rejected() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let out = run(&[
        "snapshot",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
        "--timeout",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

fn history_bundle(state: &Path, id: &str, boot: &str, opened_ms: i64, code: u32, uuid: &str) {
    let dir = state.join("incidents").join(id);
    fs::create_dir_all(&dir).unwrap();
    let stamp = |ms: i64| serde_json::json!({"mono_us": 1, "wall_ms": ms});
    let incident = serde_json::json!({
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
        "node": {"hostname": "h", "boot_id": boot, "kernel": "6.8"},
        "triggers": [{
            "kind": {"kind": "nvidia_xid", "code": code, "pid": null, "name": null},
            "code": code,
            "gpu_bdf": "0000:3b:00.0",
            "source": ["kmsg"],
            "kmsg_seq": null,
            "kmsg_ts_usec": null,
            "received_at": stamp(opened_ms),
            "event_time_us": 0,
            "backfilled": false,
            "raw": []
        }],
        "windows": {"pre_count": 0, "post_count": 0, "period_ms": 5000, "first_at": null, "last_at": null},
        "attribution": {"candidates": [], "unattributed": []},
        "collection": {"sources": [], "warnings": [], "errors": [], "redacted": [], "truncated": []},
        "files": []
    });
    fs::write(dir.join("incident.json"), incident.to_string()).unwrap();
    let env = serde_json::json!({"gpus": [{"bdf": "0000:3b:00.0", "model": "NVIDIA H100", "uuid": uuid}]});
    fs::write(dir.join("environment.json"), env.to_string()).unwrap();
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[test]
fn history_exits_1_for_a_gpu_to_replace_and_prints_json() {
    let state = TempDir::new().unwrap();
    let day = 86_400_000;
    history_bundle(state.path(), "a", "boot-1", now_ms() - 2 * day, 79, "GPU-1");
    history_bundle(state.path(), "b", "boot-2", now_ms() - day, 79, "GPU-1");
    let out = run(&[
        "history",
        "--state-dir",
        path_arg(state.path()),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["window_days"], 30);
    assert_eq!(json["skipped"], 0);
    assert_eq!(json["gpus"][0]["id"], "GPU-1");
    assert_eq!(json["gpus"][0]["verdict"], "replace");
    assert_eq!(json["gpus"][0]["boots"], 2);

    let text = run(&["history", "--state-dir", path_arg(state.path())]);
    assert_eq!(text.status.code(), Some(1));
    let table = String::from_utf8(text.stdout).unwrap();
    assert!(table.starts_with("GPU"), "{table}");
    assert!(table.contains("replace"), "{table}");
}

#[test]
fn history_exits_0_when_nothing_is_to_replace_and_honours_days() {
    let state = TempDir::new().unwrap();
    let day = 86_400_000;
    history_bundle(
        state.path(),
        "a",
        "boot-1",
        now_ms() - 40 * day,
        79,
        "GPU-1",
    );
    history_bundle(state.path(), "b", "boot-2", now_ms() - day, 79, "GPU-1");
    let out = run(&["history", "--state-dir", path_arg(state.path())]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8(out.stdout).unwrap().contains("watch"));
    let wide = run(&[
        "history",
        "--state-dir",
        path_arg(state.path()),
        "--days",
        "60",
    ]);
    assert_eq!(wide.status.code(), Some(1));
}

#[test]
fn history_on_a_missing_state_dir_exits_2() {
    let state = TempDir::new().unwrap();
    let out = run(&[
        "history",
        "--state-dir",
        path_arg(&state.path().join("nope")),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_missing_root_exits_2_with_a_next_step() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "");
    let out = run(&[
        "snapshot",
        "--root",
        "/nonexistent-gbb-root",
        "--config",
        path_arg(&config),
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let text = stderr_of(&out);
    assert!(text.contains("--root /nonexistent-gbb-root"), "{text}");
    assert!(text.contains("not a directory"), "{text}");
}

#[test]
fn a_missing_config_file_says_how_to_fix_it() {
    let out = run(&[
        "doctor",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
        "--config",
        "/nonexistent-gbb-config.toml",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("--config"), "{out:?}");
}

#[test]
fn path_errors_of_the_read_commands_have_a_next_step() {
    let report = run(&["report", "/nonexistent-gbb-bundle"]);
    assert_eq!(report.status.code(), Some(2));
    assert!(stderr_of(&report).contains("incident.json"));

    let history = run(&["history", "--state-dir", "/nonexistent-gbb-state"]);
    assert_eq!(history.status.code(), Some(2));
    assert!(stderr_of(&history).contains("--state-dir"));

    let npd = run(&["npd-check", "--state-dir", "/nonexistent-gbb-state"]);
    assert_eq!(npd.status.code(), Some(2));
    assert!(stderr_of(&npd).contains("--state-dir"));

    let replay = run(&["replay", "/nonexistent-gbb-scenario", "--out", "/tmp/gbb-x"]);
    assert_eq!(replay.status.code(), Some(2));
    assert!(stderr_of(&replay).contains("scenario.toml"));
}

#[test]
fn npd_check_exit_2_stderr_gives_the_real_reason() {
    let state = TempDir::new().unwrap();
    fs::create_dir_all(state.path().join("incidents")).unwrap();
    fs::write(state.path().join("quarantine.json"), "{not json").unwrap();
    let out = run(&["npd-check", "--state-dir", path_arg(state.path())]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr_of(&out);
    assert!(err.contains("quarantine.json is corrupt"), "{err}");
    assert!(!err.contains("pass the daemon state dir"), "{err}");
}

#[test]
fn write_and_delete_refusals_have_a_next_step() {
    let scenario =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios/xid79-single");
    let out = TempDir::new().unwrap();
    let replayed = run(&["replay", path_arg(&scenario), "--out", path_arg(out.path())]);
    assert_eq!(replayed.status.code(), Some(0), "{replayed:?}");
    let bundle = fs::read_dir(out.path().join("state/incidents"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();

    let report = run(&[
        "report",
        path_arg(&bundle),
        "--out",
        "/proc/gbb-missing/y.md",
    ]);
    assert_eq!(report.status.code(), Some(2), "{report:?}");
    let message = stderr_of(&report);
    assert!(message.contains("/proc/gbb-missing/y.md"), "{message}");
    assert!(
        message.contains("check that the directory exists and is writable"),
        "{message}"
    );

    let foreign = TempDir::new().unwrap();
    fs::create_dir(foreign.path().join("state")).unwrap();
    let refused = run(&[
        "replay",
        path_arg(&scenario),
        "--out",
        path_arg(foreign.path()),
    ]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let message = stderr_of(&refused);
    assert!(message.contains("refusing to delete"), "{message}");
    assert!(
        message.contains("pass an empty directory or one made by replay"),
        "{message}"
    );
}

#[test]
fn a_bad_redact_extra_names_the_key() {
    let cfg_dir = TempDir::new().unwrap();
    let config = config_file(cfg_dir.path(), "redact_extra = [\"(\"]\n");
    let out = run(&[
        "snapshot",
        "--root",
        path_arg(&basic_root()),
        "--fixture-fs",
        "--config",
        path_arg(&config),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("redact_extra"), "{out:?}");
}
