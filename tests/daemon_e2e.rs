#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

mod common;

use common::mock_lib;
use gpu_blackbox::config::Config;
use nix::sys::signal::{Signal, kill};
use nix::sys::stat::Mode;
use nix::time::{ClockId, clock_gettime};
use nix::unistd::{Pid, mkfifo};
use serde_json::Value;
use tempfile::TempDir;

const BOOT_ID: &str = "6f1c2a9e-0000-4000-8000-000000000001";
const BOOT8: &str = "6f1c2a9e";
const PERIOD_MS: u64 = 500;
const NO_NVML_LIB: &str = "/nonexistent.so";
const DEVCD_LINK: &str = "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0";
const XID79: &str =
    "NVRM: Xid (PCI:0000:03:00): 79, pid=100, name=python3, GPU has fallen off the bus.";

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

fn put(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn mono_us() -> u64 {
    let ts = clock_gettime(ClockId::CLOCK_MONOTONIC).unwrap();
    ts.tv_sec() as u64 * 1_000_000 + ts.tv_nsec() as u64 / 1_000
}

fn wait_until(what: &str, within: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(cond(), "timed out after {within:?} waiting for {what}");
}

struct Node {
    work: TempDir,
    kmsg: File,
    seq: u64,
}

impl Node {
    fn new(extra_config: &str) -> Node {
        let work = TempDir::new().unwrap();
        let root = work.path().join("root");
        copy_tree(&basic_root(), &root);
        put(&root, "proc/sys/kernel/random/boot_id", BOOT_ID);
        put(&root, "proc/sys/kernel/osrelease", "6.8.0-test");
        put(&root, "etc/hostname", "gpu-node-e2e");
        let fifo = root.join("dev/kmsg");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();
        let kmsg = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let host_independent = if extra_config.contains("nvml_lib") {
            String::new()
        } else {
            format!("nvml_lib = \"{NO_NVML_LIB}\"\n")
        };
        fs::write(
            work.path().join("config.toml"),
            format!("period_ms = {PERIOD_MS}\nquiet_seconds = 2\n{host_independent}{extra_config}"),
        )
        .unwrap();
        Node {
            work,
            kmsg,
            seq: 1000,
        }
    }

    fn root(&self) -> PathBuf {
        self.work.path().join("root")
    }

    fn state(&self) -> PathBuf {
        self.work.path().join("state")
    }

    fn access_log(&self) -> PathBuf {
        self.work.path().join("access.log")
    }

    fn put_in_root(&self, rel: &str, body: &str) {
        put(&self.root(), rel, body);
    }

    fn add_amd_ras(&self) {
        self.put_in_root(
            "sys/class/drm/card0/device.link",
            "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0",
        );
        self.put_in_root(
            "sys/class/drm/card0/device/ras/umc_err_count",
            "ue: 0\nce: 0\n",
        );
    }

    fn block_fdinfo(&self) {
        let path = self.root().join("proc/100/fdinfo/3");
        fs::remove_file(&path).unwrap();
        mkfifo(&path, Mode::from_bits_truncate(0o600)).unwrap();
    }

    fn block_nvidia_information(&self) {
        let dir = self.root().join("proc/driver/nvidia/gpus/0000%3A03%3A00.0");
        fs::create_dir_all(&dir).unwrap();
        mkfifo(&dir.join("information"), Mode::from_bits_truncate(0o600)).unwrap();
    }

    fn add_devcoredump(&self) {
        self.put_in_root("sys/class/devcoredump/devcd1/data", "dump-bytes");
        self.put_in_root(
            "sys/class/devcoredump/devcd1/failing_device.link",
            DEVCD_LINK,
        );
    }

    fn spawn(&self, extra_env: &[(&str, &Path)]) -> Daemon {
        let _ = fs::remove_file(self.access_log());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gpu-blackbox"));
        cmd.arg("run")
            .arg("--root")
            .arg(self.root())
            .arg("--state-dir")
            .arg(self.state())
            .arg("--config")
            .arg(self.work.path().join("config.toml"))
            .arg("--fixture-fs")
            .env("GBB_ACCESS_LOG", self.access_log())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        let mut child = cmd.spawn().unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        let pipe = child.stderr.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                let mut text = sink.lock().unwrap();
                text.push_str(&line);
                text.push('\n');
            }
        });
        Daemon { child, stderr }
    }

    fn access_lines(&self) -> Vec<String> {
        fs::read_to_string(self.access_log())
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn wait_ready(&self, extra_path: Option<&str>) {
        wait_until(
            "first scan in the access log",
            Duration::from_secs(15),
            || {
                let lines = self.access_lines();
                let scanned = lines.iter().any(|l| l.ends_with(" /proc/100/fdinfo/3"))
                    || lines.iter().filter(|l| l.ends_with(" /proc")).count() >= 2;
                scanned && extra_path.is_none_or(|p| lines.iter().any(|l| l.ends_with(p)))
            },
        );
        thread::sleep(Duration::from_millis(3 * PERIOD_MS));
    }

    fn wait_scanning_other_processes(&self) {
        wait_until(
            "a scan of an unrelated process in the access log",
            Duration::from_secs(15),
            || {
                self.access_lines()
                    .iter()
                    .any(|l| l.contains(" /proc/400/"))
            },
        );
        thread::sleep(Duration::from_millis(3 * PERIOD_MS));
    }

    fn scans(&self) -> usize {
        self.access_lines()
            .iter()
            .filter(|l| l.ends_with(" /proc"))
            .count()
    }

    fn wait_scans(&self, more: usize) {
        let target = self.scans() + more;
        wait_until(
            &format!("{more} more scans in the access log"),
            Duration::from_secs(20),
            || self.scans() >= target,
        );
    }

    fn cursor_seq(&self) -> Option<u64> {
        let bytes = fs::read(self.state().join("kmsg-cursor.json")).ok()?;
        serde_json::from_slice::<Value>(&bytes).ok()?["last_seq"].as_u64()
    }

    fn settle(&mut self) {
        let marker = self.send(6, "unrelated kernel message");
        wait_until(
            "the kernel log cursor to pass the marker",
            Duration::from_secs(20),
            || self.cursor_seq().is_some_and(|seq| seq >= marker),
        );
        self.wait_scans(2);
    }

    fn send_raw(&mut self, line: &str) {
        self.kmsg.write_all(line.as_bytes()).unwrap();
        self.kmsg.write_all(b"\n").unwrap();
    }

    fn send(&mut self, level: u8, message: &str) -> u64 {
        self.seq += 1;
        let seq = self.seq;
        let line = format!("{level},{seq},{},-;{message}", mono_us());
        self.send_raw(&line);
        seq
    }

    fn incident_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = fs::read_dir(self.state().join("incidents"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        ids.sort();
        ids
    }

    fn incident_file(&self, id: &str, name: &str) -> PathBuf {
        self.state().join("incidents").join(id).join(name)
    }

    fn incident(&self, id: &str) -> Option<Value> {
        let bytes = fs::read(self.incident_file(id, "incident.json")).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn wait_for_incident(&self) -> String {
        let mut found = None;
        wait_until("an incident bundle", Duration::from_secs(20), || {
            found = self
                .incident_ids()
                .into_iter()
                .find(|id| self.incident(id).is_some());
            found.is_some()
        });
        found.unwrap()
    }

    fn wait_for_status(&self, id: &str, status: &str) -> Value {
        let mut last = None;
        wait_until(
            &format!("incident {id} status {status}"),
            Duration::from_secs(25),
            || {
                last = self.incident(id);
                last.as_ref().is_some_and(|v| v["status"] == status)
            },
        );
        last.unwrap()
    }
}

struct Daemon {
    child: Child,
    stderr: Arc<Mutex<String>>,
}

impl Daemon {
    fn log(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn signal(&self, signal: Signal) {
        kill(Pid::from_raw(self.child.id() as i32), signal).unwrap();
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn stop_with(&mut self, signal: Signal) -> ExitStatus {
        self.signal(signal);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "daemon still running 3 s after {signal}; log:\n{}",
                self.log()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate(&mut self) -> ExitStatus {
        self.stop_with(Signal::SIGTERM)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn names_of(sources: &Value) -> Vec<(String, String)> {
    sources
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap().to_string(),
                s["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn storm_gives_one_bundle() {
    let mut node = Node::new("");
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    for i in 0..40u32 {
        let code = if i % 2 == 0 { 45 } else { 74 };
        node.send(
            4,
            &format!(
                "NVRM: Xid (PCI:0000:{:02x}:00): {code}, pid=100, name=python3, channel 0x0000000a",
                3 + i % 8
            ),
        );
        thread::sleep(Duration::from_millis(50));
    }
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    assert_eq!(node.incident_ids(), vec![id.clone()], "{}", daemon.log());
    assert_eq!(incident["triggers"].as_array().unwrap().len(), 40);
    assert!(id.starts_with(BOOT8), "{id}");
}

#[test]
fn candidates_correct() {
    let mut node = Node::new("");
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    let candidates = incident["attribution"]["candidates"].as_array().unwrap();
    assert_eq!(candidates[0]["pid"], 100, "{}", daemon.log());
    assert_eq!(candidates[0]["gpu_bdf"], "0000:03:00.0");
    assert_eq!(incident["triggers"][0]["gpu_bdf"], "0000:03:00.0");
}

#[test]
fn unparsed_kmsg_line_is_kept_in_the_tail() {
    let mut node = Node::new("");
    let _daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send_raw("this line is not a kmsg record");
    node.send(4, XID79);
    node.send_raw("another broken line without header");
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    let tail = fs::read_to_string(node.incident_file(&id, "kmsg-tail.txt")).unwrap();
    assert!(tail.contains("this line is not a kmsg record"), "{tail}");
    assert!(tail.contains("Xid (PCI:0000:03:00): 79"), "{tail}");
    let incident = node.incident(&id).unwrap();
    let codes: Vec<&str> = incident["collection"]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["code"].as_str())
        .collect();
    assert!(codes.contains(&"parse_error"), "{codes:?}");
}

#[test]
fn no_read_of_dead_gpu_after_trigger() {
    let mut node = Node::new("");
    node.add_amd_ras();
    let _daemon = node.spawn(&[]);
    node.wait_ready(Some("/sys/class/drm/card0/device/ras/umc_err_count"));
    node.send(4, XID79);
    node.wait_for_incident();
    thread::sleep(Duration::from_millis(200));
    let mark = node.access_lines().len();
    thread::sleep(Duration::from_millis(4 * PERIOD_MS));
    let lines = node.access_lines();
    let after = &lines[mark..];
    assert!(
        after.iter().any(|l| l.contains(" /proc/400/")),
        "scanning stopped: {after:?}"
    );
    let touched: Vec<&String> = after
        .iter()
        .filter(|l| l.contains("/proc/100/fdinfo") || l.contains("/sys/class/drm/card0/device/ras"))
        .collect();
    assert!(touched.is_empty(), "{touched:?}");
}

#[test]
fn nvml_absent_still_works() {
    let mut node = Node::new("nvml_lib = \"/nonexistent.so\"\n");
    let _daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    let sources = names_of(&incident["collection"]["sources"]);
    assert!(
        sources.contains(&("nvml".to_string(), "unavailable".to_string())),
        "{sources:?}"
    );
}

fn nvml_lib_of(node: &Node) -> Option<PathBuf> {
    let text = fs::read_to_string(node.work.path().join("config.toml")).unwrap();
    Config::from_toml_str(&text).unwrap().nvml_lib
}

#[test]
fn node_config_never_falls_back_to_the_host_nvml() {
    assert_eq!(
        nvml_lib_of(&Node::new("")),
        Some(PathBuf::from(NO_NVML_LIB))
    );
    assert_eq!(
        nvml_lib_of(&Node::new("stall_min_ms = 1500\n")),
        Some(PathBuf::from(NO_NVML_LIB))
    );
    assert_eq!(
        nvml_lib_of(&Node::new("nvml_lib = \"/elsewhere.so\"\n")),
        Some(PathBuf::from("/elsewhere.so"))
    );
}

#[test]
fn nvml_mock_trigger() {
    let node = Node::new(&format!("nvml_lib = \"{}\"\n", mock_lib().display()));
    let scenario = node.work.path().join("scenario.json");
    fs::write(
        &scenario,
        r#"{"devices":[{"bdf":"0000:3b:00.0","uuid":"GPU-00000000-0000-0000-0000-000000000001"}],
"events":[{"after_ms":3000,"device":0,"type":"xid","data":79}]}"#,
    )
    .unwrap();
    let daemon = node.spawn(&[("MOCK_NVML_SCENARIO", scenario.as_path())]);
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    let trigger = &incident["triggers"][0];
    assert_eq!(
        trigger["source"],
        serde_json::json!(["nvml"]),
        "{}",
        daemon.log()
    );
    assert_eq!(trigger["gpu_bdf"], "0000:3b:00.0");
    assert_eq!(trigger["code"], 79);
}

#[test]
fn sigterm_closes_open_incident() {
    let mut node = Node::new("");
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    assert_eq!(node.incident(&id).unwrap()["status"], "open");
    let started = Instant::now();
    let status = daemon.terminate();
    assert_eq!(status.code(), Some(0), "{}", daemon.log());
    assert!(started.elapsed() < Duration::from_secs(3));
    let incident = node.incident(&id).unwrap();
    assert_eq!(incident["status"], "closed");
    assert!(incident["closed_at"].is_object());
}

#[test]
fn restart_does_not_duplicate() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_ready(None);
    let seq = node.send(4, XID79);
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    assert_eq!(first.terminate().code(), Some(0));

    node.send_raw(&format!("4,{seq},{},-;{XID79}", mono_us()));
    let second = node.spawn(&[]);
    node.settle();
    assert_eq!(node.incident_ids(), vec![id.clone()], "{}", second.log());
    assert_eq!(node.incident(&id).unwrap()["status"], "closed");
}

#[test]
fn restart_without_cursor_does_not_duplicate() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_ready(None);
    let seq = node.send(4, XID79);
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    assert_eq!(first.terminate().code(), Some(0));
    fs::remove_file(node.state().join("kmsg-cursor.json")).unwrap();

    node.send_raw(&format!("4,{seq},{},-;{XID79}", mono_us()));
    let second = node.spawn(&[]);
    node.settle();
    assert_eq!(node.incident_ids(), vec![id.clone()], "{}", second.log());
    assert_eq!(node.incident(&id).unwrap()["status"], "closed");
}

#[test]
fn a_new_xid_after_a_restart_gets_its_own_incident_and_the_old_bundle_gets_no_followup() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_scans(3);
    let seq = node.send(4, XID79);
    let old = node.wait_for_incident();
    node.wait_for_status(&old, "closed");
    assert_eq!(first.terminate().code(), Some(0));

    node.send_raw(&format!("4,{seq},{},-;{XID79}", mono_us()));
    let second = node.spawn(&[]);
    node.wait_scans(3);
    node.send(4, XID79);
    wait_until("a second bundle", Duration::from_secs(20), || {
        node.incident_ids().len() == 2
    });
    let ids = node.incident_ids();
    let new = ids.iter().find(|id| **id != old).unwrap().clone();
    node.wait_for_status(&new, "closed");
    assert!(!node.incident_file(&old, "followups.jsonl").exists());
    let incident = node.incident(&new).unwrap();
    assert_eq!(incident["triggers"][0]["backfilled"], false);
    assert_eq!(incident["triggers"][0]["kmsg_seq"], seq + 1);
    assert!(second.log().contains("incident opened"), "{}", second.log());
}

#[test]
fn a_fault_during_downtime_is_backfilled_once_and_not_again_at_the_next_restart() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_scans(3);
    node.send(6, "unrelated kernel message");
    wait_until("the cursor file", Duration::from_secs(10), || {
        node.state().join("kmsg-cursor.json").exists()
    });
    assert_eq!(first.terminate().code(), Some(0));

    let seq = node.send(4, XID79);
    let mut second = node.spawn(&[]);
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    assert_eq!(incident["triggers"][0]["backfilled"], true);
    assert_eq!(second.terminate().code(), Some(0));

    node.send_raw(&format!("4,{seq},{},-;{XID79}", mono_us()));
    let third = node.spawn(&[]);
    node.settle();
    assert_eq!(node.incident_ids(), vec![id], "{}", third.log());
}

#[test]
fn a_live_fault_after_a_backfilled_one_gets_its_own_ring_and_links_to_it() {
    let mut node = Node::new("");
    node.send(4, XID79);
    let _first = node.spawn(&[]);
    let old = node.wait_for_incident();
    let backfilled = node.wait_for_status(&old, "closed");
    assert_eq!(backfilled["triggers"][0]["backfilled"], true);
    node.wait_scans(3);

    node.send(4, XID79);
    wait_until("a second bundle", Duration::from_secs(20), || {
        node.incident_ids().len() == 2
    });
    let ids = node.incident_ids();
    let new = ids.iter().find(|id| **id != old).unwrap().clone();
    let live = node.wait_for_status(&new, "closed");
    assert_eq!(live["triggers"][0]["backfilled"], false);
    assert!(live["windows"]["pre_count"].as_u64().unwrap() > 0, "{live}");
    let ring = fs::read_to_string(node.incident_file(&new, "ring.jsonl")).unwrap();
    assert!(
        ring.lines().any(|l| l.contains("\"phase\":\"pre\"")),
        "{ring}"
    );
    assert_eq!(live["related_to"], old.as_str());
    assert!(!node.incident_file(&old, "followups.jsonl").exists());
}

#[test]
fn restart_marks_open_incident_interrupted() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    assert_eq!(node.incident(&id).unwrap()["status"], "open");
    first.child.kill().unwrap();
    first.child.wait().unwrap();
    let _second = node.spawn(&[]);
    node.wait_for_status(&id, "interrupted");
}

#[test]
fn restart_does_not_retrigger_existing_devcoredump() {
    let node = Node::new("");
    node.add_devcoredump();
    let mut first = node.spawn(&[]);
    let id = node.wait_for_incident();
    assert!(id.contains("-x"), "{id}");
    node.wait_for_status(&id, "closed");
    assert_eq!(first.terminate().code(), Some(0));
    assert_eq!(node.incident_ids(), vec![id.clone()]);

    let second = node.spawn(&[]);
    node.wait_ready(None);
    thread::sleep(Duration::from_millis(2 * PERIOD_MS));
    assert_eq!(node.incident_ids(), vec![id], "{}", second.log());
}

#[test]
fn stalled_reader_is_flagged_in_the_bundle_and_shutdown_stays_fast() {
    let mut node = Node::new("stall_min_ms = 1500\n");
    node.block_fdinfo();
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    thread::sleep(Duration::from_secs(3));
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let incident = node.incident(&id).unwrap();
    let warnings = incident["collection"]["warnings"].as_array().unwrap();
    let stalled = warnings
        .iter()
        .find(|w| w["code"] == "snapshot_worker_stalled")
        .unwrap_or_else(|| panic!("no stall warning: {warnings:?}\n{}", daemon.log()));
    let detail = stalled["detail"].as_str().unwrap();
    assert!(detail.contains("actor=proc-scan"), "{detail}");
    assert!(detail.contains("target=gpu:0000:03:00.0"), "{detail}");
    assert!(detail.contains("replaced=true"), "{detail}");
    let started = Instant::now();
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(node.incident(&id).unwrap()["status"], "closed");
}

#[test]
fn trigger_sent_right_before_sigterm_is_never_lost() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    assert_eq!(first.terminate().code(), Some(0), "{}", first.log());

    let second = node.spawn(&[]);
    node.wait_ready(None);
    let id = node.wait_for_incident();
    let incident = node.wait_for_status(&id, "closed");
    assert_eq!(node.incident_ids(), vec![id.clone()], "{}", second.log());
    assert_eq!(incident["triggers"].as_array().unwrap().len(), 1);
    assert_eq!(incident["triggers"][0]["code"], 79);
    assert_eq!(incident["triggers"][0]["gpu_bdf"], "0000:03:00.0");
}

#[test]
fn hung_startup_nvidia_read_is_quarantined_and_flagged_in_the_bundle() {
    let mut node = Node::new("");
    node.put_in_root(
        "proc/driver/nvidia/version",
        "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.54.15  Tue Mar  5 2024\n",
    );
    node.block_nvidia_information();
    let mut daemon = node.spawn(&[]);
    node.wait_scanning_other_processes();
    assert!(
        !node
            .access_lines()
            .iter()
            .any(|l| l.ends_with(" /proc/100/fdinfo/3")),
        "a process holding the quarantined GPU was scanned"
    );
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let incident = node.incident(&id).unwrap();
    let warnings = incident["collection"]["warnings"].as_array().unwrap();
    let stalled = warnings
        .iter()
        .find(|w| w["code"] == "snapshot_worker_stalled")
        .unwrap_or_else(|| panic!("no stall warning: {warnings:?}\n{}", daemon.log()));
    let detail = stalled["detail"].as_str().unwrap();
    assert!(detail.contains("actor=startup-nvidia"), "{detail}");
    assert!(detail.contains("target=gpu:0000:03:00.0"), "{detail}");
    let reads = node
        .access_lines()
        .iter()
        .filter(|l| l.ends_with("/information"))
        .count();
    assert_eq!(reads, 1, "{:?}", node.access_lines());
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
}

#[test]
fn sigterm_does_not_wait_for_a_stuck_reader() {
    let node = Node::new("stall_min_ms = 60000\n");
    node.block_fdinfo();
    let mut daemon = node.spawn(&[]);
    wait_until("the stuck read to start", Duration::from_secs(15), || {
        node.access_lines()
            .iter()
            .any(|l| l.ends_with(" /proc/100/fdinfo/3"))
    });
    let started = Instant::now();
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn sigint_stops_like_sigterm_and_sighup_is_ignored() {
    let mut node = Node::new("");
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    daemon.signal(Signal::SIGHUP);
    thread::sleep(Duration::from_millis(2 * PERIOD_MS));
    assert!(daemon.running(), "{}", daemon.log());
    assert_eq!(node.incident(&id).unwrap()["status"], "open");
    assert_eq!(daemon.stop_with(Signal::SIGINT).code(), Some(0));
    assert_eq!(node.incident(&id).unwrap()["status"], "closed");
}

#[test]
fn pmsg_lines_follow_the_engine_state() {
    let mut node = Node::new("");
    node.put_in_root("dev/pmsg0", "");
    let _daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let pmsg = node.root().join("dev/pmsg0");
    let last_line = || -> Option<Value> {
        let text = fs::read_to_string(&pmsg).ok()?;
        serde_json::from_str(text.lines().last()?).ok()
    };
    wait_until(
        "a pmsg line naming the incident",
        Duration::from_secs(10),
        || last_line().is_some_and(|line| line["i"] == id.as_str()),
    );
    let line = last_line().unwrap();
    assert_eq!(line["v"], 1);
    assert_eq!(line["b"], BOOT8);
    assert!(line["q"].as_u64().unwrap() >= 3);
    assert!(
        line["g"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(["03:00", 2]))
    );
    let text = fs::read_to_string(&pmsg).unwrap();
    assert!(text.lines().all(|l| l.len() < 512), "{text}");
    assert!(text.lines().count() >= 3, "{text}");
}

fn metrics_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn metrics_textfile_is_written_every_tick_and_counts_the_incident() {
    let metrics = TempDir::new().unwrap();
    let prom = metrics.path().join("gpu_blackbox.prom");
    let mut node = Node::new(&format!("metrics_textfile = \"{}\"\n", prom.display()));
    let mut daemon = node.spawn(&[]);
    wait_until("the first metrics file", Duration::from_secs(15), || {
        metrics_text(&prom).contains("gpu_blackbox_build_info")
    });
    node.wait_ready(None);
    let text = metrics_text(&prom);
    assert!(text.contains("gpu_blackbox_incident_open 0\n"), "{text}");
    assert!(
        text.contains(
            "gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"79\",class=\"hardware\"} 0\n"
        ),
        "{text}"
    );
    node.send(4, XID79);
    wait_until("the incident counter", Duration::from_secs(20), || {
        metrics_text(&prom).contains(
            "gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"79\",class=\"hardware\"} 1\n",
        )
    });
    let text = metrics_text(&prom);
    assert!(text.contains("gpu_blackbox_quarantined_gpus 1\n"), "{text}");
    let stamped: u64 = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("gpu_blackbox_last_incident_timestamp_seconds{class=\"hardware\"} ")
        })
        .unwrap_or_else(|| panic!("{text}"))
        .parse()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now.abs_diff(stamped) < 60, "{stamped} vs {now}");
    assert!(
        text.contains(&format!(
            "gpu_blackbox_build_info{{version=\"{}\"}} 1\n",
            gpu_blackbox::VERSION
        )),
        "{text}"
    );
    assert!(
        text.contains("gpu_blackbox_source_up{source=\"kmsg\"} 1\n"),
        "{text}"
    );
    wait_until("nvml reported down", Duration::from_secs(10), || {
        metrics_text(&prom).contains("gpu_blackbox_source_up{source=\"nvml\"} 0\n")
    });
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    wait_until(
        "the incident closed in the metrics",
        Duration::from_secs(10),
        || metrics_text(&prom).contains("gpu_blackbox_incident_open 0\n"),
    );
    let mode = fs::metadata(&prom).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
    let names: Vec<String> = fs::read_dir(metrics.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec!["gpu_blackbox.prom"]);
}

fn hook_script(node: &Node, body: &str) -> PathBuf {
    let path = node.work.path().join("hook.sh");
    fs::write(&path, format!("{body}\n")).unwrap();
    path
}

#[test]
fn on_incident_hook_runs_for_opened_and_closed_with_the_incident_environment() {
    let mut node = Node::new("");
    let script = hook_script(
        &node,
        "echo \"$GBB_EVENT $GBB_INCIDENT_ID $GBB_KIND $GBB_CODE $GBB_GPU $GBB_HOSTNAME $GBB_BUNDLE_DIR $(grep -c '\"status\": \"closed\"' \"$GBB_BUNDLE_DIR/incident.json\")\" >> \"$1\"",
    );
    let out = node.work.path().join("events.txt");
    fs::write(
        node.work.path().join("config.toml"),
        format!(
            "period_ms = {PERIOD_MS}\nquiet_seconds = 2\nnvml_lib = \"{NO_NVML_LIB}\"\non_incident = [\"/bin/sh\", \"{}\", \"{}\"]\non_incident_timeout_seconds = 10\n",
            script.display(),
            out.display()
        ),
    )
    .unwrap();
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    wait_until("two hook lines", Duration::from_secs(20), || {
        fs::read_to_string(&out).is_ok_and(|t| t.lines().count() >= 2)
    });
    let text = fs::read_to_string(&out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let bundle = node.state().join("incidents").join(&id);
    let prefix = |event: &str| {
        format!(
            "{event} {id} nvidia_xid 79 0000:03:00.0 gpu-node-e2e {}",
            bundle.display()
        )
    };
    let opened = lines
        .iter()
        .find(|l| l.starts_with("opened "))
        .unwrap_or_else(|| panic!("{text}\n{}", daemon.log()));
    let closed = lines
        .iter()
        .find(|l| l.starts_with("closed "))
        .unwrap_or_else(|| panic!("{text}\n{}", daemon.log()));
    assert_eq!(*opened, format!("{} 0", prefix("opened")));
    assert_eq!(*closed, format!("{} 1", prefix("closed")));
    assert_eq!(lines.len(), 2, "{text}");
    let log = daemon.log();
    assert!(log.contains("on_incident hook finished"), "{log}");
}

#[test]
fn a_slow_hook_is_killed_at_the_timeout_and_the_daemon_keeps_working() {
    let mut node = Node::new("");
    let pidfile = node.work.path().join("hook.pid");
    let script = hook_script(&node, "echo $$ > \"$1\"\nexec sleep 60");
    fs::write(
        node.work.path().join("config.toml"),
        format!(
            "period_ms = {PERIOD_MS}\nquiet_seconds = 2\nnvml_lib = \"{NO_NVML_LIB}\"\non_incident = [\"/bin/sh\", \"{}\", \"{}\"]\non_incident_timeout_seconds = 1\n",
            script.display(),
            pidfile.display()
        ),
    )
    .unwrap();
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    wait_until("the hook to time out", Duration::from_secs(20), || {
        daemon.log().contains("on_incident hook timed out")
    });
    let incident = node.wait_for_status(&id, "closed");
    assert_eq!(incident["triggers"][0]["code"], 79);
    wait_until("both hooks to time out", Duration::from_secs(20), || {
        daemon.log().matches("on_incident hook timed out").count() == 2
    });
    let pid: i32 = fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    wait_until(
        "the hook process to be gone",
        Duration::from_secs(10),
        || process_gone(pid),
    );
    assert!(daemon.running(), "{}", daemon.log());
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
}

#[test]
fn an_empty_hook_program_is_a_config_error() {
    let node = Node::new("on_incident = [\"\"]\n");
    let mut daemon = node.spawn(&[]);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "daemon did not exit");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(2));
    wait_until("the error on stderr", Duration::from_secs(5), || {
        daemon.log().contains("on_incident")
    });
    assert!(!node.state().exists());
}

fn process_gone(pid: i32) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim().chars().next())
        .is_none_or(|state| matches!(state, 'Z' | 'X'))
}

#[test]
fn sigterm_gives_running_hooks_a_few_seconds_then_kills_them() {
    let mut node = Node::new("");
    let pids = node.work.path().join("hook.pid");
    let script = hook_script(&node, "echo $$ > \"$1.$GBB_EVENT\"\nexec sleep 600");
    fs::write(
        node.work.path().join("config.toml"),
        format!(
            "period_ms = {PERIOD_MS}\nquiet_seconds = 2\nnvml_lib = \"{NO_NVML_LIB}\"\non_incident = [\"/bin/sh\", \"{}\", \"{}\"]\non_incident_timeout_seconds = 3600\n",
            script.display(),
            pids.display()
        ),
    )
    .unwrap();
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let opened_pid = pids.with_extension("pid.opened");
    let closed_pid = pids.with_extension("pid.closed");
    let read_pid = |path: &Path| fs::read_to_string(path).ok()?.trim().parse::<i32>().ok();
    wait_until("the opened hook to start", Duration::from_secs(10), || {
        read_pid(&opened_pid).is_some()
    });
    let started = Instant::now();
    daemon.signal(Signal::SIGTERM);
    let status = loop {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "daemon still running; log:\n{}",
            daemon.log()
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0), "{}", daemon.log());
    assert!(started.elapsed() >= Duration::from_secs(4));
    assert!(started.elapsed() < Duration::from_secs(12));
    assert_eq!(node.incident(&id).unwrap()["status"], "closed");
    for path in [&opened_pid, &closed_pid] {
        let pid = read_pid(path).unwrap_or_else(|| panic!("no pid in {path:?}"));
        wait_until(
            "the hook process to be gone",
            Duration::from_secs(5),
            || process_gone(pid),
        );
    }
    let log = daemon.log();
    assert!(log.contains("stopping on_incident hooks"), "{log}");
}

#[test]
fn the_history_ledger_gets_a_line_with_the_gpu_uuid_when_an_incident_opens() {
    let mut node = Node::new("");
    node.put_in_root(
        "proc/driver/nvidia/gpus/0000%3A03%3A00.0/information",
        "Model: \t NVIDIA H100 80GB HBM3\nIRQ:   \t 99\nGPU UUID: \t GPU-00000000-0000-4000-8000-0000000000aa\nDevice Minor: \t 0\n",
    );
    let mut daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    let ledger = node.state().join("gpu-history.jsonl");
    wait_until("a ledger line", Duration::from_secs(10), || {
        fs::read_to_string(&ledger).is_ok_and(|t| !t.trim().is_empty())
    });
    let text = fs::read_to_string(&ledger).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{text}\n{}", daemon.log());
    let line = &lines[0];
    assert_eq!(line["incident_id"], id.as_str());
    assert_eq!(line["boot_id"], BOOT_ID);
    assert_eq!(line["gpu_bdf"], "0000:03:00.0");
    assert_eq!(line["gpu_uuid"], "GPU-00000000-0000-4000-8000-0000000000aa");
    assert_eq!(line["model"], "NVIDIA H100 80GB HBM3");
    assert_eq!(line["kind"], "nvidia_xid");
    assert_eq!(line["code"], 79);
    assert!(line["at_ms"].as_i64().unwrap() > 1_600_000_000_000);
    let mode = fs::metadata(&ledger).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    node.wait_for_status(&id, "closed");
    assert_eq!(daemon.terminate().code(), Some(0), "{}", daemon.log());
    let after = fs::read_to_string(&ledger).unwrap();
    assert_eq!(after.lines().count(), 1, "{after}");
    let env: Value =
        serde_json::from_slice(&fs::read(node.incident_file(&id, "environment.json")).unwrap())
            .unwrap();
    assert_eq!(
        env["gpus"][0]["uuid"],
        "GPU-00000000-0000-4000-8000-0000000000aa"
    );
}

#[test]
fn incident_open_and_close_and_a_missing_nvml_are_logged() {
    let mut node = Node::new("");
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    node.send(4, XID79);
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    wait_until("the log lines", Duration::from_secs(10), || {
        let log = daemon.log();
        log.contains("incident opened")
            && log.contains("incident closed")
            && log.contains("NVML is not available")
    });
    let log = daemon.log();
    assert!(log.contains(&id), "{log}");
    assert!(!log.contains("kernel log is not readable"), "{log}");
}

#[test]
fn a_corrupt_quarantine_file_at_start_is_kept_aside_and_logged_once() {
    let node = Node::new("");
    fs::create_dir_all(node.state()).unwrap();
    let corrupt = "{\"boot_id\": \"6f1c2a9e-0000-4000-8000-000000000001\", \"entries\": [";
    fs::write(node.state().join("quarantine.json"), corrupt).unwrap();
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    let kept: Vec<PathBuf> = fs::read_dir(node.state())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("quarantine.json.corrupt-"))
        })
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(fs::read_to_string(&kept[0]).unwrap(), corrupt);
    let log = daemon.log();
    let errors: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("ERROR") && l.contains("quarantine.json"))
        .collect();
    assert_eq!(errors.len(), 1, "{log}");
    assert!(errors[0].contains("quarantine.json.corrupt-"), "{log}");
    let live = node.state().join("quarantine.json");
    assert!(
        fs::read_to_string(&live).is_ok_and(|t| t != corrupt) || !live.exists(),
        "the corrupt file must not stay in place"
    );
}

#[test]
fn a_valid_quarantine_file_at_start_is_not_moved() {
    let node = Node::new("");
    fs::create_dir_all(node.state()).unwrap();
    fs::write(
        node.state().join("quarantine.json"),
        format!("{{\"boot_id\": \"{BOOT_ID}\", \"entries\": []}}"),
    )
    .unwrap();
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    let moved = fs::read_dir(node.state())
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
    assert!(!moved);
    assert!(
        !daemon.log().contains("quarantine.json"),
        "{}",
        daemon.log()
    );
}

#[test]
fn an_unreadable_kernel_log_is_logged() {
    let node = Node::new("kmsg_path = \"/dev/absent\"\n");
    let daemon = node.spawn(&[]);
    wait_until("the kmsg warning", Duration::from_secs(15), || {
        daemon.log().contains("kernel log is not readable")
    });
    let log = daemon.log();
    assert!(log.contains("CAP_SYSLOG"), "{log}");
    assert!(log.contains("WARN"), "{log}");
}

#[test]
fn the_daemon_opens_no_sockets_by_default() {
    let node = Node::new("");
    let daemon = node.spawn(&[]);
    node.wait_ready(None);
    let fd_dir = format!("/proc/{}/fd", daemon.child.id());
    let sockets: Vec<String> = fs::read_dir(&fd_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .map(|target| target.display().to_string())
        .filter(|target| target.starts_with("socket:"))
        .collect();
    assert!(sockets.is_empty(), "{sockets:?}");
}

#[test]
fn readiness_is_detected_after_a_restart_with_a_quarantined_gpu_even_when_the_test_is_late() {
    let mut node = Node::new("");
    let mut first = node.spawn(&[]);
    node.wait_ready(None);
    let seq = node.send(4, XID79);
    let id = node.wait_for_incident();
    node.wait_for_status(&id, "closed");
    assert_eq!(first.terminate().code(), Some(0));

    node.send_raw(&format!("4,{seq},{},-;{XID79}", mono_us()));
    let second = node.spawn(&[]);
    thread::sleep(Duration::from_millis(2 * PERIOD_MS));
    node.wait_ready(None);
    assert_eq!(node.incident_ids(), vec![id], "{}", second.log());
}
