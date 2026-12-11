use std::ffi::OsString;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;

use super::IncidentEvent;

pub const MAX_RUNNING: usize = 4;
pub const OUTPUT_CAP_BYTES: usize = 4096;
const POLL_MS: u64 = 20;
const IDLE_POLL_MS: u64 = 10;
const ABORT_WAIT_MS: u64 = 1000;
const READS_PER_POLL: usize = 16;
const READ_CHUNK: usize = 4096;

pub type Env = Vec<(&'static str, OsString)>;

pub fn env_of(event: &IncidentEvent, hostname: &str) -> Env {
    let text = |value: &Option<String>| OsString::from(value.clone().unwrap_or_default());
    let bundle_dir = path::absolute(&event.bundle_dir).unwrap_or_else(|_| event.bundle_dir.clone());
    vec![
        ("GBB_EVENT", OsString::from(event.event.as_str())),
        ("GBB_INCIDENT_ID", OsString::from(&event.incident_id)),
        ("GBB_BUNDLE_DIR", bundle_dir.into_os_string()),
        ("GBB_KIND", OsString::from(&event.kind)),
        (
            "GBB_CODE",
            OsString::from(event.code.map(|c| c.to_string()).unwrap_or_default()),
        ),
        ("GBB_GPU", text(&event.gpu)),
        ("GBB_POD_UID", text(&event.pod_uid)),
        ("GBB_CONTAINER_ID", text(&event.container_id)),
        ("GBB_SLURM_JOB_ID", text(&event.slurm_job_id)),
        ("GBB_HOSTNAME", OsString::from(hostname)),
    ]
}

#[derive(Default)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

impl Captured {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).trim_end().to_string()
    }
}

#[derive(Debug)]
pub enum Outcome {
    Exited(ExitStatus),
    TimedOut,
    Aborted,
    SpawnFailed(io::Error),
    WaitFailed(io::Error),
}

pub struct Report {
    pub outcome: Outcome,
    pub stdout: Captured,
    pub stderr: Captured,
    pub elapsed: Duration,
}

impl Report {
    pub fn log(&self, program: &str, incident: &str, event: &str) {
        let elapsed_ms = u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX);
        match &self.outcome {
            Outcome::Exited(status) if status.success() => {
                tracing::info!(%program, %incident, %event, elapsed_ms, "on_incident hook finished");
            }
            Outcome::Exited(status) => {
                tracing::warn!(%program, %incident, %event, elapsed_ms, %status, "on_incident hook failed");
            }
            Outcome::TimedOut => {
                tracing::warn!(%program, %incident, %event, elapsed_ms, "on_incident hook timed out and was killed");
            }
            Outcome::Aborted => {
                tracing::warn!(%program, %incident, %event, elapsed_ms, "on_incident hook was killed because the daemon is stopping");
            }
            Outcome::SpawnFailed(e) => {
                tracing::warn!(%program, %incident, %event, error = %e, "cannot start the on_incident hook: use an absolute path to an executable file as the first on_incident entry");
            }
            Outcome::WaitFailed(e) => {
                tracing::warn!(%program, %incident, %event, error = %e, "cannot wait for the on_incident hook");
            }
        }
        for (stream, captured) in [("stdout", &self.stdout), ("stderr", &self.stderr)] {
            let output = captured.text();
            if !output.is_empty() {
                tracing::info!(%program, %incident, %event, stream, truncated = captured.truncated, output = ?output, "on_incident hook output");
            }
        }
    }
}

struct Capture<R> {
    pipe: Option<R>,
    out: Captured,
}

impl<R: Read + AsFd> Capture<R> {
    fn new(pipe: Option<R>) -> Self {
        let pipe = pipe.filter(|p| set_nonblocking(p).is_ok());
        Capture {
            pipe,
            out: Captured::default(),
        }
    }

    fn pump(&mut self) -> bool {
        let Some(pipe) = &mut self.pipe else {
            return false;
        };
        let mut chunk = [0u8; READ_CHUNK];
        for _ in 0..READS_PER_POLL {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    self.pipe = None;
                    return false;
                }
                Ok(n) => {
                    let room = OUTPUT_CAP_BYTES.saturating_sub(self.out.bytes.len());
                    self.out.bytes.extend_from_slice(&chunk[..n.min(room)]);
                    self.out.truncated |= n > room;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.pipe = None;
                    return false;
                }
            }
        }
        true
    }
}

fn set_nonblocking(fd: &impl AsFd) -> nix::Result<()> {
    let flags = OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

fn kill_group(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.kill();
}

pub fn run(argv: &[String], env: &Env, timeout: Duration, abort: &AtomicBool) -> Report {
    let started = Instant::now();
    let failed = |outcome| Report {
        outcome,
        stdout: Captured::default(),
        stderr: Captured::default(),
        elapsed: started.elapsed(),
    };
    let Some((program, args)) = argv.split_first() else {
        return failed(Outcome::SpawnFailed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty command",
        )));
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return failed(Outcome::SpawnFailed(e)),
    };
    let mut stdout = Capture::<ChildStdout>::new(child.stdout.take());
    let mut stderr = Capture::<ChildStderr>::new(child.stderr.take());
    let outcome = loop {
        let busy = stdout.pump() | stderr.pump();
        match child.try_wait() {
            Ok(Some(status)) => break Outcome::Exited(status),
            Ok(None) => {}
            Err(e) => {
                kill_group(&mut child);
                let _ = child.wait();
                break Outcome::WaitFailed(e);
            }
        }
        let stopping = abort.load(Ordering::Acquire);
        if stopping || started.elapsed() >= timeout {
            kill_group(&mut child);
            let _ = child.wait();
            break if stopping {
                Outcome::Aborted
            } else {
                Outcome::TimedOut
            };
        }
        if !busy {
            thread::sleep(Duration::from_millis(POLL_MS));
        }
    };
    stdout.pump();
    stderr.pump();
    Report {
        outcome,
        stdout: stdout.out,
        stderr: stderr.out,
        elapsed: started.elapsed(),
    }
}

struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct HookRunner {
    argv: Vec<String>,
    timeout: Duration,
    running: Arc<AtomicUsize>,
    abort: Arc<AtomicBool>,
}

impl HookRunner {
    pub fn new(argv: Vec<String>, timeout: Duration) -> Option<HookRunner> {
        if argv.is_empty() {
            return None;
        }
        Some(HookRunner {
            argv,
            timeout,
            running: Arc::new(AtomicUsize::new(0)),
            abort: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn running(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }

    pub fn dispatch(&self, event: &IncidentEvent, hostname: &str) -> bool {
        let event_name = event.event.as_str();
        if self.running() >= MAX_RUNNING {
            tracing::warn!(
                incident = %event.incident_id,
                event = event_name,
                limit = MAX_RUNNING,
                "on_incident hook dropped, the maximum number of hooks is already running"
            );
            return false;
        }
        let argv = self.argv.clone();
        let env = env_of(event, hostname);
        let timeout = self.timeout;
        let abort = self.abort.clone();
        let incident = event.incident_id.clone();
        self.running.fetch_add(1, Ordering::AcqRel);
        let slot = Running(self.running.clone());
        let spawned = thread::Builder::new()
            .name("gbb-hook".to_string())
            .spawn(move || {
                let _slot = slot;
                let report = run(&argv, &env, timeout, &abort);
                report.log(&argv[0], &incident, event_name);
            });
        match spawned {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(
                    incident = %event.incident_id,
                    event = event_name,
                    error = %e,
                    "cannot start a thread for the on_incident hook"
                );
                false
            }
        }
    }

    pub fn finish(&self, grace: Duration) {
        if self.wait_idle(grace) {
            return;
        }
        tracing::warn!(
            running = self.running(),
            "stopping on_incident hooks that are still running"
        );
        self.abort.store(true, Ordering::Release);
        self.wait_idle(Duration::from_millis(ABORT_WAIT_MS));
    }

    fn wait_idle(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while self.running() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(IDLE_POLL_MS));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::*;
    use crate::clock::Stamp;
    use crate::export::EventKind;

    fn event() -> IncidentEvent {
        IncidentEvent {
            event: EventKind::Opened,
            incident_id: "6f1c2a9e-2001".to_string(),
            bundle_dir: PathBuf::from("/var/lib/gpu-blackbox/incidents/6f1c2a9e-2001"),
            kind: "nvidia_xid".to_string(),
            code: Some(79),
            class: crate::classify::FaultClass::Hardware,
            gpu: Some("0000:3b:00.0".to_string()),
            triggers: Vec::new(),
            container_id: Some("0123abcd".to_string()),
            pod_uid: Some("1a2b3c4d-5e6f".to_string()),
            slurm_job_id: Some("4242".to_string()),
            at: Stamp {
                mono_us: 0,
                wall_ms: 1_765_180_812_000,
            },
        }
    }

    fn bare_event() -> IncidentEvent {
        IncidentEvent {
            event: EventKind::Closed,
            code: None,
            class: crate::classify::FaultClass::Hardware,
            gpu: None,
            container_id: None,
            pod_uid: None,
            slurm_job_id: None,
            kind: "amd_ring_timeout".to_string(),
            ..event()
        }
    }

    fn script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        fs::write(&path, format!("{body}\n")).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn sh(script: &str, args: &[&str]) -> Vec<String> {
        let mut argv = vec!["/bin/sh".to_string(), script.to_string()];
        argv.extend(args.iter().map(|a| (*a).to_string()));
        argv
    }

    fn never() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn alive(pid: i32) -> bool {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim().chars().next());
        !matches!(state, Some('Z' | 'X') | None)
    }

    fn pid_in(path: &Path) -> i32 {
        wait_for("a pid file", || {
            fs::read_to_string(path).is_ok_and(|t| t.trim().parse::<i32>().is_ok())
        });
        fs::read_to_string(path).unwrap().trim().parse().unwrap()
    }

    #[test]
    fn the_environment_names_every_event_field() {
        let env: std::collections::BTreeMap<&str, OsString> =
            env_of(&event(), "gpu-node-01").into_iter().collect();
        let get = |k: &str| env[k].to_str().unwrap().to_string();
        assert_eq!(get("GBB_EVENT"), "opened");
        assert_eq!(get("GBB_INCIDENT_ID"), "6f1c2a9e-2001");
        assert_eq!(
            get("GBB_BUNDLE_DIR"),
            "/var/lib/gpu-blackbox/incidents/6f1c2a9e-2001"
        );
        assert_eq!(get("GBB_KIND"), "nvidia_xid");
        assert_eq!(get("GBB_CODE"), "79");
        assert_eq!(get("GBB_GPU"), "0000:3b:00.0");
        assert_eq!(get("GBB_POD_UID"), "1a2b3c4d-5e6f");
        assert_eq!(get("GBB_CONTAINER_ID"), "0123abcd");
        assert_eq!(get("GBB_HOSTNAME"), "gpu-node-01");
        assert_eq!(get("GBB_SLURM_JOB_ID"), "4242");
        assert_eq!(env.len(), 10);
    }

    #[test]
    fn missing_fields_are_set_to_empty_strings() {
        let env: std::collections::BTreeMap<&str, OsString> =
            env_of(&bare_event(), "h").into_iter().collect();
        assert_eq!(env["GBB_EVENT"], "closed");
        for key in [
            "GBB_CODE",
            "GBB_GPU",
            "GBB_POD_UID",
            "GBB_CONTAINER_ID",
            "GBB_SLURM_JOB_ID",
        ] {
            assert_eq!(env[key], "", "{key}");
        }
    }

    #[test]
    fn a_relative_bundle_dir_becomes_absolute() {
        let mut relative = event();
        relative.bundle_dir = PathBuf::from("state/incidents/x");
        let env: std::collections::BTreeMap<&str, OsString> =
            env_of(&relative, "h").into_iter().collect();
        let dir = PathBuf::from(&env["GBB_BUNDLE_DIR"]);
        assert!(dir.is_absolute(), "{dir:?}");
        assert!(dir.ends_with("state/incidents/x"), "{dir:?}");
    }

    #[test]
    fn a_script_receives_the_event_in_its_environment() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("env.txt");
        let hook = script(
            dir.path(),
            "hook.sh",
            "env | grep '^GBB_' | sort > \"$1.part\" && mv \"$1.part\" \"$1\"",
        );
        let argv = sh(&hook, &[out.to_str().unwrap()]);
        let report = run(
            &argv,
            &env_of(&event(), "gpu-node-01"),
            Duration::from_secs(10),
            &never(),
        );
        assert!(
            matches!(&report.outcome, Outcome::Exited(s) if s.success()),
            "{:?}",
            report.outcome
        );
        let written = fs::read_to_string(&out).unwrap();
        assert_eq!(
            written,
            "GBB_BUNDLE_DIR=/var/lib/gpu-blackbox/incidents/6f1c2a9e-2001\n\
             GBB_CODE=79\n\
             GBB_CONTAINER_ID=0123abcd\n\
             GBB_EVENT=opened\n\
             GBB_GPU=0000:3b:00.0\n\
             GBB_HOSTNAME=gpu-node-01\n\
             GBB_INCIDENT_ID=6f1c2a9e-2001\n\
             GBB_KIND=nvidia_xid\n\
             GBB_POD_UID=1a2b3c4d-5e6f\n\
             GBB_SLURM_JOB_ID=4242\n"
        );
    }

    #[test]
    fn the_hook_inherits_the_rest_of_the_daemon_environment() {
        let dir = TempDir::new().unwrap();
        let hook = script(dir.path(), "hook.sh", "echo \"path=${PATH:+set}\"");
        let report = run(
            &sh(&hook, &[]),
            &Env::new(),
            Duration::from_secs(10),
            &never(),
        );
        assert_eq!(report.stdout.text(), "path=set");
    }

    #[test]
    fn arguments_are_not_interpreted_by_a_shell() {
        let argv = vec!["/bin/echo".to_string(), "a;b $HOME `id` > x".to_string()];
        let report = run(&argv, &Env::new(), Duration::from_secs(10), &never());
        assert_eq!(report.stdout.text(), "a;b $HOME `id` > x");
        let argv = vec!["/bin/echo hi; touch nope".to_string()];
        let report = run(&argv, &Env::new(), Duration::from_secs(10), &never());
        assert!(matches!(report.outcome, Outcome::SpawnFailed(_)));
    }

    #[test]
    fn stdin_is_closed() {
        let argv = vec!["/bin/cat".to_string()];
        let started = Instant::now();
        let report = run(&argv, &Env::new(), Duration::from_secs(10), &never());
        assert!(matches!(&report.outcome, Outcome::Exited(s) if s.success()));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(report.stdout.bytes.is_empty());
    }

    #[test]
    fn exit_codes_and_both_streams_are_reported() {
        let dir = TempDir::new().unwrap();
        let hook = script(dir.path(), "hook.sh", "echo out; echo err >&2; exit 3");
        let report = run(
            &sh(&hook, &[]),
            &Env::new(),
            Duration::from_secs(10),
            &never(),
        );
        let Outcome::Exited(status) = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        assert_eq!(status.code(), Some(3));
        assert_eq!(report.stdout.text(), "out");
        assert_eq!(report.stderr.text(), "err");
        assert!(!report.stdout.truncated);
    }

    #[test]
    fn output_is_capped_and_a_flood_does_not_block_the_hook() {
        let dir = TempDir::new().unwrap();
        let hook = script(
            dir.path(),
            "hook.sh",
            "head -c 300000 /dev/zero | tr '\\000' x; head -c 300000 /dev/zero | tr '\\000' y >&2",
        );
        let started = Instant::now();
        let report = run(
            &sh(&hook, &[]),
            &Env::new(),
            Duration::from_secs(20),
            &never(),
        );
        assert!(
            matches!(&report.outcome, Outcome::Exited(s) if s.success()),
            "{:?}",
            report.outcome
        );
        assert!(started.elapsed() < Duration::from_secs(15));
        for (captured, byte) in [(&report.stdout, b'x'), (&report.stderr, b'y')] {
            assert_eq!(captured.bytes.len(), OUTPUT_CAP_BYTES);
            assert!(captured.truncated);
            assert!(captured.bytes.iter().all(|b| *b == byte));
        }
    }

    #[test]
    fn a_missing_program_is_a_start_failure() {
        let argv = vec!["/nonexistent/gbb-hook".to_string()];
        let report = run(&argv, &Env::new(), Duration::from_secs(10), &never());
        assert!(matches!(report.outcome, Outcome::SpawnFailed(_)));
    }

    #[test]
    fn a_slow_hook_is_killed_at_the_timeout() {
        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("pid");
        let hook = script(dir.path(), "hook.sh", "echo $$ > \"$1\"; exec sleep 60");
        let argv = sh(&hook, &[pidfile.to_str().unwrap()]);
        let started = Instant::now();
        let report = run(&argv, &Env::new(), Duration::from_millis(400), &never());
        assert!(
            matches!(report.outcome, Outcome::TimedOut),
            "{:?}",
            report.outcome
        );
        assert!(report.elapsed >= Duration::from_millis(400));
        assert!(started.elapsed() < Duration::from_secs(10));
        let pid = pid_in(&pidfile);
        wait_for("the hook process to be gone", || !alive(pid));
    }

    #[test]
    fn the_timeout_kills_the_whole_process_group() {
        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("child-pid");
        let hook = script(dir.path(), "hook.sh", "sleep 60 &\necho $! > \"$1\"\nwait");
        let argv = sh(&hook, &[pidfile.to_str().unwrap()]);
        let started = Instant::now();
        let report = run(&argv, &Env::new(), Duration::from_millis(500), &never());
        assert!(
            matches!(report.outcome, Outcome::TimedOut),
            "{:?}",
            report.outcome
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        let grandchild = pid_in(&pidfile);
        wait_for("the grandchild to be gone", || !alive(grandchild));
    }

    #[test]
    fn a_background_process_holding_the_pipe_does_not_hold_the_report() {
        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("bg-pid");
        let hook = script(
            dir.path(),
            "hook.sh",
            "echo started\nsleep 60 &\necho $! > \"$1\"\nexit 0",
        );
        let argv = sh(&hook, &[pidfile.to_str().unwrap()]);
        let started = Instant::now();
        let report = run(&argv, &Env::new(), Duration::from_secs(20), &never());
        assert!(matches!(&report.outcome, Outcome::Exited(s) if s.success()));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(report.stdout.text(), "started");
        let background = pid_in(&pidfile);
        let _ = nix::sys::signal::kill(Pid::from_raw(background), Signal::SIGKILL);
    }

    #[test]
    fn the_abort_flag_kills_a_running_hook() {
        let argv = vec!["/bin/sleep".to_string(), "60".to_string()];
        let abort = Arc::new(AtomicBool::new(false));
        let setter = {
            let abort = abort.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(200));
                abort.store(true, Ordering::Release);
            })
        };
        let report = run(&argv, &Env::new(), Duration::from_secs(60), &abort);
        setter.join().unwrap();
        assert!(
            matches!(report.outcome, Outcome::Aborted),
            "{:?}",
            report.outcome
        );
        assert!(report.elapsed < Duration::from_secs(10));
    }

    #[test]
    fn report_log_names_the_program_not_its_arguments() {
        let report = Report {
            outcome: Outcome::Exited(
                std::process::Command::new("/bin/sh")
                    .args(["-c", "exit 2"])
                    .status()
                    .unwrap(),
            ),
            stdout: Captured {
                bytes: b"line one\nline \"two\"\x1b[31m\n".to_vec(),
                truncated: true,
            },
            stderr: Captured::default(),
            elapsed: Duration::from_millis(12),
        };
        let ((), log) =
            crate::testlog::capture(|| report.log("/usr/bin/notify", "inc-1", "closed"));
        assert!(log.contains("on_incident hook failed"), "{log}");
        assert!(log.contains("program=/usr/bin/notify"), "{log}");
        assert!(log.contains("incident=inc-1"), "{log}");
        assert!(log.contains("exit status: 2"), "{log}");
        assert!(log.contains("truncated=true"), "{log}");
        assert!(log.contains("line one\\nline \\\"two\\\""), "{log}");
        assert!(!log.contains('\u{1b}'), "{log:?}");
        assert_eq!(log.lines().count(), 2, "{log}");
    }

    #[test]
    fn new_without_a_program_is_none() {
        assert!(HookRunner::new(Vec::new(), Duration::from_secs(1)).is_none());
        assert!(HookRunner::new(vec!["x".to_string()], Duration::from_secs(1)).is_some());
    }

    #[test]
    fn dispatch_returns_at_once_and_the_hook_runs_in_its_own_thread() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("done");
        let hook = script(
            dir.path(),
            "hook.sh",
            "sleep 1\nenv | grep '^GBB_' | sort > \"$1.part\" && mv \"$1.part\" \"$1\"",
        );
        let runner =
            HookRunner::new(sh(&hook, &[out.to_str().unwrap()]), Duration::from_secs(30)).unwrap();
        let started = Instant::now();
        assert!(runner.dispatch(&event(), "gpu-node-01"));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(runner.running(), 1);
        assert!(!out.exists());
        wait_for("the hook output", || out.exists());
        let written = fs::read_to_string(&out).unwrap();
        assert!(written.contains("GBB_EVENT=opened\n"), "{written}");
        assert!(written.contains("GBB_HOSTNAME=gpu-node-01\n"), "{written}");
        wait_for("the slot to be released", || runner.running() == 0);
    }

    #[test]
    fn a_fifth_hook_is_dropped_with_a_warning() {
        let runner = HookRunner::new(
            vec!["/bin/sleep".to_string(), "60".to_string()],
            Duration::from_secs(120),
        )
        .unwrap();
        let (started, log) = crate::testlog::capture(|| {
            (0..6)
                .map(|_| runner.dispatch(&event(), "h"))
                .collect::<Vec<bool>>()
        });
        assert_eq!(started, [true, true, true, true, false, false]);
        assert_eq!(log.matches("on_incident hook dropped").count(), 2, "{log}");
        assert!(log.contains("incident=6f1c2a9e-2001"), "{log}");
        assert_eq!(runner.running(), MAX_RUNNING);
        runner.finish(Duration::ZERO);
        wait_for("the hooks to stop", || runner.running() == 0);
    }

    #[test]
    fn a_slot_is_free_again_after_a_hook_ends() {
        let runner = HookRunner::new(
            vec!["/bin/sleep".to_string(), "0.3".to_string()],
            Duration::from_secs(30),
        )
        .unwrap();
        let first: Vec<bool> = (0..5).map(|_| runner.dispatch(&event(), "h")).collect();
        assert_eq!(first, [true, true, true, true, false]);
        wait_for("all hooks to end", || runner.running() == 0);
        assert!(runner.dispatch(&event(), "h"));
        runner.finish(Duration::from_secs(10));
        assert_eq!(runner.running(), 0);
    }

    #[test]
    fn finish_waits_for_a_short_hook_and_kills_a_long_one() {
        let dir = TempDir::new().unwrap();
        let marker = dir.path().join("marker");
        let short = script(dir.path(), "short.sh", "sleep 0.4\ntouch \"$1\"");
        let runner = HookRunner::new(
            sh(&short, &[marker.to_str().unwrap()]),
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(runner.dispatch(&event(), "h"));
        runner.finish(Duration::from_secs(10));
        assert!(marker.exists());
        assert_eq!(runner.running(), 0);

        let long = HookRunner::new(
            vec!["/bin/sleep".to_string(), "60".to_string()],
            Duration::from_secs(120),
        )
        .unwrap();
        assert!(long.dispatch(&event(), "h"));
        let started = Instant::now();
        let (_, log) = crate::testlog::capture(|| long.finish(Duration::from_millis(100)));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(long.running(), 0);
        assert!(log.contains("stopping on_incident hooks"), "{log}");
    }

    #[test]
    fn a_hook_that_never_ends_cannot_block_dispatching() {
        let runner = HookRunner::new(
            vec!["/bin/sleep".to_string(), "60".to_string()],
            Duration::from_secs(120),
        )
        .unwrap();
        let started = Instant::now();
        for _ in 0..50 {
            runner.dispatch(&event(), "h");
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        runner.finish(Duration::ZERO);
    }
}
