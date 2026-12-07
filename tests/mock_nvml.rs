use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use gpu_blackbox::actors::{ActorCtx, ActorKind, Heartbeat, SharedTables, spawn_actor};
use gpu_blackbox::classify::{Bdf, TriggerKind};
use gpu_blackbox::clock::{Clock, FakeClock, Stamp};
use gpu_blackbox::config::Config;
use gpu_blackbox::event::{Envelope, Event, NvmlEvent};
use gpu_blackbox::fs::{FixtureFs, RootFs};
use gpu_blackbox::nvml::open_nvml;
use gpu_blackbox::quarantine::{InFlight, Quarantine};
use gpu_blackbox::scan::devices::Majors;
use tempfile::TempDir;

const ENV: &str = "MOCK_NVML_SCENARIO";
const SCENARIO: &str = r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-00000000-0000-0000-0000-000000000001"},
{"bdf":"0000:af:00.0","uuid":"GPU-00000000-0000-0000-0000-000000000002"}],
"events":[
{"after_ms":300,"device":0,"type":"xid","data":79},
{"after_ms":400,"device":1,"type":"ecc_dbe","data":0}]}"#;

static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn lib_path() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join("libmock_nvml.so"))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("run cargo build -p mock-nvml first"))
}

fn set_scenario(dir: &TempDir, json: &str) {
    let p = dir.path().join("scenario.json");
    std::fs::write(&p, json).unwrap();
    unsafe { std::env::set_var(ENV, &p) };
}

fn bdf(s: &str) -> Option<Bdf> {
    Bdf::parse(s)
}

#[test]
fn mock_delivers_xid_once() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, SCENARIO);
    let mut events = open_nvml(Some(&lib_path())).unwrap();
    let started = Instant::now();
    let first = loop {
        if let Some(ev) = events.wait(200).unwrap() {
            break ev;
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "no event in 2 s"
        );
    };
    assert_eq!(
        first,
        NvmlEvent {
            bdf: bdf("0000:3b:00.0"),
            kind: TriggerKind::NvmlXid { code: 79 }
        }
    );
    let second = events.wait(1000).unwrap();
    assert_eq!(
        second,
        Some(NvmlEvent {
            bdf: bdf("0000:af:00.0"),
            kind: TriggerKind::NvmlDbe
        })
    );
    assert_eq!(events.wait(200).unwrap(), None);
}

fn first_event(events: &mut Box<dyn gpu_blackbox::nvml::NvmlEvents>) -> NvmlEvent {
    let started = Instant::now();
    loop {
        if let Some(ev) = events.wait(200).unwrap() {
            return ev;
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "no event in 2 s"
        );
    }
}

#[test]
fn event_of_a_gpu_lost_at_the_fault_keeps_the_bdf_mapped_at_open() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","lost_after_event":true}],
"events":[{"after_ms":100,"device":0,"type":"xid","data":79}]}"#,
    );
    let mut events = open_nvml(Some(&lib_path())).unwrap();
    assert_eq!(
        first_event(&mut events),
        NvmlEvent {
            bdf: bdf("0000:3b:00.0"),
            kind: TriggerKind::NvmlXid { code: 79 }
        }
    );
}

#[test]
fn a_gpu_without_dbe_support_still_reports_xids() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","supported":["xid"]}],
"events":[{"after_ms":100,"device":0,"type":"xid","data":13}]}"#,
    );
    let mut events = open_nvml(Some(&lib_path())).unwrap();
    assert_eq!(
        first_event(&mut events),
        NvmlEvent {
            bdf: bdf("0000:3b:00.0"),
            kind: TriggerKind::NvmlXid { code: 13 }
        }
    );
}

#[test]
fn a_gpu_that_fails_registration_is_skipped_and_the_others_still_report() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","register_error":15},
{"bdf":"0000:af:00.0","uuid":"GPU-2"}],
"events":[
{"after_ms":100,"device":0,"type":"xid","data":79},
{"after_ms":150,"device":1,"type":"xid","data":48}]}"#,
    );
    let mut events = open_nvml(Some(&lib_path())).unwrap();
    assert_eq!(
        first_event(&mut events),
        NvmlEvent {
            bdf: bdf("0000:af:00.0"),
            kind: TriggerKind::NvmlXid { code: 48 }
        }
    );
    assert_eq!(events.wait(300).unwrap(), None);
}

#[test]
fn missing_library_is_err() {
    let _guard = serial();
    let err = open_nvml(Some(Path::new("/nonexistent.so"))).err().unwrap();
    assert!(!err.is_empty());
}

#[test]
fn no_scenario_env_is_err() {
    let _guard = serial();
    unsafe { std::env::remove_var(ENV) };
    let err = open_nvml(Some(&lib_path())).err().unwrap();
    assert!(
        err.to_lowercase().contains("library") || err.contains("LIBRARY_NOT_FOUND"),
        "unexpected reason: {err}"
    );
}

fn actor_ctx(cfg: Config) -> (ActorCtx, mpsc::Receiver<Envelope>, TempDir) {
    let dir = TempDir::new().unwrap();
    let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Stamp {
        mono_us: 1_000_000,
        wall_ms: 1_765_180_800_000,
    }));
    let (tx, rx) = mpsc::channel();
    let ctx = ActorCtx {
        fs,
        clock,
        cfg: Arc::new(cfg),
        quarantine: Quarantine::new(),
        inflight: InFlight::new(),
        heartbeat: Heartbeat::default(),
        tx,
        stop: Arc::new(AtomicBool::new(false)),
        shared: Arc::new(SharedTables::new(
            Majors::default(),
            "6f1c2a9e-0000-4000-8000-000000000001".to_string(),
            None,
        )),
    };
    (ctx, rx, dir)
}

fn recv_event(rx: &mpsc::Receiver<Envelope>, within: Duration) -> Option<Event> {
    match rx.recv_timeout(within) {
        Ok(e) => Some(e.event),
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => None,
    }
}

#[test]
fn actor_forwards_mock_events() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, SCENARIO);
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        ..Config::default()
    };
    let (ctx, rx, _fs_dir) = actor_ctx(cfg);
    let stop = ctx.stop.clone();
    let hb = ctx.heartbeat.clone();
    let handle = spawn_actor(ActorKind::Nvml, ctx);
    let first = recv_event(&rx, Duration::from_secs(3)).expect("first event");
    assert_eq!(
        first,
        Event::Nvml(NvmlEvent {
            bdf: bdf("0000:3b:00.0"),
            kind: TriggerKind::NvmlXid { code: 79 }
        })
    );
    let second = recv_event(&rx, Duration::from_secs(3)).expect("second event");
    assert_eq!(
        second,
        Event::Nvml(NvmlEvent {
            bdf: bdf("0000:af:00.0"),
            kind: TriggerKind::NvmlDbe
        })
    );
    assert!(hb.last() > 0);
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert!(hb.is_closed());
}

#[test]
fn actor_reports_unavailable_when_open_fails() {
    let _guard = serial();
    let cfg = Config {
        nvml_lib: Some(PathBuf::from("/nonexistent.so")),
        ..Config::default()
    };
    let (ctx, rx, _fs_dir) = actor_ctx(cfg);
    let hb = ctx.heartbeat.clone();
    spawn_actor(ActorKind::Nvml, ctx).join().unwrap();
    let ev = recv_event(&rx, Duration::from_secs(1)).expect("source state");
    match ev {
        Event::SourceState(s) => {
            assert_eq!(s.name, "nvml");
            assert_eq!(s.state, "unavailable");
            assert!(s.detail.is_some_and(|d| !d.is_empty()));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(rx.try_recv().is_err());
    assert!(hb.is_closed());
}

#[test]
fn closed_heartbeat_actor_sends_nothing() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, SCENARIO);
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        ..Config::default()
    };
    let (ctx, rx, _fs_dir) = actor_ctx(cfg);
    ctx.heartbeat.close();
    spawn_actor(ActorKind::Nvml, ctx).join().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(rx.try_recv().is_err());
}
