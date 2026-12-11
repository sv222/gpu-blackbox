mod common;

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
use gpu_blackbox::scan::telemetry::LiveTelemetry;
use tempfile::TempDir;

const ENV: &str = "MOCK_NVML_SCENARIO";
fn open_with(
    gpus: Option<&[Bdf]>,
    skip: &dyn Fn(&Bdf) -> bool,
) -> Result<Box<dyn gpu_blackbox::nvml::NvmlEvents>, String> {
    open_nvml(Some(&lib_path()), gpus, skip, &|_| ())
}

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
    common::mock_lib()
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
    let mut events = open_with(None, &|_| false).unwrap();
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
    let mut events = open_with(None, &|_| false).unwrap();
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
    let mut events = open_with(None, &|_| false).unwrap();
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
    let mut events = open_with(None, &|_| false).unwrap();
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
fn a_quarantined_gpu_is_not_registered_and_the_others_still_report() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1"},
{"bdf":"0000:af:00.0","uuid":"GPU-2"}],
"events":[
{"after_ms":100,"device":0,"type":"xid","data":79},
{"after_ms":150,"device":1,"type":"xid","data":48}]}"#,
    );
    let mut events = open_with(None, &|b| b.as_str() == "0000:3b:00.0").unwrap();
    let skipped = events.skipped();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains("0000:3b:00.0") && skipped[0].contains("quarantined"));
    assert_eq!(
        first_event(&mut events),
        NvmlEvent {
            bdf: bdf("0000:af:00.0"),
            kind: TriggerKind::NvmlXid { code: 48 }
        }
    );
}

#[test]
fn when_every_gpu_is_quarantined_nvml_stays_open_and_quiet() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[{"bdf":"0000:3b:00.0","uuid":"GPU-1"}],
"events":[{"after_ms":50,"device":0,"type":"xid","data":79}]}"#,
    );
    let mut events = open_with(None, &|_| true).unwrap();
    assert_eq!(events.wait(200).unwrap(), None);
    assert_eq!(events.skipped().len(), 1);
}

#[test]
fn missing_library_is_err() {
    let _guard = serial();
    let err = open_nvml(
        Some(Path::new("/nonexistent.so")),
        None,
        &|_| false,
        &|_| (),
    )
    .err()
    .unwrap();
    assert!(!err.is_empty());
}

#[test]
fn no_scenario_env_is_err() {
    let _guard = serial();
    unsafe { std::env::remove_var(ENV) };
    let err = open_with(None, &|_| false).err().unwrap();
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
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Envelope {
                event: Event::SourceState(state),
                ..
            }) if state.state == "ok" => continue,
            Ok(e) => return Some(e.event),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
        }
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

const TELEMETRY_SCENARIO: &str = r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","telemetry":{
 "temperature":71,"power_mw":312000,"throttle":72,
 "ecc":{"volatile_corrected":3,"volatile_uncorrected":0,"aggregate_corrected":40,"aggregate_uncorrected":2},
 "remap":{"correctable":4,"uncorrectable":1,"pending":true,"failure":false},
 "pcie_gen":4,"pcie_width":16,"nvlinks":[true,true,false]}},
{"bdf":"0000:af:00.0","uuid":"GPU-2","telemetry":{
 "temperature":55,
 "errors":{"power":15,"ecc":3,"remap":3}}},
{"bdf":"0000:d8:00.0","uuid":"GPU-3"}],
"events":[]}"#;

fn sample_all(skip: impl Fn(&Bdf) -> bool) -> Vec<gpu_blackbox::scan::telemetry::GpuTelemetry> {
    let probe = LiveTelemetry::open(Some(&lib_path())).unwrap();
    probe.sample(None, skip, |_| (), || ()).unwrap()
}

#[test]
fn telemetry_reads_every_field_of_a_healthy_gpu() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let all = sample_all(|_| false);
    assert_eq!(all.len(), 3);
    let gpu = &all[0];
    assert_eq!(gpu.bdf, "0000:3b:00.0");
    assert_eq!(gpu.temperature_c, Some(71));
    assert_eq!(gpu.power_mw, Some(312000));
    let throttle = gpu.throttle.as_ref().unwrap();
    assert_eq!(throttle.bits, 72);
    assert_eq!(throttle.reasons, ["hw_slowdown", "hw_thermal_slowdown"]);
    let ecc = gpu.ecc.as_ref().unwrap();
    assert_eq!(ecc.volatile_corrected, Some(3));
    assert_eq!(ecc.volatile_uncorrected, Some(0));
    assert_eq!(ecc.aggregate_corrected, Some(40));
    assert_eq!(ecc.aggregate_uncorrected, Some(2));
    let remap = gpu.row_remap.as_ref().unwrap();
    assert_eq!((remap.correctable, remap.uncorrectable), (4, 1));
    assert!(remap.pending && !remap.failure);
    let pcie = gpu.pcie.as_ref().unwrap();
    assert_eq!((pcie.generation, pcie.width), (Some(4), Some(16)));
    let links = gpu.nvlink.as_ref().unwrap();
    assert_eq!((links.active, links.inactive), (2, 1));
    assert_eq!(links.links, [true, true, false]);
    assert!(gpu.errors.is_empty(), "{:?}", gpu.errors);
}

#[test]
fn a_failing_field_is_listed_and_the_other_fields_survive() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let all = sample_all(|_| false);
    let gpu = &all[1];
    assert_eq!(gpu.temperature_c, Some(55));
    assert_eq!(gpu.power_mw, None);
    assert!(gpu.ecc.is_none());
    assert!(gpu.row_remap.is_none());
    for key in ["power_mw", "ecc", "row_remap"] {
        assert!(gpu.errors.contains_key(key), "{key} in {:?}", gpu.errors);
    }
    assert!(!gpu.errors.contains_key("temperature_c"));
}

#[test]
fn a_gpu_without_telemetry_support_still_yields_a_record() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let all = sample_all(|_| false);
    let gpu = &all[2];
    assert_eq!(gpu.bdf, "0000:d8:00.0");
    assert!(gpu.temperature_c.is_none() && gpu.nvlink.is_none() && gpu.pcie.is_none());
    assert!(gpu.errors.len() >= 5, "{:?}", gpu.errors);
}

#[test]
fn a_quarantined_gpu_is_not_sampled() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let entered = std::cell::RefCell::new(Vec::new());
    let probe = LiveTelemetry::open(Some(&lib_path())).unwrap();
    let all = probe
        .sample(
            None,
            |b| b.as_str() == "0000:3b:00.0",
            |b| entered.borrow_mut().push(b.as_str().to_string()),
            || (),
        )
        .unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|g| g.bdf != "0000:3b:00.0"));
    assert_eq!(entered.borrow().len(), 2);
}

#[test]
fn sampling_beats_between_gpus() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let log = std::cell::RefCell::new(Vec::new());
    let probe = LiveTelemetry::open(Some(&lib_path())).unwrap();
    let all = probe
        .sample(
            None,
            |_| false,
            |_| log.borrow_mut().push("enter"),
            || log.borrow_mut().push("beat"),
        )
        .unwrap();
    assert_eq!(all.len(), 3);
    let log = log.borrow();
    let enters: Vec<usize> = (0..log.len()).filter(|i| log[*i] == "enter").collect();
    assert_eq!(enters.len(), 3);
    for pair in enters.windows(2) {
        assert!(
            log[pair[0]..pair[1]].contains(&"beat"),
            "no beat between two GPUs: {log:?}"
        );
    }
}

#[test]
fn a_probe_that_finds_no_gpu_after_a_driver_reload_reports_an_error() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, TELEMETRY_SCENARIO);
    let probe = LiveTelemetry::open(Some(&lib_path())).unwrap();
    let gone = [Bdf::parse("0000:99:00.0").unwrap()];
    let outcome = probe.sample(Some(&gone), |_| false, |_| (), || ());
    assert!(outcome.is_err(), "{outcome:?}");
    let quarantined = probe.sample(Some(&gone), |_| true, |_| (), || ());
    assert_eq!(quarantined, Ok(Vec::new()));
}

const SLOW_SCENARIO: &str = r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","telemetry":{"temperature":71,"delay_ms":60}},
{"bdf":"0000:af:00.0","uuid":"GPU-2","telemetry":{"temperature":72,"delay_ms":60}},
{"bdf":"0000:d8:00.0","uuid":"GPU-3","telemetry":{"temperature":73,"delay_ms":60}}],
"events":[]}"#;

#[test]
fn a_slow_but_healthy_sample_keeps_the_heartbeat_moving() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, SLOW_SCENARIO);
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        telemetry: true,
        telemetry_period_ms: 60_000,
        ..Config::default()
    };
    let (mut ctx, _rx, _fs_dir) = actor_ctx(cfg);
    ctx.clock = Arc::new(gpu_blackbox::clock::RealClock);
    let heartbeat = ctx.heartbeat.clone();
    let stop = ctx.stop.clone();
    let handle = spawn_actor(ActorKind::Telemetry, ctx);
    let started = Instant::now();
    let mut last_value = heartbeat.last();
    let mut last_change = Instant::now();
    let mut longest = Duration::ZERO;
    while started.elapsed() < Duration::from_millis(2500) {
        std::thread::sleep(Duration::from_millis(10));
        let now = heartbeat.last();
        if now != last_value {
            longest = longest.max(last_change.elapsed());
            last_value = now;
            last_change = Instant::now();
        }
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert!(
        longest < Duration::from_millis(1100),
        "heartbeat stood still for {longest:?} during one sample cycle"
    );
}

const WEDGED_SCENARIO: &str = r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1","wedged":true,"telemetry":{"temperature":70}},
{"bdf":"0000:af:00.0","uuid":"GPU-2","telemetry":{"temperature":50}}],
"events":[{"after_ms":100,"device":1,"type":"xid","data":48}]}"#;

const WEDGED: &str = "0000:3b:00.0";
const HEALTHY: &str = "0000:af:00.0";

fn touched(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

fn both() -> Vec<Bdf> {
    vec![Bdf::parse(WEDGED).unwrap(), Bdf::parse(HEALTHY).unwrap()]
}

fn track(dir: &TempDir) -> PathBuf {
    let log = dir.path().join("touch.log");
    unsafe { std::env::set_var("MOCK_NVML_TOUCH_LOG", &log) };
    log
}

fn untrack() {
    unsafe { std::env::remove_var("MOCK_NVML_TOUCH_LOG") };
}

#[test]
fn opening_nvml_never_touches_a_quarantined_gpu() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, WEDGED_SCENARIO);
    let log = track(&dir);
    let gpus = both();
    let mut events = open_with(Some(&gpus), &|b| b.as_str() == WEDGED).unwrap();
    untrack();
    assert_eq!(touched(&log), Vec::<String>::new());
    let skipped = events.skipped();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains(WEDGED) && skipped[0].contains("quarantined"));
    assert_eq!(
        first_event(&mut events),
        NvmlEvent {
            bdf: bdf(HEALTHY),
            kind: TriggerKind::NvmlXid { code: 48 }
        }
    );
}

#[test]
fn every_gpu_lookup_runs_under_the_in_flight_guard() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, WEDGED_SCENARIO);
    let log = track(&dir);
    let gpus = both();
    let enter = |b: &Bdf| {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        writeln!(file, "enter {}", b.as_str()).unwrap();
    };
    open_nvml(Some(&lib_path()), Some(&gpus), &|_| false, &enter).unwrap();
    untrack();
    let lines = touched(&log);
    assert_eq!(
        lines.first().map(String::as_str),
        Some("enter 0000:3b:00.0")
    );
    assert!(lines.len() > 2, "{lines:?}");
    let last = lines.iter().rposition(|l| l == WEDGED).unwrap();
    let next_enter = lines
        .iter()
        .position(|l| l == "enter 0000:af:00.0")
        .unwrap();
    assert!(last < next_enter, "{lines:?}");
}

#[test]
fn sampling_telemetry_never_touches_a_quarantined_gpu() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, WEDGED_SCENARIO);
    let log = track(&dir);
    let gpus = both();
    let probe = LiveTelemetry::open(Some(&lib_path())).unwrap();
    let all = probe
        .sample(Some(&gpus), |b| b.as_str() == WEDGED, |_| (), || ())
        .unwrap();
    untrack();
    assert_eq!(touched(&log), Vec::<String>::new());
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].bdf, HEALTHY);
}

fn proc_with_gpus(root: &Path, gpus: &[&str]) {
    for gpu in gpus {
        std::fs::create_dir_all(root.join("proc/driver/nvidia/gpus").join(gpu)).unwrap();
    }
}

fn quarantine_boot(ctx: &ActorCtx, gpu: &str) {
    use gpu_blackbox::classify::QuarantineScope;
    use gpu_blackbox::quarantine::{QEntry, Target};
    ctx.quarantine.add(
        Target::Gpu(Bdf::parse(gpu).unwrap()),
        QEntry {
            reason: "nvidia_xid".to_string(),
            scope: QuarantineScope::Boot,
            since: Stamp {
                mono_us: 1,
                wall_ms: 1,
            },
            incident: None,
        },
    );
}

#[test]
fn the_actor_maps_quarantined_gpus_from_proc_and_never_touches_them() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, WEDGED_SCENARIO);
    let log = track(&dir);
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        ..Config::default()
    };
    let (ctx, rx, fs_dir) = actor_ctx(cfg);
    proc_with_gpus(fs_dir.path(), &[WEDGED, HEALTHY]);
    quarantine_boot(&ctx, WEDGED);
    let stop = ctx.stop.clone();
    let handle = spawn_actor(ActorKind::Nvml, ctx);
    let mut got = None;
    while let Some(event) = recv_event(&rx, Duration::from_secs(3)) {
        if let Event::Nvml(ev) = event {
            got = Some(ev);
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    untrack();
    assert_eq!(
        got,
        Some(NvmlEvent {
            bdf: bdf(HEALTHY),
            kind: TriggerKind::NvmlXid { code: 48 }
        })
    );
    assert_eq!(touched(&log), Vec::<String>::new());
}

#[test]
fn the_actor_stays_off_nvml_when_proc_cannot_map_a_quarantined_gpu() {
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(&dir, WEDGED_SCENARIO);
    let log = track(&dir);
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        ..Config::default()
    };
    let (ctx, rx, _fs_dir) = actor_ctx(cfg);
    quarantine_boot(&ctx, WEDGED);
    spawn_actor(ActorKind::Nvml, ctx).join().unwrap();
    untrack();
    match recv_event(&rx, Duration::from_secs(1)).expect("source state") {
        Event::SourceState(s) => {
            assert_eq!(s.state, "unavailable");
            assert!(s.detail.is_some_and(|d| d.contains("quarantined")));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(touched(&log), Vec::<String>::new());
}

#[test]
fn a_gpu_whose_quarantine_lifts_is_registered_for_events_again() {
    use gpu_blackbox::classify::QuarantineScope;
    use gpu_blackbox::quarantine::{QEntry, Target};
    let _guard = serial();
    let dir = TempDir::new().unwrap();
    set_scenario(
        &dir,
        r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-1"},
{"bdf":"0000:af:00.0","uuid":"GPU-2"}],
"events":[{"after_ms":2500,"device":0,"type":"xid","data":119}]}"#,
    );
    let cfg = Config {
        nvml_lib: Some(lib_path()),
        ..Config::default()
    };
    let (ctx, rx, fs_dir) = actor_ctx(cfg);
    proc_with_gpus(fs_dir.path(), &[WEDGED, HEALTHY]);
    let target = Target::Gpu(Bdf::parse(WEDGED).unwrap());
    ctx.quarantine.add(
        target,
        QEntry {
            reason: "nvidia_xid:154".to_string(),
            scope: QuarantineScope::UntilRecovery,
            since: Stamp {
                mono_us: 1,
                wall_ms: 1,
            },
            incident: None,
        },
    );
    let quarantine = ctx.quarantine.clone();
    let stop = ctx.stop.clone();
    let handle = spawn_actor(ActorKind::Nvml, ctx);
    std::thread::sleep(Duration::from_millis(300));
    quarantine.lift_recovery(&Bdf::parse(WEDGED).unwrap());
    let mut got = None;
    while let Some(event) = recv_event(&rx, Duration::from_secs(6)) {
        if let Event::Nvml(ev) = event {
            got = Some(ev);
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert_eq!(
        got,
        Some(NvmlEvent {
            bdf: bdf(WEDGED),
            kind: TriggerKind::NvmlXid { code: 119 }
        })
    );
}
