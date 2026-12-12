use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::actors::persist::{Persister, Publisher, spawn_persister};
use crate::actors::supervisor::{Supervisor, join_bounded, record_stall, run_supervised};
use crate::actors::{ActorCtx, ActorKind, Heartbeat, SharedTables, write_lock};
use crate::bundle::{BundleWriter, Sweep};
use crate::clock::{Clock, RealClock, Stamp};
use crate::config::{Config, ConfigError};
use crate::core::engine::{Engine, PmsgState};
use crate::core::redact::Redactor;
use crate::event::{Envelope, Event};
use crate::export::Exports;
use crate::export::history::{HistoryLedger, identities_of};
use crate::fs::{FixtureFs, RealFs, RootFs};
use crate::quarantine::{InFlight, Quarantine};
use crate::scan::devices::{Majors, parse_proc_devices};
use crate::scan::node::{build_environment, read_node};
use crate::scan::nvidia::{NvidiaTable, read_nvidia};

pub const ACCESS_LOG_ENV: &str = "GBB_ACCESS_LOG";

const STARTUP_NVIDIA_WAIT_MS: u64 = 3000;
const STOP_POLL_MS: u64 = 100;
const SUPERVISOR_JOIN_MS: u64 = 2000;
const JOIN_POLL_MS: u64 = 10;
const STARTUP_NVIDIA_ACTOR: &str = "startup-nvidia";
const SHUTDOWN_DRAIN_MS: u64 = 10_000;
const PERSIST_EVERY_MS: u64 = 1000;
const PERSISTER_JOIN_MS: u64 = 1000;
const SHUTDOWN_HOOK_WAIT_MS: u64 = 5000;

const ACTORS: [ActorKind; 8] = [
    ActorKind::Kmsg,
    ActorKind::ProcScan,
    ActorKind::NvidiaProc,
    ActorKind::Ras,
    ActorKind::Devcd,
    ActorKind::Nvml,
    ActorKind::Pmsg,
    ActorKind::Telemetry,
];

pub struct RunOpts {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub config: Option<PathBuf>,
    pub fixture: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("invalid redact_extra in the config: {0}")]
    Redact(regex::Error),
    #[error("{}: {source}. {hint}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
        hint: &'static str,
    },
    #[error("cannot start a daemon thread: {0}")]
    Spawn(io::Error),
}

fn io_err<'a>(path: &'a Path, hint: &'static str) -> impl FnOnce(io::Error) -> DaemonError + 'a {
    move |source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
        hint,
    }
}

const STATE_DIR_HINT: &str =
    "Create the directory and make it writable for this user, or pass another one with --state-dir";
const ACCESS_LOG_HINT: &str = "Set GBB_ACCESS_LOG to a path in an existing directory";

fn open_fs(opts: &RunOpts, access_log: Option<&Path>) -> Result<Arc<dyn RootFs>, DaemonError> {
    if !opts.fixture {
        return Ok(Arc::new(RealFs::new(opts.root.clone())));
    }
    match access_log {
        Some(path) => {
            let fs = FixtureFs::with_access_log(opts.root.clone(), path)
                .map_err(io_err(path, ACCESS_LOG_HINT))?;
            Ok(Arc::new(fs))
        }
        None => Ok(Arc::new(FixtureFs::unlogged(opts.root.clone()))),
    }
}

fn log_startup_sweep(sweep: io::Result<Sweep>) {
    match sweep {
        Ok(sweep) => {
            for id in &sweep.ids {
                tracing::info!(incident = %id, "marked open incident as interrupted");
            }
            for failure in &sweep.failures {
                tracing::warn!(incident = %failure.id, error = %failure.error, "cannot mark incident interrupted");
            }
        }
        Err(e) => tracing::warn!(error = %e, "startup sweep of incidents failed"),
    }
}

fn log_corrupt_quarantine_state(result: io::Result<Option<PathBuf>>) {
    match result {
        Ok(None) => {}
        Ok(Some(kept)) => tracing::error!(
            kept = %kept.display(),
            "quarantine.json was corrupt and is kept as {}, the daemon starts without its saved holds (an until_recovery hold is not restored)",
            kept.display()
        ),
        Err(e) => tracing::error!(
            error = %e,
            "quarantine.json could not be read or moved aside, the daemon starts without its saved holds and may overwrite the file"
        ),
    }
}

fn read_majors(fs: &dyn RootFs, cfg: &Config) -> Majors {
    let cap = usize::try_from(cfg.read_cap_bytes).unwrap_or(usize::MAX);
    fs.read_to_string("/proc/devices", cap)
        .map(|text| parse_proc_devices(&text))
        .unwrap_or_default()
}

fn read_startup_nvidia(
    fs: &Arc<dyn RootFs>,
    quarantine: &Quarantine,
    clock: &dyn Clock,
    events: &Sender<Envelope>,
    wait: Duration,
) -> Option<NvidiaTable> {
    let inflight = InFlight::new();
    let (done_tx, done_rx) = mpsc::channel();
    let spawned = {
        let fs = fs.clone();
        let quarantine = quarantine.clone();
        let inflight = inflight.clone();
        thread::Builder::new()
            .name("gbb-startup-nvidia".to_string())
            .spawn(move || {
                let table = read_nvidia(&*fs, &quarantine, &inflight, None);
                let _ = done_tx.send(table);
            })
    };
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "cannot start the NVIDIA startup read, environment lists no GPUs");
        return None;
    }
    match done_rx.recv_timeout(wait) {
        Ok(table) => table,
        Err(RecvTimeoutError::Disconnected) => {
            tracing::warn!("NVIDIA startup read panicked, environment lists no GPUs");
            None
        }
        Err(RecvTimeoutError::Timeout) => {
            let since = clock.now();
            let record = record_stall(quarantine, STARTUP_NVIDIA_ACTOR, &inflight, since, false);
            tracing::warn!(
                stalled_target = record.target.as_deref().unwrap_or("none"),
                "NVIDIA GPU table did not load at startup, environment lists no GPUs"
            );
            let _ = events.send(Envelope {
                at: since,
                event: Event::Stall(record),
            });
            None
        }
    }
}

fn tick(engine: &mut Engine, clock: &dyn Clock, shared: &SharedTables) -> PmsgState {
    let at = clock.now();
    engine.handle(Envelope {
        at,
        event: Event::Tick,
    });
    let state = engine.pmsg_state(at);
    shared.set_pmsg(state.clone());
    state
}

#[derive(Clone, Copy)]
struct Pump<'a> {
    publisher: Publisher<'a>,
    exports: &'a Exports,
}

impl Pump<'_> {
    fn handle(&self, engine: &mut Engine, envelope: Envelope) {
        self.publisher.handle(engine, envelope);
        self.exports.drain(engine);
    }

    fn tick(&self, engine: &mut Engine, clock: &dyn Clock) {
        let state = tick(engine, clock, self.publisher.shared);
        self.exports.drain(engine);
        self.exports.publish(engine, &state);
    }

    fn shutdown(&self, engine: &mut Engine, at: Stamp) {
        engine.shutdown(at);
        self.exports.drain(engine);
        let state = engine.pmsg_state(at);
        self.exports
            .finish(engine, &state, Duration::from_millis(SHUTDOWN_HOOK_WAIT_MS));
    }
}

fn engine_loop(
    engine: &mut Engine,
    rx: &Receiver<Envelope>,
    clock: &dyn Clock,
    pump: Pump<'_>,
    period: Duration,
    stop: &AtomicBool,
) {
    let mut next_tick = Instant::now() + period;
    let mut disconnected = false;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= next_tick {
            pump.tick(engine, clock);
            next_tick += period;
            let after = Instant::now();
            if next_tick <= after {
                next_tick = after + period;
            }
            continue;
        }
        let wait = (next_tick - now).min(Duration::from_millis(STOP_POLL_MS));
        match rx.recv_timeout(wait) {
            Ok(envelope) => pump.handle(engine, envelope),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if !disconnected {
                    disconnected = true;
                    tracing::error!("actor channel closed, no more events will arrive");
                }
                thread::sleep(wait);
            }
        }
    }
}

fn drain_pending(
    engine: &mut Engine,
    rx: &Receiver<Envelope>,
    pump: Pump<'_>,
    within: Duration,
) -> bool {
    let deadline = Instant::now() + within;
    loop {
        match rx.try_recv() {
            Ok(envelope) => pump.handle(engine, envelope),
            Err(_) => return true,
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
}

fn wind_down(
    engine: &mut Engine,
    rx: &Receiver<Envelope>,
    clock: &dyn Clock,
    pump: Pump<'_>,
    actor_stop: &AtomicBool,
    supervisor_thread: JoinHandle<()>,
    within: Duration,
) {
    actor_stop.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + within;
    while !supervisor_thread.is_finished() && Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(JOIN_POLL_MS)) {
            Ok(envelope) => pump.handle(engine, envelope),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if join_bounded(vec![supervisor_thread], left) > 0 {
        tracing::warn!("supervisor did not stop in time, leaving it behind");
    }
    if !drain_pending(engine, rx, pump, Duration::from_millis(SHUTDOWN_DRAIN_MS)) {
        tracing::warn!("events still queued at stop, the cursor keeps them for the next start");
    }
    pump.shutdown(engine, clock.now());
}

pub fn run(opts: RunOpts, stop: Arc<AtomicBool>) -> Result<(), DaemonError> {
    let cfg = Config::load(opts.config.as_deref())?;
    let access_log = std::env::var_os(ACCESS_LOG_ENV).map(PathBuf::from);
    let fs = open_fs(&opts, access_log.as_deref())?;
    let clock: Arc<dyn Clock> = Arc::new(RealClock);

    let node = read_node(&*fs);
    let mut writer = BundleWriter::new(opts.state_dir.clone(), &cfg)
        .map_err(io_err(&opts.state_dir, STATE_DIR_HINT))?;
    writer.enable_heartbeat();
    log_startup_sweep(writer.mark_interrupted_on_startup());

    let quarantine = Quarantine::new();
    log_corrupt_quarantine_state(writer.set_aside_corrupt_quarantine_state(clock.now().wall_ms));
    writer.restore_quarantine(&node.boot_id, &quarantine);
    let (tx, rx) = mpsc::channel::<Envelope>();
    let table = read_startup_nvidia(
        &fs,
        &quarantine,
        &*clock,
        &tx,
        Duration::from_millis(STARTUP_NVIDIA_WAIT_MS),
    );
    let stored_incidents = writer.read_all_incidents();
    let environment = build_environment(&*fs, table.as_ref(), &cfg, crate::VERSION);
    let redactor = Redactor::new(&cfg).map_err(DaemonError::Redact)?;
    let mut engine = Engine::new(
        cfg.clone(),
        node.clone(),
        environment,
        writer,
        quarantine.clone(),
        redactor,
    );
    let exports = Exports::new(&cfg, quarantine.clone(), &node.hostname)
        .map_err(DaemonError::Spawn)?
        .with_history(HistoryLedger::new(
            opts.state_dir.clone(),
            node.boot_id.clone(),
            identities_of(table.as_ref()),
        ));
    exports.seed_last_incidents(&stored_incidents);
    exports.publish(&engine, &engine.pmsg_state(clock.now()));

    let shared = Arc::new(SharedTables::new(
        read_majors(&*fs, &cfg),
        node.boot_id.clone(),
        Some(opts.state_dir.clone()),
    ));
    if let Some(table) = &table {
        *write_lock(&shared.nvidia_minors) = table.minors();
    }
    let persister = spawn_persister(Persister {
        shared: shared.clone(),
        tx: tx.clone(),
        clock: clock.clone(),
        every: Duration::from_millis(PERSIST_EVERY_MS),
        stop: Arc::new(AtomicBool::new(false)),
    })
    .map_err(DaemonError::Spawn)?;

    let period = Duration::from_millis(cfg.period_ms);
    let supervisor = Supervisor::new(&cfg, quarantine.clone(), clock.clone());
    let actor_stop = Arc::new(AtomicBool::new(false));
    let cfg = Arc::new(cfg);
    let factory = {
        let fs = fs.clone();
        let clock = clock.clone();
        let cfg = cfg.clone();
        let quarantine = quarantine.clone();
        let tx = tx.clone();
        let actor_stop = actor_stop.clone();
        let shared = shared.clone();
        move |_kind: ActorKind, heartbeat: Heartbeat, inflight: InFlight| ActorCtx {
            fs: fs.clone(),
            clock: clock.clone(),
            cfg: cfg.clone(),
            quarantine: quarantine.clone(),
            inflight,
            heartbeat,
            tx: tx.clone(),
            stop: actor_stop.clone(),
            shared: shared.clone(),
        }
    };
    let supervisor_thread = {
        let actor_stop = actor_stop.clone();
        thread::Builder::new()
            .name("gbb-supervisor".to_string())
            .spawn(move || run_supervised(factory, &ACTORS, supervisor, tx, actor_stop))
            .map_err(DaemonError::Spawn)?
    };
    tracing::info!(
        version = crate::VERSION,
        state_dir = %opts.state_dir.display(),
        period_ms = cfg.period_ms,
        "gpu-blackbox running"
    );

    let pump = Pump {
        publisher: Publisher {
            shared: &shared,
            cfg: &cfg,
        },
        exports: &exports,
    };
    engine_loop(&mut engine, &rx, &*clock, pump, period, &stop);

    wind_down(
        &mut engine,
        &rx,
        &*clock,
        pump,
        &actor_stop,
        supervisor_thread,
        Duration::from_millis(SUPERVISOR_JOIN_MS),
    );
    if !persister.finish(Duration::from_millis(PERSISTER_JOIN_MS)) {
        tracing::warn!("state dir writer did not stop in time, leaving it behind");
    }
    tracing::info!("gpu-blackbox stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use tempfile::TempDir;

    use super::*;
    use crate::quarantine::Target;

    fn test_shared() -> SharedTables {
        SharedTables::new(Majors::default(), "boot".to_string(), None)
    }

    fn test_exports() -> Exports {
        Exports::new(&Config::default(), Quarantine::new(), "test-host").unwrap()
    }

    macro_rules! pump {
        () => {
            Pump {
                publisher: Publisher {
                    shared: &test_shared(),
                    cfg: &Config::default(),
                },
                exports: &test_exports(),
            }
        };
    }

    fn basic_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenarios/_shared/roots/basic")
    }

    fn opts(root: PathBuf, state: PathBuf, config_dir: &Path) -> RunOpts {
        let config = config_dir.join("isolated.toml");
        fs::write(&config, "nvml_lib = '/nonexistent.so'\n").unwrap();
        RunOpts {
            root,
            state_dir: state,
            config: Some(config),
            fixture: true,
        }
    }

    #[test]
    fn test_opts_never_read_the_host_config() {
        let dir = TempDir::new().unwrap();
        let o = opts(basic_root(), dir.path().join("state"), dir.path());
        let config = o.config.as_deref().unwrap();
        assert!(config.starts_with(dir.path()));
        assert_eq!(
            Config::load(Some(config)).unwrap().nvml_lib.as_deref(),
            Some(Path::new("/nonexistent.so"))
        );
    }

    #[test]
    fn missing_explicit_config_is_reported() {
        let state = TempDir::new().unwrap();
        let mut o = opts(basic_root(), state.path().to_path_buf(), state.path());
        o.config = Some(state.path().join("absent.toml"));
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Config(_)), "{err}");
    }

    #[test]
    fn state_dir_under_a_file_is_reported() {
        let dir = TempDir::new().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "x").unwrap();
        let o = opts(basic_root(), blocker.join("state"), dir.path());
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Io { .. }), "{err}");
        assert!(err.to_string().contains("blocker"), "{err}");
    }

    #[test]
    fn bad_redaction_regex_is_reported() {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("c.toml");
        fs::write(&config, "redact_extra = [\"(\"]\n").unwrap();
        let mut o = opts(basic_root(), dir.path().join("state"), dir.path());
        o.config = Some(config);
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Redact(_)), "{err}");
    }

    #[test]
    fn stop_flag_set_before_start_shuts_down_cleanly() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        let config = dir.path().join("c.toml");
        fs::write(&config, "nvml_lib = \"/nonexistent.so\"\n").unwrap();
        let mut o = opts(basic_root(), state.clone(), dir.path());
        o.config = Some(config);
        let started = Instant::now();
        run(o, Arc::new(AtomicBool::new(true))).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(state.join("incidents").is_dir());
    }

    fn test_engine(state: &Path) -> Engine {
        test_engine_with(state, Quarantine::new())
    }

    fn test_engine_with(state: &Path, quarantine: Quarantine) -> Engine {
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(basic_root()));
        let cfg = Config::default();
        let node = read_node(&*fs);
        let environment = build_environment(&*fs, None, &cfg, crate::VERSION);
        let writer = BundleWriter::new(state.to_path_buf(), &cfg).unwrap();
        let redactor = Redactor::new(&cfg).unwrap();
        Engine::new(cfg, node, environment, writer, quarantine, redactor)
    }

    fn xid79_envelope(seq: u64) -> Envelope {
        let at = RealClock.now();
        let raw = format!(
            "4,{seq},{},-;NVRM: Xid (PCI:0000:03:00): 79, pid=100, name=python3, GPU has fallen off the bus.",
            at.mono_us
        );
        Envelope {
            at,
            event: Event::Kmsg(crate::kmsg::parse_record(&raw).unwrap()),
        }
    }

    fn incident_files(state: &Path) -> Vec<serde_json::Value> {
        let Ok(entries) = fs::read_dir(state.join("incidents")) else {
            return Vec::new();
        };
        let mut found: Vec<serde_json::Value> = entries
            .filter_map(Result::ok)
            .filter_map(|e| fs::read(e.path().join("incident.json")).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        found.sort_by_key(|v| v["incident_id"].as_str().map(str::to_string));
        found
    }

    #[test]
    fn a_trigger_sent_while_actors_wind_down_is_bundled() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        let mut engine = test_engine(&state);
        let (tx, rx) = mpsc::channel::<Envelope>();
        let actor_stop = Arc::new(AtomicBool::new(false));
        let late_actor = {
            let actor_stop = actor_stop.clone();
            thread::spawn(move || {
                while !actor_stop.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(2));
                }
                thread::sleep(Duration::from_millis(80));
                tx.send(xid79_envelope(7)).unwrap();
            })
        };
        wind_down(
            &mut engine,
            &rx,
            &RealClock,
            pump!(),
            &actor_stop,
            late_actor,
            Duration::from_secs(5),
        );
        let incidents = incident_files(&state);
        assert_eq!(incidents.len(), 1, "{incidents:?}");
        assert_eq!(incidents[0]["triggers"][0]["code"], 79);
        assert_eq!(incidents[0]["status"], "closed");
    }

    #[test]
    fn events_arriving_while_waiting_for_a_stuck_supervisor_are_bundled_and_the_wait_is_bounded() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        let mut engine = test_engine(&state);
        let (tx, rx) = mpsc::channel::<Envelope>();
        let actor_stop = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let stuck = {
            let actor_stop = actor_stop.clone();
            let release = release.clone();
            thread::spawn(move || {
                while !actor_stop.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(2));
                }
                tx.send(xid79_envelope(9)).unwrap();
                while !release.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let started = Instant::now();
        let (_, log) = crate::testlog::capture(|| {
            wind_down(
                &mut engine,
                &rx,
                &RealClock,
                pump!(),
                &actor_stop,
                stuck,
                Duration::from_millis(300),
            )
        });
        release.store(true, Ordering::Relaxed);
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(log.contains("did not stop in time"), "{log}");
        let incidents = incident_files(&state);
        assert_eq!(incidents.len(), 1, "{incidents:?}");
        assert_eq!(incidents[0]["status"], "closed");
    }

    fn plain_envelope(seq: u64) -> Envelope {
        let at = RealClock.now();
        let raw = format!("6,{seq},{},-;plain line {seq}", at.mono_us);
        Envelope {
            at,
            event: Event::Kmsg(crate::kmsg::parse_record(&raw).unwrap()),
        }
    }

    #[test]
    fn a_trigger_queued_behind_more_than_ten_thousand_records_is_bundled_on_stop() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        let mut engine = test_engine(&state);
        let (tx, rx) = mpsc::channel::<Envelope>();
        for seq in 1..=10_050 {
            tx.send(plain_envelope(seq)).unwrap();
        }
        tx.send(xid79_envelope(10_051)).unwrap();
        let shared = test_shared();
        let cfg = Config::default();
        let exports = test_exports();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        assert!(drain_pending(
            &mut engine,
            &rx,
            pump,
            Duration::from_secs(60)
        ));
        engine.shutdown(RealClock.now());
        let incidents = incident_files(&state);
        assert_eq!(incidents.len(), 1, "{incidents:?}");
        assert_eq!(incidents[0]["triggers"][0]["code"], 79);
        assert_eq!(shared.progress.last_handled(), Some(10_051));
    }

    #[test]
    fn drain_pending_stops_at_its_time_cap_and_publishes_only_what_it_handled() {
        let dir = TempDir::new().unwrap();
        let mut engine = test_engine(&dir.path().join("state"));
        let (tx, rx) = mpsc::channel::<Envelope>();
        for seq in 1..=50 {
            tx.send(plain_envelope(seq)).unwrap();
        }
        let shared = test_shared();
        let cfg = Config::default();
        let exports = test_exports();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        assert!(!drain_pending(&mut engine, &rx, pump, Duration::ZERO));
        assert_eq!(shared.progress.last_handled(), Some(1));
        assert_eq!(rx.try_iter().count(), 49);
    }

    #[test]
    fn handled_devcoredumps_and_triggers_are_published_after_the_engine_ran() {
        let dir = TempDir::new().unwrap();
        let mut engine = test_engine(&dir.path().join("state"));
        let shared = test_shared();
        let cfg = Config::default();
        let publisher = Publisher {
            shared: &shared,
            cfg: &cfg,
        };
        publisher.handle(&mut engine, plain_envelope(3));
        assert_eq!(shared.progress.last_handled(), Some(3));
        publisher.handle(&mut engine, xid79_envelope(4));
        assert_eq!(shared.progress.last_handled(), Some(4));
        publisher.handle(
            &mut engine,
            Envelope {
                at: RealClock.now(),
                event: Event::Devcd(crate::scan::devcd::DevcdDump {
                    name: "devcd7".into(),
                    failing_bdf: None,
                    data: Vec::new(),
                    truncated: false,
                    error: None,
                    gpu_class: false,
                }),
            },
        );
        assert_eq!(
            shared.progress.devcd_names(),
            std::collections::BTreeSet::from(["devcd7".to_string()])
        );
    }

    #[test]
    fn wind_down_returns_at_once_when_the_supervisor_is_already_done() {
        let dir = TempDir::new().unwrap();
        let mut engine = test_engine(&dir.path().join("state"));
        let (tx, rx) = mpsc::channel::<Envelope>();
        let done = thread::spawn(move || drop(tx));
        let started = Instant::now();
        wind_down(
            &mut engine,
            &rx,
            &RealClock,
            pump!(),
            &AtomicBool::new(false),
            done,
            Duration::from_secs(10),
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn nvidia_root(dir: &Path) {
        crate::scan::testfs::put(
            dir,
            "proc/driver/nvidia/gpus/0000%3A03%3A00.0/information",
            "Model: \t NVIDIA H100\nDevice Minor: \t 0\n",
        );
    }

    #[test]
    fn healthy_startup_nvidia_read_returns_the_table_without_a_stall() {
        let dir = TempDir::new().unwrap();
        nvidia_root(dir.path());
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let quarantine = Quarantine::new();
        let (tx, rx) = mpsc::channel::<Envelope>();
        let table = read_startup_nvidia(&fs, &quarantine, &RealClock, &tx, Duration::from_secs(5));
        assert_eq!(table.unwrap().gpus.len(), 1);
        assert!(quarantine.snapshot().is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn hung_startup_nvidia_read_is_quarantined_and_reported_to_the_engine() {
        let dir = TempDir::new().unwrap();
        let info = dir
            .path()
            .join("proc/driver/nvidia/gpus/0000%3A03%3A00.0/information");
        fs::create_dir_all(info.parent().unwrap()).unwrap();
        nix::unistd::mkfifo(&info, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let quarantine = Quarantine::new();
        let (tx, rx) = mpsc::channel::<Envelope>();
        let started = Instant::now();
        let table = read_startup_nvidia(
            &fs,
            &quarantine,
            &RealClock,
            &tx,
            Duration::from_millis(500),
        );
        assert!(table.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        let gpu = Target::Gpu(crate::classify::Bdf::parse("0000:03:00.0").unwrap());
        assert!(quarantine.contains(&gpu));
        let envelope = rx.try_recv().expect("a stall envelope");
        let Event::Stall(record) = envelope.event else {
            panic!("{:?}", envelope.event);
        };
        assert_eq!(record.actor, "startup-nvidia");
        assert_eq!(record.target.as_deref(), Some("gpu:0000:03:00.0"));
        assert!(!record.replaced);
        let release = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&info);
        drop(release);
    }

    fn live_engine_loop(
        engine: &mut Engine,
        rx: &Receiver<Envelope>,
        period: Duration,
        run_for: Duration,
    ) {
        let shared = SharedTables::new(Majors::default(), "boot".to_string(), None);
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = {
            let stop = stop.clone();
            thread::spawn(move || {
                thread::sleep(run_for);
                stop.store(true, Ordering::Relaxed);
            })
        };
        let cfg = Config::default();
        let exports = test_exports();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        engine_loop(engine, rx, &RealClock, pump, period, &stop);
        stopper.join().unwrap();
    }

    #[test]
    fn engine_loop_logs_once_when_the_actor_channel_disconnects_and_keeps_ticking() {
        let dir = TempDir::new().unwrap();
        let mut engine = test_engine(&dir.path().join("state"));
        let (tx, rx) = mpsc::channel::<Envelope>();
        drop(tx);
        let (_, log) = crate::testlog::capture(|| {
            live_engine_loop(
                &mut engine,
                &rx,
                Duration::from_millis(100),
                Duration::from_millis(600),
            )
        });
        assert_eq!(log.matches("actor channel").count(), 1, "{log}");
        assert!(
            engine.pmsg_state(RealClock.now()).seq >= 3,
            "engine stopped ticking"
        );
    }

    #[test]
    fn engine_loop_is_silent_while_the_channel_is_connected() {
        let dir = TempDir::new().unwrap();
        let mut engine = test_engine(&dir.path().join("state"));
        let (tx, rx) = mpsc::channel::<Envelope>();
        let (_, log) = crate::testlog::capture(|| {
            live_engine_loop(
                &mut engine,
                &rx,
                Duration::from_millis(100),
                Duration::from_millis(300),
            )
        });
        drop(tx);
        assert!(!log.contains("actor channel"), "{log}");
    }

    #[test]
    fn access_log_path_that_cannot_be_created_is_reported() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("missing-dir/access.log");
        let o = opts(basic_root(), dir.path().join("state"), dir.path());
        assert!(matches!(
            open_fs(&o, Some(&log)),
            Err(DaemonError::Io { .. })
        ));
        assert!(open_fs(&o, None).is_ok());
    }

    fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn read_or_empty(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn incident_events_reach_the_hook_with_the_incident_fields() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        let out = dir.path().join("events.txt");
        let script = dir.path().join("hook.sh");
        fs::write(
            &script,
            "echo \"$GBB_EVENT $GBB_INCIDENT_ID $GBB_KIND $GBB_CODE $GBB_GPU $GBB_HOSTNAME\" >> \"$1\"\n",
        )
        .unwrap();
        let cfg = Config {
            on_incident: vec![
                "/bin/sh".to_string(),
                script.to_string_lossy().into_owned(),
                out.to_string_lossy().into_owned(),
            ],
            ..Config::default()
        };
        let exports = Exports::new(&cfg, Quarantine::new(), "gpu-node-e2e").unwrap();
        let shared = test_shared();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        let mut engine = test_engine(&state);
        pump.handle(&mut engine, xid79_envelope(7));
        pump.shutdown(&mut engine, RealClock.now());
        let id = incident_files(&state)[0]["incident_id"]
            .as_str()
            .unwrap()
            .to_string();
        let text = fs::read_to_string(&out).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            vec![
                format!("closed {id} nvidia_xid 79 0000:03:00.0 gpu-node-e2e"),
                format!("opened {id} nvidia_xid 79 0000:03:00.0 gpu-node-e2e"),
            ]
        );
    }

    #[test]
    fn a_hook_that_never_ends_does_not_slow_the_engine() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            on_incident: vec!["/bin/sleep".to_string(), "60".to_string()],
            on_incident_timeout_seconds: 120,
            ..Config::default()
        };
        let exports = Exports::new(&cfg, Quarantine::new(), "h").unwrap();
        let shared = test_shared();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        let mut engine = test_engine(&dir.path().join("state"));
        let started = Instant::now();
        pump.handle(&mut engine, xid79_envelope(7));
        for _ in 0..5 {
            pump.tick(&mut engine, &RealClock);
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(incident_files(&dir.path().join("state")).len(), 1);
        let state = engine.pmsg_state(RealClock.now());
        exports.finish(&engine, &state, Duration::from_millis(50));
    }

    #[test]
    fn every_tick_rewrites_the_metrics_file_and_shutdown_leaves_the_final_state() {
        let dir = TempDir::new().unwrap();
        let prom = dir.path().join("gpu_blackbox.prom");
        let quarantine = Quarantine::new();
        let cfg = Config {
            metrics_textfile: Some(prom.clone()),
            ..Config::default()
        };
        let exports = Exports::new(&cfg, quarantine.clone(), "h").unwrap();
        let shared = test_shared();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        let mut engine = test_engine_with(&dir.path().join("state"), quarantine);
        pump.tick(&mut engine, &RealClock);
        wait_until("the first metrics file", || {
            read_or_empty(&prom).contains("gpu_blackbox_incident_open 0\n")
        });
        assert!(read_or_empty(&prom).contains(
            "gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"79\",class=\"hardware\"} 0\n"
        ));
        pump.handle(&mut engine, xid79_envelope(7));
        pump.tick(&mut engine, &RealClock);
        wait_until("the incident in the metrics file", || {
            read_or_empty(&prom).contains("gpu_blackbox_incident_open 1\n")
        });
        let text = read_or_empty(&prom);
        assert!(
            text.contains(
                "gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"79\",class=\"hardware\"} 1\n"
            ),
            "{text}"
        );
        assert!(text.contains("gpu_blackbox_quarantined_gpus 1\n"), "{text}");
        assert!(
            text.contains("gpu_blackbox_last_incident_timestamp_seconds{class=\"hardware\"} "),
            "{text}"
        );
        pump.shutdown(&mut engine, RealClock.now());
        let text = read_or_empty(&prom);
        assert!(text.contains("gpu_blackbox_incident_open 0\n"), "{text}");
        assert!(text.contains("gpu_blackbox_incidents_total{"), "{text}");
    }

    #[test]
    fn a_metrics_path_that_cannot_be_written_never_stops_the_engine() {
        let dir = TempDir::new().unwrap();
        let cfg = Config {
            metrics_textfile: Some(dir.path().join("absent").join("m.prom")),
            ..Config::default()
        };
        let exports = Exports::new(&cfg, Quarantine::new(), "h").unwrap();
        let shared = test_shared();
        let pump = Pump {
            publisher: Publisher {
                shared: &shared,
                cfg: &cfg,
            },
            exports: &exports,
        };
        let state = dir.path().join("state");
        let mut engine = test_engine(&state);
        pump.handle(&mut engine, xid79_envelope(7));
        for _ in 0..3 {
            pump.tick(&mut engine, &RealClock);
        }
        pump.shutdown(&mut engine, RealClock.now());
        assert_eq!(incident_files(&state).len(), 1);
    }

    #[test]
    fn run_writes_the_metrics_file_at_start_and_at_stop() {
        let dir = TempDir::new().unwrap();
        let prom = dir.path().join("out.prom");
        let config = dir.path().join("c.toml");
        fs::write(
            &config,
            format!(
                "nvml_lib = '/nonexistent.so'\nmetrics_textfile = '{}'\n",
                prom.display()
            ),
        )
        .unwrap();
        let mut o = opts(basic_root(), dir.path().join("state"), dir.path());
        o.config = Some(config);
        run(o, Arc::new(AtomicBool::new(true))).unwrap();
        let text = fs::read_to_string(&prom).unwrap();
        assert!(text.contains("gpu_blackbox_incident_open 0\n"), "{text}");
        assert!(
            text.contains(&format!(
                "gpu_blackbox_build_info{{version=\"{}\"}} 1\n",
                crate::VERSION
            )),
            "{text}"
        );
        let mode = fs::metadata(&prom).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn an_invalid_hook_config_stops_the_daemon_before_it_starts() {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("c.toml");
        fs::write(&config, "on_incident = [\"\"]\n").unwrap();
        let mut o = opts(basic_root(), dir.path().join("state"), dir.path());
        o.config = Some(config);
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Config(_)), "{err}");
        assert!(!dir.path().join("state").exists());
    }
}
