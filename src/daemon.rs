use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::actors::supervisor::{Supervisor, join_bounded, run_supervised};
use crate::actors::{ActorCtx, ActorKind, Heartbeat, SharedTables, write_lock};
use crate::bundle::{BundleWriter, Sweep};
use crate::clock::{Clock, RealClock};
use crate::config::{Config, ConfigError};
use crate::core::engine::Engine;
use crate::core::redact::Redactor;
use crate::event::{Envelope, Event};
use crate::fs::{FixtureFs, RealFs, RootFs};
use crate::quarantine::{InFlight, Quarantine};
use crate::scan::devices::{Majors, parse_proc_devices};
use crate::scan::node::{build_environment, read_node};
use crate::scan::nvidia::{NvidiaTable, read_nvidia};

pub const ACCESS_LOG_ENV: &str = "GBB_ACCESS_LOG";

const STARTUP_NVIDIA_WAIT_MS: u64 = 3000;
const STOP_POLL_MS: u64 = 100;
const SUPERVISOR_JOIN_MS: u64 = 2500;
const SHUTDOWN_DRAIN_LIMIT: usize = 10_000;

const ACTORS: [ActorKind; 7] = [
    ActorKind::Kmsg,
    ActorKind::ProcScan,
    ActorKind::NvidiaProc,
    ActorKind::Ras,
    ActorKind::Devcd,
    ActorKind::Nvml,
    ActorKind::Pmsg,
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
    #[error("redaction rules: {0}")]
    Redact(regex::Error),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot start supervisor thread: {0}")]
    Spawn(io::Error),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> DaemonError + '_ {
    move |source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn open_fs(opts: &RunOpts, access_log: Option<&Path>) -> Result<Arc<dyn RootFs>, DaemonError> {
    if !opts.fixture {
        return Ok(Arc::new(RealFs::new(opts.root.clone())));
    }
    match access_log {
        Some(path) => {
            let fs = FixtureFs::with_access_log(opts.root.clone(), path).map_err(io_err(path))?;
            Ok(Arc::new(fs))
        }
        None => Ok(Arc::new(FixtureFs::new(opts.root.clone()))),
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

fn read_majors(fs: &dyn RootFs, cfg: &Config) -> Majors {
    let cap = usize::try_from(cfg.read_cap_bytes).unwrap_or(usize::MAX);
    fs.read_to_string("/proc/devices", cap)
        .map(|text| parse_proc_devices(&text))
        .unwrap_or_default()
}

fn read_startup_nvidia(fs: &Arc<dyn RootFs>) -> Option<NvidiaTable> {
    let (tx, rx) = mpsc::channel();
    let fs = fs.clone();
    thread::Builder::new()
        .name("gbb-startup-nvidia".to_string())
        .spawn(move || {
            let table = read_nvidia(&*fs, &Quarantine::new(), &InFlight::new(), None);
            let _ = tx.send(table);
        })
        .ok()?;
    match rx.recv_timeout(Duration::from_millis(STARTUP_NVIDIA_WAIT_MS)) {
        Ok(table) => table,
        Err(_) => {
            tracing::warn!("NVIDIA GPU table did not load at startup, environment lists no GPUs");
            None
        }
    }
}

fn tick(engine: &mut Engine, clock: &dyn Clock, shared: &SharedTables) {
    let at = clock.now();
    engine.handle(Envelope {
        at,
        event: Event::Tick,
    });
    shared.set_pmsg(engine.pmsg_state(at));
}

fn engine_loop(
    engine: &mut Engine,
    rx: &Receiver<Envelope>,
    clock: &dyn Clock,
    shared: &SharedTables,
    period: Duration,
    stop: &AtomicBool,
) {
    let mut next_tick = Instant::now() + period;
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= next_tick {
            tick(engine, clock, shared);
            next_tick += period;
            let after = Instant::now();
            if next_tick <= after {
                next_tick = after + period;
            }
            continue;
        }
        let wait = (next_tick - now).min(Duration::from_millis(STOP_POLL_MS));
        match rx.recv_timeout(wait) {
            Ok(envelope) => engine.handle(envelope),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => thread::sleep(wait),
        }
    }
}

fn drain_pending(engine: &mut Engine, rx: &Receiver<Envelope>) {
    for _ in 0..SHUTDOWN_DRAIN_LIMIT {
        match rx.try_recv() {
            Ok(envelope) => engine.handle(envelope),
            Err(_) => return,
        }
    }
}

pub fn run(opts: RunOpts, stop: Arc<AtomicBool>) -> Result<(), DaemonError> {
    let cfg = Config::load(opts.config.as_deref())?;
    let access_log = std::env::var_os(ACCESS_LOG_ENV).map(PathBuf::from);
    let fs = open_fs(&opts, access_log.as_deref())?;
    let clock: Arc<dyn Clock> = Arc::new(RealClock);

    let node = read_node(&*fs);
    let writer =
        BundleWriter::new(opts.state_dir.clone(), &cfg).map_err(io_err(&opts.state_dir))?;
    log_startup_sweep(writer.mark_interrupted_on_startup());

    let table = read_startup_nvidia(&fs);
    let environment = build_environment(&*fs, table.as_ref(), &cfg, crate::VERSION);
    let quarantine = Quarantine::new();
    let redactor = Redactor::new(&cfg).map_err(DaemonError::Redact)?;
    let mut engine = Engine::new(
        cfg.clone(),
        node.clone(),
        environment,
        writer,
        quarantine.clone(),
        redactor,
    );

    let shared = Arc::new(SharedTables::new(
        read_majors(&*fs, &cfg),
        node.boot_id.clone(),
        Some(opts.state_dir.clone()),
    ));
    if let Some(table) = &table {
        *write_lock(&shared.nvidia_minors) = table.minors();
    }

    let period = Duration::from_millis(cfg.period_ms);
    let supervisor = Supervisor::new(&cfg, quarantine.clone(), clock.clone());
    let actor_stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Envelope>();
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

    engine_loop(&mut engine, &rx, &*clock, &shared, period, &stop);

    drain_pending(&mut engine, &rx);
    engine.shutdown(clock.now());
    actor_stop.store(true, Ordering::Relaxed);
    let abandoned = join_bounded(
        vec![supervisor_thread],
        Duration::from_millis(SUPERVISOR_JOIN_MS),
    );
    if abandoned > 0 {
        tracing::warn!("supervisor did not stop in time, leaving it behind");
    }
    tracing::info!("gpu-blackbox stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use tempfile::TempDir;

    use super::*;

    fn basic_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenarios/_shared/roots/basic")
    }

    fn opts(root: PathBuf, state: PathBuf) -> RunOpts {
        RunOpts {
            root,
            state_dir: state,
            config: None,
            fixture: true,
        }
    }

    #[test]
    fn missing_explicit_config_is_reported() {
        let state = TempDir::new().unwrap();
        let mut o = opts(basic_root(), state.path().to_path_buf());
        o.config = Some(state.path().join("absent.toml"));
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Config(_)), "{err}");
    }

    #[test]
    fn state_dir_under_a_file_is_reported() {
        let dir = TempDir::new().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "x").unwrap();
        let o = opts(basic_root(), blocker.join("state"));
        let err = run(o, Arc::new(AtomicBool::new(true))).unwrap_err();
        assert!(matches!(err, DaemonError::Io { .. }), "{err}");
        assert!(err.to_string().contains("blocker"), "{err}");
    }

    #[test]
    fn bad_redaction_regex_is_reported() {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("c.toml");
        fs::write(&config, "redact_extra = [\"(\"]\n").unwrap();
        let mut o = opts(basic_root(), dir.path().join("state"));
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
        let mut o = opts(basic_root(), state.clone());
        o.config = Some(config);
        let started = Instant::now();
        run(o, Arc::new(AtomicBool::new(true))).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(state.join("incidents").is_dir());
    }

    #[test]
    fn access_log_path_that_cannot_be_created_is_reported() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("missing-dir/access.log");
        let o = opts(basic_root(), dir.path().join("state"));
        assert!(matches!(
            open_fs(&o, Some(&log)),
            Err(DaemonError::Io { .. })
        ));
        assert!(open_fs(&o, None).is_ok());
    }
}
