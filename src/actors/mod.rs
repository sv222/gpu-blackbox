pub mod kmsg;
pub mod nvml;
pub mod periodic;
pub mod persist;
pub mod pmsg;
pub mod supervisor;
pub mod telemetry;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::actors::persist::Progress;
use crate::actors::supervisor::panic_text;
use crate::classify::Bdf;
use crate::clock::Clock;
use crate::config::Config;
use crate::core::engine::{PmsgState, boot8_of};
use crate::event::{Envelope, Event};
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine};
use crate::scan::devices::Majors;

const CLOSED: u64 = u64::MAX;
const SLICE_MS: u64 = 200;
pub const ACTOR_PANICKED: &str = "actor_panicked";

#[derive(Clone, Default, Debug)]
pub struct Heartbeat {
    last: Arc<AtomicU64>,
    grace: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
}

impl Heartbeat {
    pub fn beat(&self, mono_ms: u64) {
        self.last
            .fetch_max(mono_ms.min(CLOSED - 1), Ordering::Relaxed);
    }

    pub fn last(&self) -> u64 {
        self.last.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.last.store(CLOSED, Ordering::Release);
    }

    pub fn mark_panicked(&self) {
        self.panicked.store(true, Ordering::Release);
    }

    pub fn panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.last() == CLOSED
    }

    pub fn begin_grace(&self) {
        self.grace.store(true, Ordering::Relaxed);
    }

    pub fn end_grace(&self) {
        self.grace.store(false, Ordering::Relaxed);
    }

    pub fn in_grace(&self) -> bool {
        self.grace.load(Ordering::Relaxed)
    }

    pub fn close_if_unchanged(&self, expected: u64) -> bool {
        expected != CLOSED
            && self
                .last
                .compare_exchange(expected, CLOSED, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActorKind {
    Kmsg,
    ProcScan,
    NvidiaProc,
    Ras,
    Devcd,
    Nvml,
    Pmsg,
    Telemetry,
}

impl ActorKind {
    pub fn name(&self) -> &'static str {
        match self {
            ActorKind::Kmsg => "kmsg",
            ActorKind::ProcScan => "proc-scan",
            ActorKind::NvidiaProc => "nvidia-proc",
            ActorKind::Ras => "ras",
            ActorKind::Devcd => "devcd",
            ActorKind::Nvml => "nvml",
            ActorKind::Pmsg => "pmsg",
            ActorKind::Telemetry => "telemetry",
        }
    }
}

pub struct SharedTables {
    pub nvidia_minors: RwLock<BTreeMap<u32, Bdf>>,
    pub majors: RwLock<Majors>,
    pub pmsg: Mutex<PmsgState>,
    pub boot_id: String,
    pub state_dir: Option<PathBuf>,
    pub progress: Progress,
}

impl SharedTables {
    pub fn new(majors: Majors, boot_id: String, state_dir: Option<PathBuf>) -> Self {
        let pmsg = PmsgState {
            boot8: boot8_of(&boot_id),
            seq: 0,
            unix_s: 0,
            gpus: Vec::new(),
            open_incident: String::new(),
            warnings: 0,
        };
        SharedTables {
            nvidia_minors: RwLock::new(BTreeMap::new()),
            majors: RwLock::new(majors),
            pmsg: Mutex::new(pmsg),
            boot_id,
            state_dir,
            progress: Progress::default(),
        }
    }

    pub fn set_pmsg(&self, state: PmsgState) {
        *self.pmsg.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    pub fn pmsg_snapshot(&self) -> PmsgState {
        self.pmsg
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(crate) fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
pub struct ActorCtx {
    pub fs: Arc<dyn RootFs>,
    pub clock: Arc<dyn Clock>,
    pub cfg: Arc<Config>,
    pub quarantine: Quarantine,
    pub inflight: InFlight,
    pub heartbeat: Heartbeat,
    pub tx: mpsc::Sender<Envelope>,
    pub stop: Arc<AtomicBool>,
    pub shared: Arc<SharedTables>,
}

impl ActorCtx {
    pub fn now_ms(&self) -> u64 {
        self.clock.now().mono_us / 1000
    }

    pub fn beat(&self) {
        self.heartbeat.beat(self.now_ms());
    }

    pub fn should_exit(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || self.heartbeat.is_closed()
    }

    pub fn send(&self, event: Event) -> bool {
        if self.heartbeat.is_closed() {
            return false;
        }
        self.tx
            .send(Envelope {
                at: self.clock.now(),
                event,
            })
            .is_ok()
    }

    pub fn pause(&self, ms: u64) {
        let mut left = ms;
        while left > 0 && !self.should_exit() {
            let slice = left.min(SLICE_MS);
            thread::sleep(Duration::from_millis(slice));
            left -= slice;
            self.beat();
        }
    }
}

static GENERATIONS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn run_body(kind: ActorKind, ctx: &ActorCtx) {
    match kind {
        ActorKind::Kmsg => kmsg::run_kmsg(ctx),
        ActorKind::ProcScan => periodic::run_proc_scan(ctx),
        ActorKind::NvidiaProc => periodic::run_nvidia_proc(ctx),
        ActorKind::Ras => periodic::run_ras(ctx),
        ActorKind::Devcd => periodic::run_devcd(ctx),
        ActorKind::Nvml => nvml::run_nvml(ctx),
        ActorKind::Pmsg => pmsg::run_pmsg(ctx),
        ActorKind::Telemetry => telemetry::run_telemetry(ctx),
    }
}

pub fn spawn_actor(kind: ActorKind, ctx: ActorCtx) -> JoinHandle<()> {
    let generation = GENERATIONS[kind as usize].fetch_add(1, Ordering::Relaxed);
    thread::Builder::new()
        .name(format!("gbb-{}-{generation}", kind.name()))
        .spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(|| run_body(kind, &ctx)));
            if let Err(payload) = outcome {
                ctx.send(Event::KmsgIssue {
                    code: ACTOR_PANICKED.to_string(),
                    detail: format!("actor={} panic={}", kind.name(), panic_text(&*payload)),
                });
                ctx.heartbeat.mark_panicked();
            }
            ctx.heartbeat.close();
        })
        .expect("actor thread spawns")
}

#[cfg(test)]
pub(crate) const TEST_BOOT_ID: &str = "6f1c2a9e-0000-4000-8000-000000000001";

#[cfg(test)]
pub(crate) fn test_clock() -> Arc<crate::clock::FakeClock> {
    Arc::new(crate::clock::FakeClock::new(crate::clock::Stamp {
        mono_us: 1_000_000,
        wall_ms: 1_765_180_800_000,
    }))
}

#[cfg(test)]
pub(crate) fn test_ctx(
    fs: Arc<dyn RootFs>,
    clock: Arc<crate::clock::FakeClock>,
    cfg: Config,
    state_dir: Option<PathBuf>,
) -> (ActorCtx, mpsc::Receiver<Envelope>) {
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
            TEST_BOOT_ID.to_string(),
            state_dir,
        )),
    };
    (ctx, rx)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use tempfile::TempDir;

    use super::*;
    use crate::fs::FixtureFs;

    fn wait_for(cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    fn generation(handle: &JoinHandle<()>, prefix: &str) -> u64 {
        handle
            .thread()
            .name()
            .unwrap()
            .strip_prefix(prefix)
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn shared_handles_are_thread_safe() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<Arc<dyn RootFs>>();
        send_sync::<Arc<dyn Clock>>();
        send_sync::<ActorCtx>();
        send_sync::<SharedTables>();
    }

    #[test]
    fn close_if_unchanged_fails_after_a_new_beat() {
        let hb = Heartbeat::default();
        hb.beat(100);
        hb.beat(150);
        assert!(!hb.close_if_unchanged(100));
        assert!(!hb.is_closed());
        assert!(hb.close_if_unchanged(150));
        assert!(hb.is_closed());
        assert!(!hb.close_if_unchanged(150));
    }

    #[test]
    fn heartbeat_only_moves_forward_until_closed() {
        let hb = Heartbeat::default();
        assert_eq!(hb.last(), 0);
        hb.beat(50);
        hb.clone().beat(40);
        assert_eq!(hb.last(), 50);
        hb.beat(u64::MAX);
        assert!(!hb.is_closed());
        hb.close();
        hb.beat(60);
        assert!(hb.is_closed());
    }

    #[test]
    fn actor_names() {
        let kinds = [
            ActorKind::Kmsg,
            ActorKind::ProcScan,
            ActorKind::NvidiaProc,
            ActorKind::Ras,
            ActorKind::Devcd,
            ActorKind::Nvml,
            ActorKind::Pmsg,
        ];
        assert_eq!(
            kinds.map(|k| k.name()),
            [
                "kmsg",
                "proc-scan",
                "nvidia-proc",
                "ras",
                "devcd",
                "nvml",
                "pmsg"
            ]
        );
    }

    #[test]
    fn pmsg_actors_beat_until_stopped_with_named_generations() {
        let dir = TempDir::new().unwrap();
        crate::scan::testfs::put(dir.path(), "dev/pmsg0.rdev", "249:0\n");
        let clock = test_clock();
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let (ctx, _rx) = test_ctx(fs, clock.clone(), Config::default(), None);
        clock.advance_ms(700);
        let now_ms = clock.now().mono_us / 1000;
        let mut second = ctx.clone();
        second.heartbeat = Heartbeat::default();
        let first_hb = ctx.heartbeat.clone();
        let second_hb = second.heartbeat.clone();
        let stop = ctx.stop.clone();
        let a = spawn_actor(ActorKind::Pmsg, ctx);
        let b = spawn_actor(ActorKind::Pmsg, second);
        assert_eq!(generation(&b, "gbb-pmsg-"), generation(&a, "gbb-pmsg-") + 1);
        assert!(wait_for(
            || first_hb.last() == now_ms && second_hb.last() == now_ms
        ));
        assert!(!first_hb.is_closed());
        stop.store(true, Ordering::Relaxed);
        a.join().unwrap();
        b.join().unwrap();
        assert!(first_hb.is_closed());
        assert!(second_hb.is_closed());
    }

    #[test]
    fn nvml_actor_exits_when_heartbeat_closed() {
        let dir = TempDir::new().unwrap();
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let cfg = Config {
            nvml_lib: Some(PathBuf::from("/nonexistent/libnvidia-ml.so.1")),
            ..Config::default()
        };
        let (ctx, _rx) = test_ctx(fs, test_clock(), cfg, None);
        let hb = ctx.heartbeat.clone();
        let handle = spawn_actor(ActorKind::Nvml, ctx);
        assert!(handle.thread().name().unwrap().starts_with("gbb-nvml-"));
        hb.close();
        handle.join().unwrap();
    }

    struct PanicFs;

    impl RootFs for PanicFs {
        fn read_to_string(&self, _: &str, _: usize) -> std::io::Result<String> {
            panic!("injected read_to_string panic")
        }
        fn read_bytes(&self, _: &str, _: usize) -> std::io::Result<Vec<u8>> {
            panic!("injected read_bytes panic")
        }
        fn read_dir(&self, _: &str) -> std::io::Result<Vec<String>> {
            panic!("injected read_dir panic")
        }
        fn read_link(&self, _: &str) -> std::io::Result<String> {
            panic!("injected read_link panic")
        }
        fn stat_rdev(&self, _: &str) -> std::io::Result<Option<(u32, u32)>> {
            panic!("injected stat_rdev panic")
        }
        fn stat_file_id(&self, _: &str) -> std::io::Result<(u64, u64)> {
            panic!("injected stat_file_id panic")
        }
        fn exists(&self, _: &str) -> bool {
            panic!("injected exists panic")
        }
        fn is_char_device(&self, _: &str) -> bool {
            panic!("injected is_char_device panic")
        }
        fn open_read(&self, _: &str) -> std::io::Result<std::fs::File> {
            panic!("injected open_read panic")
        }
        fn open_rw(&self, _: &str) -> std::io::Result<std::fs::File> {
            panic!("injected open_rw panic")
        }
        fn open_append(&self, _: &str) -> std::io::Result<std::fs::File> {
            panic!("injected open_append panic")
        }
        fn open_write_existing(&self, _: &str) -> std::io::Result<std::fs::File> {
            panic!("injected open_write_existing panic")
        }
    }

    #[test]
    fn a_panicking_actor_closes_its_heartbeat_and_reports_the_panic() {
        let (ctx, rx) = test_ctx(Arc::new(PanicFs), test_clock(), Config::default(), None);
        let hb = ctx.heartbeat.clone();
        let handle = spawn_actor(ActorKind::Kmsg, ctx);
        assert!(handle.join().is_ok());
        assert!(hb.is_closed());
        let got: Vec<Event> = rx.try_iter().map(|e| e.event).collect();
        assert!(
            matches!(got.as_slice(), [Event::KmsgIssue { code, detail }] if code == "actor_panicked" && detail.contains("actor=kmsg") && detail.contains("injected")),
            "{got:?}"
        );
    }

    #[test]
    fn a_kind_that_keeps_panicking_is_restarted_then_left_down() {
        use crate::actors::supervisor::{
            ACTOR_DOWN_AFTER_PANICS, MAX_PANIC_RESTARTS, Supervisor, run_supervised,
        };
        let clock = test_clock();
        let (template, rx) = test_ctx(
            Arc::new(PanicFs),
            clock.clone(),
            Config {
                max_leaked_threads: 0,
                ..Config::default()
            },
            None,
        );
        let sup = Supervisor::new(&template.cfg, template.quarantine.clone(), clock);
        let stop = template.stop.clone();
        let tx = template.tx.clone();
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let factory =
                    move |_kind: ActorKind, heartbeat: Heartbeat, inflight: InFlight| ActorCtx {
                        heartbeat,
                        inflight,
                        ..template.clone()
                    };
                run_supervised(factory, &[ActorKind::Kmsg], sup, tx, stop)
            })
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut codes = Vec::new();
        while !codes.iter().any(|c| c == ACTOR_DOWN_AFTER_PANICS) {
            assert!(Instant::now() < deadline, "{codes:?}");
            if let Ok(env) = rx.recv_timeout(Duration::from_millis(100)) {
                match env.event {
                    Event::KmsgIssue { code, .. } => codes.push(code),
                    other => panic!("{other:?}"),
                }
            }
        }
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        let panics = codes.iter().filter(|c| *c == ACTOR_PANICKED).count();
        assert_eq!(panics as u32, MAX_PANIC_RESTARTS + 1, "{codes:?}");
    }

    #[test]
    fn spawned_kmsg_actor_closes_heartbeat_at_eof() {
        let dir = TempDir::new().unwrap();
        crate::scan::testfs::put(dir.path(), "dev/kmsg", "6,1,1000,-;hello\n");
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let (ctx, rx) = test_ctx(fs, test_clock(), Config::default(), None);
        let hb = ctx.heartbeat.clone();
        spawn_actor(ActorKind::Kmsg, ctx).join().unwrap();
        assert!(hb.is_closed());
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !matches!(e, Event::SourceState(s) if s.state == "ok"))
            .collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1], Event::KmsgDrainComplete);
    }
}
