pub mod kmsg;
pub mod nvml;
pub mod periodic;
pub mod pmsg;
pub mod supervisor;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::classify::Bdf;
use crate::clock::Clock;
use crate::config::Config;
use crate::core::engine::PmsgState;
use crate::event::{Envelope, Event};
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine};
use crate::scan::devices::Majors;

const CLOSED: u64 = u64::MAX;
const SLICE_MS: u64 = 200;

#[derive(Clone, Default, Debug)]
pub struct Heartbeat {
    last: Arc<AtomicU64>,
    grace: Arc<AtomicBool>,
}

impl Heartbeat {
    pub fn beat(&self, mono_ms: u64) {
        self.last
            .fetch_max(mono_ms.min(CLOSED - 1), Ordering::Relaxed);
    }

    pub fn last(&self) -> u64 {
        self.last.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.last.store(CLOSED, Ordering::Relaxed);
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
        }
    }
}

pub struct SharedTables {
    pub nvidia_minors: RwLock<BTreeMap<u32, Bdf>>,
    pub majors: RwLock<Majors>,
    pub pmsg: Mutex<PmsgState>,
    pub boot_id: String,
    pub state_dir: Option<PathBuf>,
}

impl SharedTables {
    pub fn new(majors: Majors, boot_id: String, state_dir: Option<PathBuf>) -> Self {
        let pmsg = PmsgState {
            boot8: boot_id.chars().take(8).collect(),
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

static GENERATIONS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

pub fn spawn_actor(kind: ActorKind, ctx: ActorCtx) -> JoinHandle<()> {
    let generation = GENERATIONS[kind as usize].fetch_add(1, Ordering::Relaxed);
    thread::Builder::new()
        .name(format!("gbb-{}-{generation}", kind.name()))
        .spawn(move || {
            match kind {
                ActorKind::Kmsg => kmsg::run_kmsg(&ctx),
                ActorKind::ProcScan => periodic::run_proc_scan(&ctx),
                ActorKind::NvidiaProc => periodic::run_nvidia_proc(&ctx),
                ActorKind::Ras => periodic::run_ras(&ctx),
                ActorKind::Devcd => periodic::run_devcd(&ctx),
                ActorKind::Nvml => nvml::run_nvml(&ctx),
                ActorKind::Pmsg => pmsg::run_pmsg(&ctx),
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

    #[test]
    fn spawned_kmsg_actor_closes_heartbeat_at_eof() {
        let dir = TempDir::new().unwrap();
        crate::scan::testfs::put(dir.path(), "dev/kmsg", "6,1,1000,-;hello\n");
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let (ctx, rx) = test_ctx(fs, test_clock(), Config::default(), None);
        let hb = ctx.heartbeat.clone();
        spawn_actor(ActorKind::Kmsg, ctx).join().unwrap();
        assert!(hb.is_closed());
        let got: Vec<Event> = rx.try_iter().map(|e| e.event).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1], Event::KmsgDrainComplete);
    }
}
