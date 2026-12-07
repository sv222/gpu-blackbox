use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use crate::actors::SharedTables;
use crate::actors::supervisor::join_bounded;
use crate::classify::{Role, classify, policy_for};
use crate::clock::Clock;
use crate::config::Config;
use crate::core::engine::Engine;
use crate::event::{Envelope, Event};
use crate::kmsg::KmsgRecord;
use crate::kmsg::cursor::KmsgCursor;
use crate::scan::devcd::{load_handled_at_startup, save_handled};

pub const CURSOR_SAVE_FAILED: &str = "cursor_save_failed";
pub const LEDGER_SAVE_FAILED: &str = "devcd_handled_save_failed";

#[derive(Default)]
struct DevcdLedger {
    names: BTreeSet<String>,
    version: u64,
}

#[derive(Default)]
pub struct Progress {
    drained: AtomicBool,
    kmsg_sent: AtomicU64,
    kmsg_handled: AtomicU64,
    urgent: AtomicBool,
    startup_cursor: OnceLock<Option<KmsgCursor>>,
    startup_ledger: OnceLock<()>,
    devcd: Mutex<DevcdLedger>,
    persister: OnceLock<Thread>,
}

fn stored(seq: u64) -> u64 {
    seq.saturating_add(1)
}

fn loaded(value: u64) -> Option<u64> {
    value.checked_sub(1)
}

impl Progress {
    pub fn drained(&self) -> bool {
        self.drained.load(Ordering::Acquire)
    }

    pub fn mark_drained(&self) {
        self.drained.store(true, Ordering::Release);
    }

    pub fn note_sent(&self, seq: u64) {
        self.kmsg_sent.fetch_max(stored(seq), Ordering::AcqRel);
    }

    pub fn last_sent(&self) -> Option<u64> {
        loaded(self.kmsg_sent.load(Ordering::Acquire))
    }

    pub fn handled_kmsg(&self, seq: u64, trigger: bool) {
        self.kmsg_handled.fetch_max(stored(seq), Ordering::AcqRel);
        if trigger {
            self.wake();
        }
    }

    pub fn last_handled(&self) -> Option<u64> {
        loaded(self.kmsg_handled.load(Ordering::Acquire))
    }

    fn ledger(&self) -> MutexGuard<'_, DevcdLedger> {
        self.devcd.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn handled_devcd(&self, name: String) {
        {
            let mut ledger = self.ledger();
            if ledger.names.insert(name) {
                ledger.version += 1;
            }
        }
        self.wake();
    }

    pub fn forget_devcd_except(&self, present: &[String]) {
        let mut ledger = self.ledger();
        let before = ledger.names.len();
        ledger.names.retain(|n| present.contains(n));
        if ledger.names.len() != before {
            ledger.version += 1;
        }
    }

    pub fn devcd_names(&self) -> BTreeSet<String> {
        self.ledger().names.clone()
    }

    fn devcd_snapshot(&self) -> (u64, BTreeSet<String>) {
        let ledger = self.ledger();
        (ledger.version, ledger.names.clone())
    }

    fn wake(&self) {
        self.urgent.store(true, Ordering::Release);
        if let Some(t) = self.persister.get() {
            t.unpark();
        }
    }

    fn take_urgent(&self) -> bool {
        self.urgent.swap(false, Ordering::AcqRel)
    }
}

impl SharedTables {
    pub fn startup_cursor(&self) -> Option<KmsgCursor> {
        self.progress
            .startup_cursor
            .get_or_init(|| {
                self.state_dir
                    .as_deref()
                    .and_then(KmsgCursor::load_at_startup)
            })
            .clone()
    }

    pub fn known_devcd(&self) -> BTreeSet<String> {
        self.progress.startup_ledger.get_or_init(|| {
            if let Some(dir) = self.state_dir.as_deref() {
                let names = load_handled_at_startup(dir, &self.boot_id);
                self.progress.ledger().names.extend(names);
            }
        });
        self.progress.devcd_names()
    }
}

pub fn is_trigger(rec: &KmsgRecord, cfg: &Config) -> bool {
    classify(rec).is_some_and(|c| policy_for(&c.kind, &cfg.policy).role == Role::Trigger)
}

#[derive(Clone, Copy)]
pub struct Publisher<'a> {
    pub shared: &'a SharedTables,
    pub cfg: &'a Config,
}

enum Handled {
    Nothing,
    Kmsg { seq: u64, trigger: bool },
    Devcd(String),
}

impl Publisher<'_> {
    pub fn handle(&self, engine: &mut Engine, env: Envelope) {
        let handled = match &env.event {
            Event::Kmsg(rec) => Handled::Kmsg {
                seq: rec.seq,
                trigger: is_trigger(rec, self.cfg),
            },
            Event::Devcd(dump) => Handled::Devcd(dump.name.clone()),
            _ => Handled::Nothing,
        };
        engine.handle(env);
        match handled {
            Handled::Nothing => {}
            Handled::Kmsg { seq, trigger } => self.shared.progress.handled_kmsg(seq, trigger),
            Handled::Devcd(name) => self.shared.progress.handled_devcd(name),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Save {
    Cursor(KmsgCursor),
    Ledger(BTreeSet<String>),
}

pub fn save_to(dir: &Path, boot_id: &str, save: &Save) -> io::Result<()> {
    match save {
        Save::Cursor(cursor) => cursor.save(dir),
        Save::Ledger(names) => save_handled(dir, boot_id, names),
    }
}

pub struct Persister {
    pub shared: Arc<SharedTables>,
    pub tx: Sender<Envelope>,
    pub clock: Arc<dyn Clock>,
    pub every: Duration,
    pub stop: Arc<AtomicBool>,
}

#[derive(Default)]
struct Saved {
    seq: Option<u64>,
    ledger_version: u64,
    cursor_failed: bool,
    ledger_failed: bool,
}

impl Persister {
    pub fn run(&self, store: &mut impl FnMut(&Save) -> io::Result<()>) {
        let mut saved = Saved::default();
        let mut last = Instant::now();
        loop {
            let stopping = self.stop.load(Ordering::Acquire);
            let urgent = self.shared.progress.take_urgent();
            if stopping || urgent || last.elapsed() >= self.every {
                self.persist(store, &mut saved);
                last = Instant::now();
            }
            if stopping {
                return;
            }
            thread::park_timeout(self.every.saturating_sub(last.elapsed()));
        }
    }

    fn persist(&self, store: &mut impl FnMut(&Save) -> io::Result<()>, saved: &mut Saved) {
        let progress = &self.shared.progress;
        if let Some(seq) = progress.last_handled()
            && saved.seq != Some(seq)
        {
            let cursor = KmsgCursor {
                boot_id: self.shared.boot_id.clone(),
                last_seq: seq,
            };
            match store(&Save::Cursor(cursor)) {
                Ok(()) => {
                    saved.seq = Some(seq);
                    saved.cursor_failed = false;
                }
                Err(e) if !saved.cursor_failed => {
                    saved.cursor_failed = true;
                    self.issue(CURSOR_SAVE_FAILED, e);
                }
                Err(_) => {}
            }
        }
        let (version, names) = progress.devcd_snapshot();
        if version != saved.ledger_version {
            match store(&Save::Ledger(names)) {
                Ok(()) => {
                    saved.ledger_version = version;
                    saved.ledger_failed = false;
                }
                Err(e) if !saved.ledger_failed => {
                    saved.ledger_failed = true;
                    self.issue(LEDGER_SAVE_FAILED, e);
                }
                Err(_) => {}
            }
        }
    }

    fn issue(&self, code: &str, e: io::Error) {
        let _ = self.tx.send(Envelope {
            at: self.clock.now(),
            event: Event::KmsgIssue {
                code: code.to_string(),
                detail: e.to_string(),
            },
        });
    }
}

pub struct PersisterHandle {
    thread: JoinHandle<()>,
    stop: Arc<AtomicBool>,
}

impl PersisterHandle {
    pub fn finish(self, within: Duration) -> bool {
        self.stop.store(true, Ordering::Release);
        self.thread.thread().unpark();
        join_bounded(vec![self.thread], within) == 0
    }
}

pub fn spawn_persister(persister: Persister) -> io::Result<PersisterHandle> {
    let shared = persister.shared.clone();
    let stop = persister.stop.clone();
    let thread = thread::Builder::new()
        .name("gbb-persister".to_string())
        .spawn(move || {
            let Some(dir) = persister.shared.state_dir.clone() else {
                persister.run(&mut |_| Ok(()));
                return;
            };
            let boot_id = persister.shared.boot_id.clone();
            persister.run(&mut |save| save_to(&dir, &boot_id, save));
        })?;
    let _ = shared.progress.persister.set(thread.thread().clone());
    Ok(PersisterHandle { thread, stop })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{TEST_BOOT_ID, test_clock};
    use crate::scan::devcd::load_handled;
    use crate::scan::devices::Majors;

    fn shared(state: Option<&Path>) -> Arc<SharedTables> {
        Arc::new(SharedTables::new(
            Majors::default(),
            TEST_BOOT_ID.to_string(),
            state.map(Path::to_path_buf),
        ))
    }

    fn persister(
        shared: &Arc<SharedTables>,
        every: Duration,
    ) -> (Persister, mpsc::Receiver<Envelope>) {
        let (tx, rx) = mpsc::channel();
        let p = Persister {
            shared: shared.clone(),
            tx,
            clock: test_clock(),
            every,
            stop: Arc::new(AtomicBool::new(false)),
        };
        (p, rx)
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn cursor_seq(dir: &Path) -> Option<u64> {
        KmsgCursor::load(dir).map(|c| c.last_seq)
    }

    #[test]
    fn cursor_follows_what_the_engine_handled_never_what_was_only_sent() {
        let state = TempDir::new().unwrap();
        let shared = shared(Some(state.path()));
        let (p, _rx) = persister(&shared, Duration::from_secs(3600));
        let handle = spawn_persister(p).unwrap();
        shared.progress.note_sent(9);
        shared.progress.handled_kmsg(4, true);
        wait_for("trigger cursor", || cursor_seq(state.path()) == Some(4));
        shared.progress.handled_kmsg(5, false);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(cursor_seq(state.path()), Some(4));
        shared.progress.handled_kmsg(6, true);
        wait_for("second trigger cursor", || {
            cursor_seq(state.path()) == Some(6)
        });
        shared.progress.handled_kmsg(7, false);
        assert!(handle.finish(Duration::from_secs(5)));
        let saved = KmsgCursor::load(state.path()).unwrap();
        assert_eq!(saved.boot_id, TEST_BOOT_ID);
        assert_eq!(saved.last_seq, 7);
    }

    #[test]
    fn non_trigger_progress_is_saved_once_per_period() {
        let state = TempDir::new().unwrap();
        let shared = shared(Some(state.path()));
        let (p, _rx) = persister(&shared, Duration::from_millis(100));
        let handle = spawn_persister(p).unwrap();
        shared.progress.handled_kmsg(3, false);
        wait_for("periodic cursor", || cursor_seq(state.path()) == Some(3));
        assert!(handle.finish(Duration::from_secs(5)));
    }

    #[test]
    fn a_handled_devcoredump_is_saved_to_the_ledger_at_once() {
        let state = TempDir::new().unwrap();
        let shared = shared(Some(state.path()));
        let (p, _rx) = persister(&shared, Duration::from_secs(3600));
        let handle = spawn_persister(p).unwrap();
        shared.progress.handled_devcd("devcd1".to_string());
        wait_for("ledger", || {
            load_handled(state.path(), TEST_BOOT_ID) == BTreeSet::from(["devcd1".to_string()])
        });
        shared.progress.forget_devcd_except(&[]);
        assert!(handle.finish(Duration::from_secs(5)));
        assert!(load_handled(state.path(), TEST_BOOT_ID).is_empty());
    }

    #[test]
    fn save_failures_are_reported_once_each() {
        let dir = TempDir::new().unwrap();
        let shared = shared(Some(&dir.path().join("missing")));
        let (p, rx) = persister(&shared, Duration::from_millis(20));
        let handle = spawn_persister(p).unwrap();
        shared.progress.handled_kmsg(1, true);
        shared.progress.handled_devcd("devcd1".to_string());
        thread::sleep(Duration::from_millis(200));
        shared.progress.handled_kmsg(2, true);
        shared.progress.handled_devcd("devcd2".to_string());
        assert!(handle.finish(Duration::from_secs(5)));
        let codes: Vec<String> = rx
            .try_iter()
            .map(|e| match e.event {
                Event::KmsgIssue { code, .. } => code,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(codes.iter().filter(|c| *c == CURSOR_SAVE_FAILED).count(), 1);
        assert_eq!(codes.iter().filter(|c| *c == LEDGER_SAVE_FAILED).count(), 1);
    }

    #[test]
    fn a_stuck_store_never_blocks_publishing() {
        let shared = shared(None);
        let (p, _rx) = persister(&shared, Duration::from_millis(10));
        let stop = p.stop.clone();
        let release = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicBool::new(false));
        let stuck = {
            let release = release.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                p.run(&mut |_| {
                    entered.store(true, Ordering::Release);
                    while !release.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(())
                })
            })
        };
        shared.progress.handled_devcd("devcd1".to_string());
        shared.progress.handled_kmsg(1, true);
        wait_for("store entered", || entered.load(Ordering::Acquire));
        let started = Instant::now();
        for seq in 2..10_000 {
            shared.progress.handled_kmsg(seq, seq % 7 == 0);
            shared.progress.handled_devcd(format!("devcd{seq}"));
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(shared.progress.last_handled(), Some(9_999));
        stop.store(true, Ordering::Release);
        release.store(true, Ordering::Release);
        stuck.join().unwrap();
    }

    #[test]
    fn startup_state_is_loaded_once_and_shared_with_replacements() {
        let state = TempDir::new().unwrap();
        KmsgCursor {
            boot_id: TEST_BOOT_ID.into(),
            last_seq: 11,
        }
        .save(state.path())
        .unwrap();
        save_handled(
            state.path(),
            TEST_BOOT_ID,
            &BTreeSet::from(["devcd3".to_string()]),
        )
        .unwrap();
        let shared = shared(Some(state.path()));
        assert_eq!(shared.startup_cursor().map(|c| c.last_seq), Some(11));
        assert_eq!(shared.known_devcd(), BTreeSet::from(["devcd3".to_string()]));
        std::fs::remove_dir_all(state.path()).unwrap();
        assert_eq!(shared.startup_cursor().map(|c| c.last_seq), Some(11));
        shared.progress.handled_devcd("devcd4".to_string());
        assert_eq!(
            shared.known_devcd(),
            BTreeSet::from(["devcd3".to_string(), "devcd4".to_string()])
        );
    }
}
