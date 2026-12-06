use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::actors::{ActorCtx, ActorKind, Heartbeat, spawn_actor};
use crate::classify::policy::QuarantineScope;
use crate::clock::{Clock, Stamp};
use crate::config::Config;
use crate::event::{Envelope, Event, StallRecord};
use crate::quarantine::{InFlight, QEntry, Quarantine, Target};

const CHECK_EVERY_MS: u64 = 1000;
const STOP_POLL_MS: u64 = 100;
const NVML_OPEN_GRACE_MS: u64 = 120_000;
const JOIN_POLL_MS: u64 = 10;
pub const STOP_JOIN_MS: u64 = 1500;

#[derive(Clone, Debug, PartialEq)]
pub enum SupervisorAction {
    Stalled(StallRecord, ActorKind),
    GiveUp(StallRecord, ActorKind),
}

struct Watched {
    kind: ActorKind,
    heartbeat: Heartbeat,
    inflight: InFlight,
}

pub struct Supervisor {
    threshold_ms: u64,
    max_leaked: usize,
    leaked: usize,
    quarantine: Quarantine,
    clock: Arc<dyn Clock>,
    actors: Vec<Watched>,
}

impl Supervisor {
    pub fn new(cfg: &Config, quarantine: Quarantine, clock: Arc<dyn Clock>) -> Self {
        Supervisor {
            threshold_ms: cfg
                .stall_factor
                .saturating_mul(cfg.period_ms)
                .max(cfg.stall_min_ms),
            max_leaked: cfg.max_leaked_threads,
            leaked: 0,
            quarantine,
            clock,
            actors: Vec::new(),
        }
    }

    pub fn register(&mut self, kind: ActorKind, hb: Heartbeat, inflight: InFlight) {
        if kind == ActorKind::Nvml {
            hb.begin_grace();
        }
        hb.beat(self.clock.now().mono_us / 1000);
        self.actors.push(Watched {
            kind,
            heartbeat: hb,
            inflight,
        });
    }

    pub fn leaked(&self) -> usize {
        self.leaked
    }

    pub fn check(&mut self) -> Vec<SupervisorAction> {
        let now = self.clock.now();
        let now_ms = now.mono_us / 1000;
        let mut actions = Vec::new();
        for w in std::mem::take(&mut self.actors) {
            let last = w.heartbeat.last();
            if w.heartbeat.is_closed() {
                continue;
            }
            let threshold = if w.heartbeat.in_grace() {
                self.threshold_ms.max(NVML_OPEN_GRACE_MS)
            } else {
                self.threshold_ms
            };
            if now_ms.saturating_sub(last) <= threshold {
                self.actors.push(w);
                continue;
            }
            if !w.heartbeat.close_if_unchanged(last) {
                if !w.heartbeat.is_closed() {
                    self.actors.push(w);
                }
                continue;
            }
            actions.push(self.stalled(w, now));
        }
        actions
    }

    fn stalled(&mut self, w: Watched, now: Stamp) -> SupervisorAction {
        let replaced = self.leaked < self.max_leaked;
        let record = record_stall(&self.quarantine, w.kind.name(), &w.inflight, now, replaced);
        if replaced {
            self.leaked += 1;
            SupervisorAction::Stalled(record, w.kind)
        } else {
            SupervisorAction::GiveUp(record, w.kind)
        }
    }
}

pub fn record_stall(
    quarantine: &Quarantine,
    actor: &str,
    inflight: &InFlight,
    since: Stamp,
    replaced: bool,
) -> StallRecord {
    let target = inflight.get();
    if let Some(t) = &target {
        quarantine.add(t.clone(), stall_entry(since));
    }
    StallRecord {
        actor: actor.to_string(),
        target: target.as_ref().map(Target::to_string),
        since,
        replaced,
    }
}

fn stall_entry(now: Stamp) -> QEntry {
    QEntry {
        reason: "stalled_read".to_string(),
        scope: QuarantineScope::Boot,
        since: now,
        incident: None,
    }
}

fn start(
    sup: &mut Supervisor,
    ctx_factory: &impl Fn(ActorKind, Heartbeat, InFlight) -> ActorCtx,
    kind: ActorKind,
) -> JoinHandle<()> {
    let heartbeat = Heartbeat::default();
    let inflight = InFlight::new();
    sup.register(kind, heartbeat.clone(), inflight.clone());
    spawn_actor(kind, ctx_factory(kind, heartbeat, inflight))
}

fn panic_text(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "non-text panic payload".to_string()
    }
}

pub fn join_bounded(handles: Vec<JoinHandle<()>>, within: Duration) -> usize {
    let deadline = Instant::now() + within;
    let mut pending = handles;
    loop {
        let (done, rest): (Vec<_>, Vec<_>) = pending.into_iter().partition(|h| h.is_finished());
        for handle in done {
            let name = handle.thread().name().unwrap_or("unnamed").to_string();
            if let Err(payload) = handle.join() {
                tracing::error!(thread = %name, panic = %panic_text(&*payload), "thread panicked");
            }
        }
        pending = rest;
        if pending.is_empty() || Instant::now() >= deadline {
            return pending.len();
        }
        thread::sleep(Duration::from_millis(JOIN_POLL_MS));
    }
}

fn sleep_unless_stopped(stop: &AtomicBool, ms: u64) -> bool {
    let mut left = ms;
    while left > 0 {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let slice = left.min(STOP_POLL_MS);
        thread::sleep(Duration::from_millis(slice));
        left -= slice;
    }
    !stop.load(Ordering::Relaxed)
}

pub fn run_supervised(
    ctx_factory: impl Fn(ActorKind, Heartbeat, InFlight) -> ActorCtx,
    kinds: &[ActorKind],
    mut sup: Supervisor,
    tx: Sender<Envelope>,
    stop: Arc<AtomicBool>,
) {
    let mut live: BTreeMap<ActorKind, JoinHandle<()>> = BTreeMap::new();
    for &kind in kinds {
        let handle = start(&mut sup, &ctx_factory, kind);
        live.insert(kind, handle);
    }
    while sleep_unless_stopped(&stop, CHECK_EVERY_MS) {
        for action in sup.check() {
            let (record, kind, respawn) = match action {
                SupervisorAction::Stalled(record, kind) => (record, kind, true),
                SupervisorAction::GiveUp(record, kind) => (record, kind, false),
            };
            live.remove(&kind);
            let sent = tx.send(Envelope {
                at: record.since,
                event: Event::Stall(record),
            });
            if sent.is_err() {
                return;
            }
            if respawn {
                let handle = start(&mut sup, &ctx_factory, kind);
                live.insert(kind, handle);
            }
        }
    }
    join_bounded(
        live.into_values().collect(),
        Duration::from_millis(STOP_JOIN_MS),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::Bdf;
    use crate::clock::FakeClock;

    fn setup(cfg: Config) -> (Arc<FakeClock>, Quarantine, Supervisor) {
        let clock = Arc::new(FakeClock::new(Stamp {
            mono_us: 1_000_000,
            wall_ms: 1_765_180_800_000,
        }));
        let q = Quarantine::new();
        let sup = Supervisor::new(&cfg, q.clone(), clock.clone());
        (clock, q, sup)
    }

    fn period_5s(cap: usize) -> Config {
        Config {
            period_ms: 5000,
            max_leaked_threads: cap,
            ..Config::default()
        }
    }

    #[test]
    fn fresh_heartbeat_no_action() {
        let (clock, q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::ProcScan, hb.clone(), InFlight::new());
        clock.advance_ms(10_000);
        assert!(sup.check().is_empty());
        hb.beat(clock.now().mono_us / 1000);
        clock.advance_ms(15_000);
        assert!(sup.check().is_empty());
        assert!(q.snapshot().is_empty());
        assert_eq!(sup.leaked(), 0);
        assert!(!hb.is_closed());
    }

    #[test]
    fn stale_heartbeat_quarantines_inflight() {
        let (clock, q, mut sup) = setup(period_5s(4));
        let bdf = Bdf::parse("0000:03:00.0").unwrap();
        let inflight = InFlight::new();
        inflight.set(Target::Gpu(bdf.clone()));
        let hb = Heartbeat::default();
        sup.register(ActorKind::ProcScan, hb.clone(), inflight);
        clock.advance_ms(16_000);
        let now = clock.now();
        let actions = sup.check();
        assert_eq!(
            actions,
            vec![SupervisorAction::Stalled(
                StallRecord {
                    actor: "proc-scan".into(),
                    target: Some("gpu:0000:03:00.0".into()),
                    since: now,
                    replaced: true,
                },
                ActorKind::ProcScan,
            )]
        );
        assert_eq!(
            q.snapshot(),
            vec![(
                Target::Gpu(bdf),
                QEntry {
                    reason: "stalled_read".into(),
                    scope: QuarantineScope::Boot,
                    since: now,
                    incident: None,
                },
            )]
        );
        assert!(hb.is_closed());
        assert_eq!(sup.leaked(), 1);
        clock.advance_ms(16_000);
        assert!(sup.check().is_empty());
    }

    #[test]
    fn stall_without_inflight_still_reported() {
        let (clock, q, mut sup) = setup(period_5s(4));
        sup.register(ActorKind::Ras, Heartbeat::default(), InFlight::new());
        clock.advance_ms(16_000);
        let actions = sup.check();
        let [SupervisorAction::Stalled(rec, ActorKind::Ras)] = actions.as_slice() else {
            panic!("{actions:?}");
        };
        assert_eq!(rec.actor, "ras");
        assert_eq!(rec.target, None);
        assert!(rec.replaced);
        assert!(q.snapshot().is_empty());
    }

    #[test]
    fn gives_up_after_cap() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let mut actions = Vec::new();
        for _ in 0..5 {
            sup.register(ActorKind::Devcd, Heartbeat::default(), InFlight::new());
            clock.advance_ms(16_000);
            actions.extend(sup.check());
        }
        assert_eq!(actions.len(), 5);
        for a in &actions[..4] {
            assert!(
                matches!(a, SupervisorAction::Stalled(r, ActorKind::Devcd) if r.replaced),
                "{a:?}"
            );
        }
        assert!(
            matches!(&actions[4], SupervisorAction::GiveUp(r, ActorKind::Devcd) if !r.replaced && r.actor == "devcd"),
            "{:?}",
            actions[4]
        );
        assert_eq!(sup.leaked(), 4);
        clock.advance_ms(16_000);
        assert!(sup.check().is_empty());
    }

    #[test]
    fn give_up_still_quarantines_target() {
        let (clock, q, mut sup) = setup(period_5s(0));
        let inflight = InFlight::new();
        let target = Target::Pid { pid: 7, start: 9 };
        inflight.set(target.clone());
        sup.register(ActorKind::ProcScan, Heartbeat::default(), inflight);
        clock.advance_ms(16_000);
        let actions = sup.check();
        assert!(matches!(
            actions.as_slice(),
            [SupervisorAction::GiveUp(r, ActorKind::ProcScan)] if r.target.as_deref() == Some("pid:7:9")
        ));
        assert!(q.contains(&target));
    }

    #[test]
    fn stall_min_applies_to_short_period() {
        let cfg = Config {
            period_ms: 500,
            stall_min_ms: 1500,
            ..Config::default()
        };
        let (clock, _q, mut sup) = setup(cfg);
        sup.register(ActorKind::Kmsg, Heartbeat::default(), InFlight::new());
        clock.advance_ms(1500);
        assert!(sup.check().is_empty());
        clock.advance_ms(1);
        assert_eq!(sup.check().len(), 1);
    }

    #[test]
    fn closed_heartbeat_is_never_stalled() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Pmsg, hb.clone(), InFlight::new());
        hb.close();
        clock.advance_ms(60_000);
        assert!(sup.check().is_empty());
        assert_eq!(sup.leaked(), 0);
    }

    #[test]
    fn nvml_actor_in_open_grace_is_not_stalled_before_120s() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
        assert!(hb.in_grace());
        clock.advance_ms(119_000);
        assert!(sup.check().is_empty());
        assert!(!hb.is_closed());
        clock.advance_ms(2_000);
        let actions = sup.check();
        assert_eq!(actions.len(), 1);
        assert!(hb.is_closed());
    }

    #[test]
    fn nvml_grace_never_shortens_a_longer_threshold() {
        let cfg = Config {
            stall_min_ms: 200_000,
            ..period_5s(4)
        };
        let (clock, _q, mut sup) = setup(cfg);
        sup.register(ActorKind::Nvml, Heartbeat::default(), InFlight::new());
        clock.advance_ms(199_000);
        assert!(sup.check().is_empty());
        clock.advance_ms(2_000);
        assert_eq!(sup.check().len(), 1);
    }

    #[test]
    fn nvml_after_open_uses_normal_threshold() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
        clock.advance_ms(60_000);
        assert!(sup.check().is_empty());
        hb.beat(clock.now().mono_us / 1000);
        hb.end_grace();
        assert!(!hb.in_grace());
        clock.advance_ms(14_000);
        assert!(sup.check().is_empty());
        clock.advance_ms(2_000);
        assert_eq!(sup.check().len(), 1);
    }

    #[test]
    fn other_actors_get_no_open_grace() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Kmsg, hb.clone(), InFlight::new());
        assert!(!hb.in_grace());
        clock.advance_ms(16_000);
        assert_eq!(sup.check().len(), 1);
    }

    #[test]
    fn heartbeat_uses_monotonic_time_only() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::ProcScan, hb.clone(), InFlight::new());
        assert_eq!(hb.last(), clock.now().mono_us / 1000);
    }

    #[test]
    fn join_bounded_joins_finished_and_abandons_stuck_threads() {
        let release = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let finished = {
            let done = done.clone();
            thread::spawn(move || done.store(true, Ordering::Relaxed))
        };
        let stuck = {
            let release = release.clone();
            thread::spawn(move || {
                while !release.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(5));
                }
            })
        };
        let started = Instant::now();
        let abandoned = join_bounded(vec![finished, stuck], Duration::from_millis(150));
        assert_eq!(abandoned, 1);
        assert!(done.load(Ordering::Relaxed));
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(started.elapsed() < Duration::from_secs(2));
        release.store(true, Ordering::Relaxed);
    }

    #[test]
    fn join_bounded_logs_the_panic_of_a_finished_thread() {
        let victim = thread::Builder::new()
            .name("gbb-test-victim".to_string())
            .spawn(|| panic!("boom in worker"))
            .unwrap();
        let (abandoned, log) =
            crate::testlog::capture(|| join_bounded(vec![victim], Duration::from_secs(5)));
        assert_eq!(abandoned, 0);
        assert!(log.contains("gbb-test-victim"), "{log}");
        assert!(log.contains("boom in worker"), "{log}");
    }

    #[test]
    fn join_bounded_logs_a_formatted_panic_message() {
        let victim = thread::spawn(|| panic!("code {}", 79));
        let (_, log) =
            crate::testlog::capture(|| join_bounded(vec![victim], Duration::from_secs(5)));
        assert!(log.contains("code 79"), "{log}");
    }

    #[test]
    fn join_bounded_stays_quiet_for_clean_exits() {
        let quick = thread::spawn(|| {});
        let (_, log) =
            crate::testlog::capture(|| join_bounded(vec![quick], Duration::from_secs(5)));
        assert!(log.is_empty(), "{log}");
    }

    #[test]
    fn record_stall_quarantines_the_inflight_target_and_names_it() {
        let q = Quarantine::new();
        let inflight = InFlight::new();
        let target = Target::Gpu(Bdf::parse("0000:03:00.0").unwrap());
        inflight.set(target.clone());
        let since = Stamp {
            mono_us: 5,
            wall_ms: 6,
        };
        let record = record_stall(&q, "startup-nvidia", &inflight, since, false);
        assert_eq!(
            record,
            StallRecord {
                actor: "startup-nvidia".into(),
                target: Some("gpu:0000:03:00.0".into()),
                since,
                replaced: false,
            }
        );
        assert!(q.contains(&target));
        let idle = record_stall(&q, "x", &InFlight::new(), since, true);
        assert_eq!(idle.target, None);
        assert_eq!(q.snapshot().len(), 1);
    }

    #[test]
    fn join_bounded_returns_at_once_when_all_finish() {
        let quick = thread::spawn(|| thread::sleep(Duration::from_millis(30)));
        let started = Instant::now();
        assert_eq!(join_bounded(vec![quick], Duration::from_secs(5)), 0);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(join_bounded(Vec::new(), Duration::from_secs(5)), 0);
    }
}
