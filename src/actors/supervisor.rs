use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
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
use crate::schema::v1::SourceState;

const CHECK_EVERY_MS: u64 = 1000;
const STOP_POLL_MS: u64 = 100;
const NVML_OPEN_GRACE_MS: u64 = 120_000;
const JOIN_POLL_MS: u64 = 10;
pub const STOP_JOIN_MS: u64 = 1500;
pub const MAX_PANIC_RESTARTS: u32 = 3;
pub const EXIT_BACKOFF_FIRST_MS: u64 = 5_000;
pub const EXIT_BACKOFF_MAX_MS: u64 = 300_000;
pub const EXIT_STABLE_MS: u64 = 600_000;
pub const ACTOR_EXITED_DETAIL: &str = "actor exited without a panic";
pub const NVML_STALLED: &str = "nvml_stalled";
pub const TELEMETRY_STALLED: &str = "telemetry_stalled";
pub const ACTOR_DOWN_AFTER_PANICS: &str = "actor_down_after_panics";

#[derive(Clone, Debug, PartialEq)]
pub enum SupervisorAction {
    Stalled(StallRecord, ActorKind),
    GiveUp(StallRecord, ActorKind),
    Panicked(ActorKind),
    PanickedTooOften(ActorKind),
    Exited(ActorKind, u64),
    Restart(ActorKind),
}

impl SupervisorAction {
    pub fn kind(&self) -> ActorKind {
        match self {
            SupervisorAction::Stalled(_, kind)
            | SupervisorAction::GiveUp(_, kind)
            | SupervisorAction::Panicked(kind)
            | SupervisorAction::PanickedTooOften(kind)
            | SupervisorAction::Exited(kind, _)
            | SupervisorAction::Restart(kind) => *kind,
        }
    }

    pub fn respawns(&self) -> bool {
        matches!(
            self,
            SupervisorAction::Stalled(..)
                | SupervisorAction::Panicked(_)
                | SupervisorAction::Restart(_)
        )
    }

    pub fn leaves_thread_behind(&self) -> bool {
        matches!(
            self,
            SupervisorAction::Stalled(..) | SupervisorAction::GiveUp(..)
        )
    }

    pub fn reports(&self, now: Stamp) -> Vec<Envelope> {
        match self {
            SupervisorAction::Stalled(record, _) => vec![Envelope {
                at: record.since,
                event: Event::Stall(record.clone()),
            }],
            SupervisorAction::GiveUp(record, kind) => {
                let mut out = vec![Envelope {
                    at: record.since,
                    event: Event::Stall(record.clone()),
                }];
                if *kind == ActorKind::Nvml {
                    out.push(Envelope {
                        at: record.since,
                        event: Event::KmsgIssue {
                            code: NVML_STALLED.to_string(),
                            detail: "NVML stopped answering; NVML stays down for this boot, kmsg still reports Xids".to_string(),
                        },
                    });
                }
                if *kind == ActorKind::Telemetry {
                    out.push(Envelope {
                        at: record.since,
                        event: Event::KmsgIssue {
                            code: TELEMETRY_STALLED.to_string(),
                            detail: "the NVML telemetry sampler stopped answering; GPU telemetry stays off for this boot".to_string(),
                        },
                    });
                }
                out
            }
            SupervisorAction::Panicked(_) | SupervisorAction::Restart(_) => Vec::new(),
            SupervisorAction::Exited(kind, delay_ms) => vec![Envelope {
                at: now,
                event: Event::SourceState(SourceState {
                    name: kind.name().to_string(),
                    state: "unavailable".to_string(),
                    detail: Some(format!(
                        "{ACTOR_EXITED_DETAIL}, restart in {} s",
                        delay_ms / 1000
                    )),
                }),
            }],
            SupervisorAction::PanickedTooOften(kind) => vec![Envelope {
                at: now,
                event: Event::KmsgIssue {
                    code: ACTOR_DOWN_AFTER_PANICS.to_string(),
                    detail: format!(
                        "actor={} panicked more than {MAX_PANIC_RESTARTS} times; actor stays down",
                        kind.name()
                    ),
                },
            }],
        }
    }
}

struct Watched {
    kind: ActorKind,
    heartbeat: Heartbeat,
    inflight: InFlight,
    started_ms: u64,
}

pub struct Supervisor {
    threshold_ms: u64,
    max_leaked: usize,
    quarantine: Quarantine,
    clock: Arc<dyn Clock>,
    actors: Vec<Watched>,
    left_behind: Vec<JoinHandle<()>>,
    idle_stalls: BTreeSet<ActorKind>,
    panics: BTreeMap<ActorKind, u32>,
    exits: BTreeMap<ActorKind, u32>,
    restart_due: BTreeMap<ActorKind, u64>,
    last_check_ms: u64,
}

impl Supervisor {
    pub fn new(cfg: &Config, quarantine: Quarantine, clock: Arc<dyn Clock>) -> Self {
        let last_check_ms = clock.now().mono_us / 1000;
        Supervisor {
            threshold_ms: cfg
                .stall_factor
                .saturating_mul(cfg.period_ms)
                .max(cfg.stall_min_ms),
            max_leaked: cfg.max_leaked_threads,
            quarantine,
            clock,
            actors: Vec::new(),
            left_behind: Vec::new(),
            idle_stalls: BTreeSet::new(),
            panics: BTreeMap::new(),
            exits: BTreeMap::new(),
            restart_due: BTreeMap::new(),
            last_check_ms,
        }
    }

    pub fn register(&mut self, kind: ActorKind, hb: Heartbeat, inflight: InFlight) {
        if matches!(kind, ActorKind::Nvml | ActorKind::Telemetry) {
            hb.begin_grace();
        }
        let now_ms = self.clock.now().mono_us / 1000;
        hb.beat(now_ms);
        self.actors.push(Watched {
            kind,
            heartbeat: hb,
            inflight,
            started_ms: now_ms,
        });
    }

    pub fn now(&self) -> Stamp {
        self.clock.now()
    }

    pub fn leave_behind(&mut self, handle: JoinHandle<()>) {
        self.left_behind.push(handle);
    }

    pub fn leaked(&mut self) -> usize {
        let (done, running): (Vec<_>, Vec<_>) = std::mem::take(&mut self.left_behind)
            .into_iter()
            .partition(JoinHandle::is_finished);
        for handle in done {
            let _ = handle.join();
        }
        self.left_behind = running;
        self.left_behind.len()
    }

    pub fn check(&mut self) -> Vec<SupervisorAction> {
        let now = self.clock.now();
        let now_ms = now.mono_us / 1000;
        let gap = now_ms.saturating_sub(self.last_check_ms);
        self.last_check_ms = now_ms;
        if gap > CHECK_EVERY_MS.saturating_add(self.threshold_ms) {
            tracing::warn!(
                gap_ms = gap,
                "supervisor itself was paused, skipping one stall check"
            );
            for w in &self.actors {
                w.heartbeat.beat(now_ms);
            }
            return Vec::new();
        }
        let mut leaving = self.leaked();
        let mut actions = Vec::new();
        let due: Vec<ActorKind> = self
            .restart_due
            .iter()
            .filter(|(_, at)| now_ms >= **at)
            .map(|(kind, _)| *kind)
            .collect();
        for kind in due {
            self.restart_due.remove(&kind);
            actions.push(SupervisorAction::Restart(kind));
        }
        for w in std::mem::take(&mut self.actors) {
            let last = w.heartbeat.last();
            if w.heartbeat.is_closed() {
                if w.heartbeat.panicked() {
                    actions.push(self.panicked(w.kind));
                } else {
                    actions.push(self.exited(&w, now_ms));
                }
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
                if !w.heartbeat.is_closed() || w.heartbeat.panicked() {
                    self.actors.push(w);
                }
                continue;
            }
            actions.push(self.stalled(w, now, &mut leaving));
        }
        actions
    }

    fn panicked(&mut self, kind: ActorKind) -> SupervisorAction {
        let count = self.panics.entry(kind).or_insert(0);
        *count += 1;
        if *count <= MAX_PANIC_RESTARTS {
            SupervisorAction::Panicked(kind)
        } else {
            SupervisorAction::PanickedTooOften(kind)
        }
    }

    fn exited(&mut self, w: &Watched, now_ms: u64) -> SupervisorAction {
        if now_ms.saturating_sub(w.started_ms) >= EXIT_STABLE_MS {
            self.exits.remove(&w.kind);
        }
        let count = self.exits.entry(w.kind).or_insert(0);
        let delay = EXIT_BACKOFF_FIRST_MS
            .saturating_mul(1u64 << (*count).min(16))
            .min(EXIT_BACKOFF_MAX_MS);
        *count += 1;
        self.restart_due
            .insert(w.kind, now_ms.saturating_add(delay));
        SupervisorAction::Exited(w.kind, delay)
    }

    fn stalled(&mut self, w: Watched, now: Stamp, leaving: &mut usize) -> SupervisorAction {
        let record = record_stall(&self.quarantine, w.kind.name(), &w.inflight, now, false);
        let repeated_idle = record.target.is_none() && !self.idle_stalls.insert(w.kind);
        let replaced = !matches!(w.kind, ActorKind::Nvml | ActorKind::Telemetry)
            && !repeated_idle
            && *leaving < self.max_leaked;
        *leaving += 1;
        let record = StallRecord { replaced, ..record };
        if replaced {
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

pub(crate) fn panic_text(payload: &(dyn Any + Send)) -> String {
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
            let kind = action.kind();
            let old = live.remove(&kind);
            for envelope in action.reports(sup.now()) {
                if tx.send(envelope).is_err() {
                    return;
                }
            }
            if let Some(handle) = old
                && action.leaves_thread_behind()
            {
                sup.leave_behind(handle);
            }
            if action.respawns() {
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

    fn step(clock: &FakeClock, sup: &mut Supervisor, ms: u64) -> Vec<SupervisorAction> {
        let mut left = ms;
        let mut actions = Vec::new();
        while left > 0 {
            let slice = left.min(CHECK_EVERY_MS);
            clock.advance_ms(slice);
            left -= slice;
            actions.extend(sup.check());
        }
        actions
    }

    #[derive(Default)]
    struct Gate(Arc<AtomicBool>);

    impl Gate {
        fn thread(&self) -> JoinHandle<()> {
            let open = self.0.clone();
            thread::spawn(move || {
                while !open.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(5));
                }
            })
        }

        fn open(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            self.open();
        }
    }

    fn with_target(pid: u32) -> InFlight {
        let inflight = InFlight::new();
        inflight.set(Target::Pid { pid, start: 1 });
        inflight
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
        let gate = Gate::default();
        sup.leave_behind(gate.thread());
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
        let gate = Gate::default();
        let mut actions = Vec::new();
        for pid in 0..5 {
            sup.register(ActorKind::Devcd, Heartbeat::default(), with_target(pid));
            clock.advance_ms(16_000);
            for action in sup.check() {
                sup.leave_behind(gate.thread());
                actions.push(action);
            }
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
        assert_eq!(sup.leaked(), 5);
        clock.advance_ms(16_000);
        assert!(sup.check().is_empty());
    }

    #[test]
    fn left_behind_threads_that_finish_give_their_slot_back() {
        let (clock, _q, mut sup) = setup(period_5s(1));
        let first_gate = Gate::default();
        sup.register(ActorKind::ProcScan, Heartbeat::default(), with_target(1));
        clock.advance_ms(16_000);
        let first = sup.check();
        assert!(
            matches!(first.as_slice(), [SupervisorAction::Stalled(r, _)] if r.replaced),
            "{first:?}"
        );
        sup.leave_behind(first_gate.thread());
        sup.register(ActorKind::Ras, Heartbeat::default(), with_target(2));
        clock.advance_ms(16_000);
        let second = sup.check();
        assert!(
            matches!(second.as_slice(), [SupervisorAction::GiveUp(r, ActorKind::Ras)] if !r.replaced),
            "{second:?}"
        );
        let second_gate = Gate::default();
        sup.leave_behind(second_gate.thread());
        assert_eq!(sup.leaked(), 2);
        first_gate.open();
        second_gate.open();
        let deadline = Instant::now() + Duration::from_secs(5);
        while sup.leaked() > 0 {
            assert!(
                Instant::now() < deadline,
                "left-behind threads never finished"
            );
            thread::sleep(Duration::from_millis(5));
        }
        sup.register(ActorKind::ProcScan, Heartbeat::default(), with_target(3));
        clock.advance_ms(16_000);
        let third = sup.check();
        assert!(
            matches!(third.as_slice(), [SupervisorAction::Stalled(r, ActorKind::ProcScan)] if r.replaced),
            "{third:?}"
        );
    }

    #[test]
    fn several_stalls_in_one_round_share_the_budget() {
        let (clock, _q, mut sup) = setup(period_5s(2));
        for (pid, kind) in [ActorKind::ProcScan, ActorKind::Ras, ActorKind::Pmsg]
            .into_iter()
            .enumerate()
        {
            sup.register(kind, Heartbeat::default(), with_target(pid as u32));
        }
        clock.advance_ms(16_000);
        let actions = sup.check();
        let replaced: Vec<bool> = actions
            .iter()
            .map(|a| matches!(a, SupervisorAction::Stalled(r, _) if r.replaced))
            .collect();
        assert_eq!(replaced, vec![true, true, false], "{actions:?}");
    }

    #[test]
    fn a_panicked_actor_is_restarted_without_spending_the_budget_then_left_down() {
        let (clock, _q, mut sup) = setup(period_5s(0));
        let mut actions = Vec::new();
        for _ in 0..=MAX_PANIC_RESTARTS {
            let hb = Heartbeat::default();
            sup.register(ActorKind::ProcScan, hb.clone(), InFlight::new());
            hb.mark_panicked();
            hb.close();
            actions.extend(step(&clock, &mut sup, 1000));
            assert_eq!(sup.leaked(), 0);
        }
        let expected: Vec<SupervisorAction> = (0..MAX_PANIC_RESTARTS)
            .map(|_| SupervisorAction::Panicked(ActorKind::ProcScan))
            .chain([SupervisorAction::PanickedTooOften(ActorKind::ProcScan)])
            .collect();
        assert_eq!(actions, expected);
        assert!(actions[0].respawns());
        assert!(!actions[0].leaves_thread_behind());
        assert!(!actions[3].respawns());
        assert!(step(&clock, &mut sup, 30_000).is_empty());
    }

    #[test]
    fn a_heartbeat_closed_without_a_panic_is_restarted_with_growing_backoff() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Kmsg, hb.clone(), InFlight::new());
        hb.close();
        let first = step(&clock, &mut sup, 1_000);
        assert_eq!(first, [SupervisorAction::Exited(ActorKind::Kmsg, 5_000)]);
        assert!(!first[0].respawns());
        let restart = step(&clock, &mut sup, 6_000);
        assert_eq!(restart, [SupervisorAction::Restart(ActorKind::Kmsg)]);
        assert!(restart[0].respawns());
        let hb = Heartbeat::default();
        sup.register(ActorKind::Kmsg, hb.clone(), InFlight::new());
        hb.close();
        let second = step(&clock, &mut sup, 1_000);
        assert_eq!(second, [SupervisorAction::Exited(ActorKind::Kmsg, 10_000)]);
    }

    #[test]
    fn the_exit_backoff_is_capped_and_reset_after_a_long_stable_run() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let mut delays = Vec::new();
        for _ in 0..9 {
            let hb = Heartbeat::default();
            sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
            hb.end_grace();
            hb.close();
            for action in step(&clock, &mut sup, 1_000) {
                if let SupervisorAction::Exited(_, delay) = action {
                    delays.push(delay);
                }
            }
            step(&clock, &mut sup, EXIT_BACKOFF_MAX_MS + 1_000);
        }
        assert_eq!(delays[0], 5_000);
        assert_eq!(delays[1], 10_000);
        assert_eq!(*delays.last().unwrap(), EXIT_BACKOFF_MAX_MS);
        let hb = Heartbeat::default();
        sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
        hb.end_grace();
        for _ in 0..(EXIT_STABLE_MS / 1000) {
            clock.advance_ms(1000);
            hb.beat(clock.now().mono_us / 1000);
            assert!(sup.check().is_empty());
        }
        hb.close();
        let actions = sup.check();
        assert_eq!(actions, [SupervisorAction::Exited(ActorKind::Nvml, 5_000)]);
    }

    #[test]
    fn an_exit_reports_the_source_as_unavailable() {
        let now = Stamp {
            mono_us: 7,
            wall_ms: 8,
        };
        let reports = SupervisorAction::Exited(ActorKind::Kmsg, 5_000).reports(now);
        let [
            Envelope {
                event: Event::SourceState(state),
                ..
            },
        ] = reports.as_slice()
        else {
            panic!("{reports:?}");
        };
        assert_eq!(state.name, "kmsg");
        assert_eq!(state.state, "unavailable");
        assert!(state.detail.as_deref().unwrap().contains("restart in 5 s"));
    }

    #[test]
    fn reports_name_what_happened() {
        let since = Stamp {
            mono_us: 5,
            wall_ms: 6,
        };
        let now = Stamp {
            mono_us: 7,
            wall_ms: 8,
        };
        let record = |actor: &str| StallRecord {
            actor: actor.to_string(),
            target: None,
            since,
            replaced: false,
        };
        let codes = |action: SupervisorAction| -> Vec<String> {
            action
                .reports(now)
                .into_iter()
                .map(|e| match e.event {
                    Event::Stall(r) => format!("stall:{}", r.actor),
                    Event::KmsgIssue { code, detail } => {
                        assert!(!detail.is_empty());
                        code
                    }
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(
            codes(SupervisorAction::GiveUp(record("nvml"), ActorKind::Nvml)),
            vec!["stall:nvml", NVML_STALLED]
        );
        assert_eq!(
            codes(SupervisorAction::GiveUp(record("ras"), ActorKind::Ras)),
            vec!["stall:ras"]
        );
        assert_eq!(
            codes(SupervisorAction::Stalled(record("ras"), ActorKind::Ras)),
            vec!["stall:ras"]
        );
        assert!(codes(SupervisorAction::Panicked(ActorKind::Ras)).is_empty());
        assert_eq!(
            codes(SupervisorAction::PanickedTooOften(ActorKind::Ras)),
            vec![ACTOR_DOWN_AFTER_PANICS]
        );
    }

    #[test]
    fn a_supervisor_pause_longer_than_the_threshold_is_not_a_stall() {
        let (clock, q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        let inflight = InFlight::new();
        inflight.set(Target::Pid { pid: 7, start: 9 });
        sup.register(ActorKind::ProcScan, hb.clone(), inflight);
        clock.advance_ms(1000);
        assert!(sup.check().is_empty());
        clock.advance_ms(40_000);
        assert!(sup.check().is_empty());
        assert!(!hb.is_closed());
        clock.advance_ms(1000);
        assert!(sup.check().is_empty());
        assert!(q.snapshot().is_empty());
        for _ in 0..15 {
            clock.advance_ms(1000);
            sup.check();
        }
        assert!(hb.is_closed());
    }

    #[test]
    fn stall_without_a_target_is_not_restarted_twice() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        sup.register(ActorKind::Devcd, Heartbeat::default(), InFlight::new());
        clock.advance_ms(16_000);
        let first = sup.check();
        assert!(
            matches!(first.as_slice(), [SupervisorAction::Stalled(r, ActorKind::Devcd)] if r.replaced),
            "{first:?}"
        );
        sup.register(ActorKind::Devcd, Heartbeat::default(), InFlight::new());
        clock.advance_ms(16_000);
        let second = sup.check();
        assert!(
            matches!(second.as_slice(), [SupervisorAction::GiveUp(r, ActorKind::Devcd)] if !r.replaced),
            "{second:?}"
        );
    }

    #[test]
    fn stalled_nvml_is_left_down() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
        hb.end_grace();
        clock.advance_ms(16_000);
        let actions = sup.check();
        assert!(
            matches!(actions.as_slice(), [SupervisorAction::GiveUp(r, ActorKind::Nvml)] if !r.replaced && r.actor == "nvml"),
            "{actions:?}"
        );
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
        let actions = step(&clock, &mut sup, 60_000);
        assert!(actions.iter().all(|a| !matches!(
            a,
            SupervisorAction::Stalled(..) | SupervisorAction::GiveUp(..)
        )));
        assert_eq!(sup.leaked(), 0);
    }

    #[test]
    fn nvml_actor_in_open_grace_is_not_stalled_before_120s() {
        let (clock, _q, mut sup) = setup(period_5s(4));
        let hb = Heartbeat::default();
        sup.register(ActorKind::Nvml, hb.clone(), InFlight::new());
        assert!(hb.in_grace());
        assert!(step(&clock, &mut sup, 119_000).is_empty());
        assert!(!hb.is_closed());
        let actions = step(&clock, &mut sup, 2_000);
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
        assert!(step(&clock, &mut sup, 60_000).is_empty());
        hb.beat(clock.now().mono_us / 1000);
        hb.end_grace();
        assert!(!hb.in_grace());
        assert!(step(&clock, &mut sup, 14_000).is_empty());
        assert_eq!(step(&clock, &mut sup, 2_000).len(), 1);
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
