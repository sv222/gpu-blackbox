use std::time::{Duration, Instant};

use crate::actors::ActorCtx;
use crate::classify::Bdf;
use crate::core::engine::SOURCE_OK;
use crate::event::Event;
use crate::nvml::{NvmlEvents, open_nvml};
use crate::quarantine::Target;
use crate::scan::nvidia::gpu_candidates;
use crate::schema::v1::SourceState;

const WAIT_MS: u32 = 1000;
const RETRY_FIRST_MS: u64 = 1000;
const RETRY_MAX_MS: u64 = 30_000;
const RETRY_ATTEMPTS: u32 = 8;
pub const NVML_DEVICE_SKIPPED: &str = "nvml_device_skipped";

pub fn run_nvml(ctx: &ActorCtx) {
    run_with(
        ctx,
        || {
            let gpus = gpu_candidates(&*ctx.fs, &ctx.quarantine)?;
            let skip =
                |bdf: &crate::classify::Bdf| ctx.quarantine.contains(&Target::Gpu(bdf.clone()));
            let enter = |bdf: &crate::classify::Bdf| ctx.inflight.enter(Target::Gpu(bdf.clone()));
            open_nvml(ctx.cfg.nvml_lib.as_deref(), gpus.as_deref(), &skip, &enter)
        },
        |bdf| !ctx.quarantine.contains(&Target::Gpu(bdf.clone())),
    );
}

fn unavailable(ctx: &ActorCtx, reason: String) {
    ctx.send(Event::SourceState(SourceState {
        name: "nvml".into(),
        state: "unavailable".into(),
        detail: Some(reason),
    }));
}

fn report_skipped(ctx: &ActorCtx, events: &dyn NvmlEvents) -> bool {
    events.skipped().into_iter().all(|detail| {
        ctx.send(Event::KmsgIssue {
            code: NVML_DEVICE_SKIPPED.to_string(),
            detail,
        })
    })
}

struct Retry {
    delay_ms: u64,
    max_ms: u64,
    left: u32,
    due: Instant,
}

impl Retry {
    fn new(first_ms: u64, max_ms: u64) -> Self {
        Retry {
            delay_ms: first_ms,
            max_ms,
            left: RETRY_ATTEMPTS,
            due: Instant::now(),
        }
    }

    fn is_due(&self) -> bool {
        Instant::now() >= self.due
    }

    fn schedule(mut self) -> Option<Self> {
        self.left = self.left.checked_sub(1)?;
        self.due = Instant::now() + Duration::from_millis(self.delay_ms);
        self.delay_ms = self.delay_ms.saturating_mul(2).min(self.max_ms);
        Some(self)
    }
}

fn run_with(
    ctx: &ActorCtx,
    open: impl FnMut() -> Result<Box<dyn NvmlEvents>, String>,
    released: impl Fn(&Bdf) -> bool,
) {
    run_with_backoff(ctx, open, released, RETRY_FIRST_MS, RETRY_MAX_MS);
}

fn run_with_backoff(
    ctx: &ActorCtx,
    mut open: impl FnMut() -> Result<Box<dyn NvmlEvents>, String>,
    released: impl Fn(&Bdf) -> bool,
    retry_first_ms: u64,
    retry_max_ms: u64,
) {
    if ctx.should_exit() {
        return;
    }
    let opened = open();
    ctx.beat();
    ctx.heartbeat.end_grace();
    let mut events = match opened {
        Ok(events) => events,
        Err(reason) => {
            unavailable(ctx, reason);
            return;
        }
    };
    if !ctx.send(Event::SourceState(SourceState {
        name: "nvml".into(),
        state: SOURCE_OK.into(),
        detail: None,
    })) {
        return;
    }
    if !report_skipped(ctx, &*events) {
        return;
    }
    let mut retry: Option<Retry> = None;
    while !ctx.should_exit() {
        let outcome = events.wait(WAIT_MS);
        if ctx.heartbeat.is_closed() {
            return;
        }
        ctx.beat();
        match outcome {
            Ok(Some(event)) => {
                if !ctx.send(Event::Nvml(event)) {
                    return;
                }
            }
            Ok(None) => {}
            Err(reason) => {
                unavailable(ctx, reason);
                return;
            }
        }
        let reopen = match &retry {
            Some(pending) => pending.is_due(),
            None => events.held_back().iter().any(&released),
        };
        if !reopen {
            continue;
        }
        ctx.heartbeat.begin_grace();
        let reopened = open();
        ctx.beat();
        ctx.heartbeat.end_grace();
        let pending = retry
            .take()
            .unwrap_or_else(|| Retry::new(retry_first_ms, retry_max_ms));
        match reopened {
            Ok(next) => {
                events = next;
                if events.registration_failed() {
                    retry = pending.schedule();
                    if retry.is_none() && !report_skipped(ctx, &*events) {
                        return;
                    }
                }
            }
            Err(reason) => match pending.schedule() {
                Some(again) => retry = Some(again),
                None => {
                    unavailable(ctx, reason);
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{test_clock, test_ctx};
    use crate::classify::TriggerKind;
    use crate::config::Config;
    use crate::event::NvmlEvent;
    use crate::fs::{FixtureFs, RootFs};

    struct Script {
        steps: VecDeque<Result<Option<NvmlEvent>, String>>,
        on_empty: Option<Box<dyn FnMut() + Send>>,
        skipped: Vec<String>,
        held: Vec<Bdf>,
    }

    impl NvmlEvents for Script {
        fn skipped(&self) -> Vec<String> {
            self.skipped.clone()
        }

        fn held_back(&self) -> Vec<Bdf> {
            self.held.clone()
        }

        fn wait(&mut self, _timeout_ms: u32) -> Result<Option<NvmlEvent>, String> {
            match self.steps.pop_front() {
                Some(step) => step,
                None => {
                    if let Some(f) = self.on_empty.as_mut() {
                        f();
                    }
                    Ok(None)
                }
            }
        }
    }

    fn once<S: NvmlEvents + 'static>(
        events: S,
    ) -> impl FnMut() -> Result<Box<dyn NvmlEvents>, String> {
        let mut slot = Some(events);
        move || Ok(Box::new(slot.take().expect("opened once")))
    }

    fn is_ok(event: &Event) -> bool {
        matches!(event, Event::SourceState(s) if s.state == SOURCE_OK)
    }

    fn xid(code: u32) -> NvmlEvent {
        NvmlEvent {
            bdf: None,
            kind: TriggerKind::NvmlXid { code },
        }
    }

    fn ctx() -> (
        ActorCtx,
        std::sync::mpsc::Receiver<crate::event::Envelope>,
        TempDir,
    ) {
        let dir = TempDir::new().unwrap();
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let (ctx, rx) = test_ctx(fs, test_clock(), Config::default(), None);
        (ctx, rx, dir)
    }

    #[test]
    fn forwards_events_and_stops() {
        let (ctx, rx, _dir) = ctx();
        let stop = ctx.stop.clone();
        let script = Script {
            steps: VecDeque::from([Ok(Some(xid(79))), Ok(Some(xid(45)))]),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: Vec::new(),
        };
        run_with(&ctx, once(script), |_| false);
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect();
        assert_eq!(got, vec![Event::Nvml(xid(79)), Event::Nvml(xid(45))]);
        assert!(ctx.heartbeat.last() > 0);
    }

    #[test]
    fn skipped_devices_are_reported_before_events() {
        let (ctx, rx, _dir) = ctx();
        let stop = ctx.stop.clone();
        let script = Script {
            steps: VecDeque::from([Ok(Some(xid(48)))]),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: vec!["index=1 bdf=0000:af:00.0 reason=register events failed: lost".into()],
            held: Vec::new(),
        };
        run_with(&ctx, once(script), |_| false);
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect();
        assert_eq!(
            got,
            vec![
                Event::KmsgIssue {
                    code: NVML_DEVICE_SKIPPED.into(),
                    detail: "index=1 bdf=0000:af:00.0 reason=register events failed: lost".into(),
                },
                Event::Nvml(xid(48)),
            ]
        );
    }

    #[test]
    fn open_failure_sends_unavailable_once() {
        let (ctx, rx, _dir) = ctx();
        run_with(&ctx, || Err("no library".to_string()), |_| false);
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect();
        assert_eq!(
            got,
            vec![Event::SourceState(SourceState {
                name: "nvml".into(),
                state: "unavailable".into(),
                detail: Some("no library".into()),
            })]
        );
    }

    #[test]
    fn wait_error_sends_unavailable_and_exits() {
        let (ctx, rx, _dir) = ctx();
        let script = Script {
            steps: VecDeque::from([Err("gpu lost".to_string())]),
            on_empty: None,
            skipped: Vec::new(),
            held: Vec::new(),
        };
        run_with(&ctx, once(script), |_| false);
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect();
        assert_eq!(got.len(), 1);
        assert!(
            matches!(&got[0], Event::SourceState(s) if s.detail.as_deref() == Some("gpu lost"))
        );
    }

    #[test]
    fn replaced_actor_sends_nothing_after_close() {
        let (ctx, rx, _dir) = ctx();
        let hb = ctx.heartbeat.clone();
        let script = Script {
            steps: VecDeque::from([Ok(Some(xid(79)))]),
            on_empty: None,
            skipped: Vec::new(),
            held: Vec::new(),
        };
        struct CloseOnWait(Script, crate::actors::Heartbeat);
        impl NvmlEvents for CloseOnWait {
            fn wait(&mut self, t: u32) -> Result<Option<NvmlEvent>, String> {
                let r = self.0.wait(t);
                self.1.close();
                r
            }
        }
        run_with(&ctx, once(CloseOnWait(script, hb)), |_| false);
        assert!(rx.try_iter().all(|e| is_ok(&e.event)));
    }

    #[test]
    fn slow_open_is_held_in_grace_and_released_after_open() {
        let (ctx, _rx, _dir) = ctx();
        ctx.heartbeat.begin_grace();
        let hb = ctx.heartbeat.clone();
        let stop = ctx.stop.clone();
        let script = Script {
            steps: VecDeque::new(),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: Vec::new(),
        };
        let mut script = Some(script);
        run_with(
            &ctx,
            || {
                assert!(hb.in_grace());
                Ok(Box::new(script.take().unwrap()))
            },
            |_| false,
        );
        assert!(!ctx.heartbeat.in_grace());
        assert!(ctx.heartbeat.last() > 0);
    }

    #[test]
    fn failed_open_releases_grace() {
        let (ctx, _rx, _dir) = ctx();
        ctx.heartbeat.begin_grace();
        run_with(&ctx, || Err("no library".to_string()), |_| false);
        assert!(!ctx.heartbeat.in_grace());
    }

    #[test]
    fn a_gpu_released_from_quarantine_is_registered_by_reopening() {
        let (ctx, rx, _dir) = ctx();
        let stop = ctx.stop.clone();
        let gpu = Bdf::parse("0000:3b:00.0").unwrap();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flip = released.clone();
        let first = Script {
            steps: VecDeque::new(),
            on_empty: Some(Box::new(move || flip.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: vec![gpu.clone()],
        };
        let second = Script {
            steps: VecDeque::from([Ok(Some(xid(119)))]),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: Vec::new(),
        };
        let mut queue = VecDeque::from([first, second]);
        let opens = std::sync::atomic::AtomicU32::new(0);
        run_with(
            &ctx,
            || {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(Box::new(queue.pop_front().expect("two opens")))
            },
            |_| released.load(Ordering::Relaxed),
        );
        assert_eq!(opens.load(Ordering::Relaxed), 2);
        let got: Vec<Event> = rx
            .try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect();
        assert_eq!(got, vec![Event::Nvml(xid(119))]);
    }

    #[test]
    fn a_gpu_still_in_quarantine_does_not_reopen() {
        let (ctx, _rx, _dir) = ctx();
        let stop = ctx.stop.clone();
        let first = Script {
            steps: VecDeque::new(),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: vec![Bdf::parse("0000:3b:00.0").unwrap()],
        };
        run_with(&ctx, once(first), |_| false);
    }

    #[test]
    fn closed_before_open_does_not_open() {
        let (ctx, rx, _dir) = ctx();
        ctx.heartbeat.close();
        run_with(&ctx, || panic!("must not open"), |_| false);
        assert!(rx.try_iter().all(|e| is_ok(&e.event)));
    }

    struct Failing(Script);

    impl NvmlEvents for Failing {
        fn wait(&mut self, timeout_ms: u32) -> Result<Option<NvmlEvent>, String> {
            self.0.wait(timeout_ms)
        }

        fn skipped(&self) -> Vec<String> {
            self.0.skipped()
        }

        fn registration_failed(&self) -> bool {
            true
        }
    }

    fn lifted_first(
        released: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Box<dyn NvmlEvents>, String> {
        let flip = released.clone();
        Ok(Box::new(Script {
            steps: VecDeque::new(),
            on_empty: Some(Box::new(move || flip.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: vec![Bdf::parse("0000:3b:00.0").unwrap()],
        }))
    }

    fn finishing(ctx: &ActorCtx, code: u32) -> Result<Box<dyn NvmlEvents>, String> {
        let stop = ctx.stop.clone();
        Ok(Box::new(Script {
            steps: VecDeque::from([Ok(Some(xid(code)))]),
            on_empty: Some(Box::new(move || stop.store(true, Ordering::Relaxed))),
            skipped: Vec::new(),
            held: Vec::new(),
        }))
    }

    fn drive(
        ctx: &ActorCtx,
        opens: Vec<Result<Box<dyn NvmlEvents>, String>>,
        released: &Arc<std::sync::atomic::AtomicBool>,
    ) -> u32 {
        let mut queue: VecDeque<_> = opens.into();
        let count = std::sync::atomic::AtomicU32::new(0);
        let flag = released.clone();
        run_with_backoff(
            ctx,
            || {
                count.fetch_add(1, Ordering::Relaxed);
                queue
                    .pop_front()
                    .unwrap_or_else(|| Err("no more opens".to_string()))
            },
            move |_| flag.load(Ordering::Relaxed),
            1,
            4,
        );
        count.load(Ordering::Relaxed)
    }

    fn sent(rx: &std::sync::mpsc::Receiver<crate::event::Envelope>) -> Vec<Event> {
        rx.try_iter()
            .map(|e| e.event)
            .filter(|e| !is_ok(e))
            .collect()
    }

    #[test]
    fn a_registration_failure_right_after_a_lift_is_retried() {
        let (ctx, rx, _dir) = ctx();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let still_initializing = Ok(Box::new(Failing(Script {
            steps: VecDeque::new(),
            on_empty: None,
            skipped: vec!["bdf=0000:3b:00.0 reason=register events failed: not ready".into()],
            held: Vec::new(),
        })) as Box<dyn NvmlEvents>);
        let opens = vec![
            lifted_first(&released),
            still_initializing,
            finishing(&ctx, 119),
        ];
        assert_eq!(drive(&ctx, opens, &released), 3);
        assert!(sent(&rx).contains(&Event::Nvml(xid(119))));
    }

    #[test]
    fn an_open_error_right_after_a_lift_is_retried_not_fatal() {
        let (ctx, rx, _dir) = ctx();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let opens = vec![
            lifted_first(&released),
            Err("NVML init failed: driver not ready".to_string()),
            finishing(&ctx, 120),
        ];
        assert_eq!(drive(&ctx, opens, &released), 3);
        let got = sent(&rx);
        assert!(got.contains(&Event::Nvml(xid(120))), "{got:?}");
        assert!(
            got.iter().all(|e| !matches!(e, Event::SourceState(_))),
            "{got:?}"
        );
    }

    #[test]
    fn the_retries_after_a_lift_stop_and_the_source_is_reported_unavailable() {
        let (ctx, rx, _dir) = ctx();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let opens = vec![lifted_first(&released)];
        let count = drive(&ctx, opens, &released);
        assert_eq!(count, 2 + RETRY_ATTEMPTS);
        let got = sent(&rx);
        assert!(
            matches!(got.last(), Some(Event::SourceState(s)) if s.state == "unavailable"),
            "{got:?}"
        );
    }

    #[test]
    fn a_registration_that_keeps_failing_after_a_lift_is_reported_as_skipped() {
        let (ctx, rx, _dir) = ctx();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reason = "bdf=0000:3b:00.0 reason=register events failed: not ready";
        let mut opens = vec![lifted_first(&released)];
        for attempt in 0..=RETRY_ATTEMPTS {
            let stop = ctx.stop.clone();
            let last = attempt == RETRY_ATTEMPTS;
            opens.push(Ok(Box::new(Failing(Script {
                steps: VecDeque::new(),
                on_empty: last.then(|| {
                    Box::new(move || stop.store(true, Ordering::Relaxed)) as Box<dyn FnMut() + Send>
                }),
                skipped: vec![reason.into()],
                held: Vec::new(),
            })) as Box<dyn NvmlEvents>));
        }
        assert_eq!(drive(&ctx, opens, &released), 2 + RETRY_ATTEMPTS);
        let issues: Vec<Event> = sent(&rx)
            .into_iter()
            .filter(|e| matches!(e, Event::KmsgIssue { .. }))
            .collect();
        assert_eq!(
            issues,
            vec![Event::KmsgIssue {
                code: NVML_DEVICE_SKIPPED.into(),
                detail: reason.into(),
            }]
        );
    }
}
