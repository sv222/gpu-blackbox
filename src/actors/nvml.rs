use crate::actors::ActorCtx;
use crate::core::engine::SOURCE_OK;
use crate::event::Event;
use crate::nvml::{NvmlEvents, open_nvml};
use crate::quarantine::Target;
use crate::scan::nvidia::gpu_candidates;
use crate::schema::v1::SourceState;

const WAIT_MS: u32 = 1000;
pub const NVML_DEVICE_SKIPPED: &str = "nvml_device_skipped";

pub fn run_nvml(ctx: &ActorCtx) {
    run_with(ctx, || {
        let gpus = gpu_candidates(&*ctx.fs, &ctx.quarantine)?;
        let skip = |bdf: &crate::classify::Bdf| ctx.quarantine.contains(&Target::Gpu(bdf.clone()));
        let enter = |bdf: &crate::classify::Bdf| ctx.inflight.enter(Target::Gpu(bdf.clone()));
        open_nvml(ctx.cfg.nvml_lib.as_deref(), gpus.as_deref(), &skip, &enter)
    });
}

fn unavailable(ctx: &ActorCtx, reason: String) {
    ctx.send(Event::SourceState(SourceState {
        name: "nvml".into(),
        state: "unavailable".into(),
        detail: Some(reason),
    }));
}

fn run_with(ctx: &ActorCtx, open: impl FnOnce() -> Result<Box<dyn NvmlEvents>, String>) {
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
    for detail in events.skipped() {
        if !ctx.send(Event::KmsgIssue {
            code: NVML_DEVICE_SKIPPED.to_string(),
            detail,
        }) {
            return;
        }
    }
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
    }

    impl NvmlEvents for Script {
        fn skipped(&self) -> Vec<String> {
            self.skipped.clone()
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
        };
        run_with(&ctx, || Ok(Box::new(script)));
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
        };
        run_with(&ctx, || Ok(Box::new(script)));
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
        run_with(&ctx, || Err("no library".to_string()));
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
        };
        run_with(&ctx, || Ok(Box::new(script)));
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
        };
        struct CloseOnWait(Script, crate::actors::Heartbeat);
        impl NvmlEvents for CloseOnWait {
            fn wait(&mut self, t: u32) -> Result<Option<NvmlEvent>, String> {
                let r = self.0.wait(t);
                self.1.close();
                r
            }
        }
        run_with(&ctx, || Ok(Box::new(CloseOnWait(script, hb))));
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
        };
        run_with(&ctx, || {
            assert!(hb.in_grace());
            Ok(Box::new(script))
        });
        assert!(!ctx.heartbeat.in_grace());
        assert!(ctx.heartbeat.last() > 0);
    }

    #[test]
    fn failed_open_releases_grace() {
        let (ctx, _rx, _dir) = ctx();
        ctx.heartbeat.begin_grace();
        run_with(&ctx, || Err("no library".to_string()));
        assert!(!ctx.heartbeat.in_grace());
    }

    #[test]
    fn closed_before_open_does_not_open() {
        let (ctx, rx, _dir) = ctx();
        ctx.heartbeat.close();
        run_with(&ctx, || panic!("must not open"));
        assert!(rx.try_iter().all(|e| is_ok(&e.event)));
    }
}
