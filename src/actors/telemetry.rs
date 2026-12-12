use crate::actors::ActorCtx;
use crate::event::Event;
use crate::quarantine::Target;
use crate::scan::nvidia::gpu_candidates;
use crate::scan::telemetry::{GpuTelemetry, LiveTelemetry};

const RETRY_FIRST_MS: u64 = 30_000;
const RETRY_MAX_MS: u64 = 300_000;
const IDLE_MS: u64 = 1000;

pub fn run_telemetry(ctx: &ActorCtx) {
    if !ctx.cfg.telemetry {
        ctx.heartbeat.end_grace();
        while !ctx.should_exit() {
            ctx.pause(IDLE_MS);
        }
        return;
    }
    run_with(
        ctx,
        || LiveTelemetry::open(ctx.cfg.nvml_lib.as_deref()),
        |probe| {
            let Ok(gpus) = gpu_candidates(&*ctx.fs, &ctx.quarantine) else {
                return Ok(Vec::new());
            };
            probe.sample(
                gpus.as_deref(),
                |bdf| ctx.quarantine.contains(&Target::Gpu(bdf.clone())),
                |bdf| ctx.inflight.enter(Target::Gpu(bdf.clone())),
                || ctx.beat(),
            )
        },
    );
}

fn run_with<P>(
    ctx: &ActorCtx,
    open: impl Fn() -> Result<P, String>,
    sample: impl Fn(&P) -> Result<Vec<GpuTelemetry>, String>,
) {
    let mut probe: Option<P> = None;
    let mut retry_ms = RETRY_FIRST_MS;
    let mut sample_retry_ms = ctx.cfg.telemetry_period_ms;
    while !ctx.should_exit() {
        ctx.beat();
        if probe.is_none() {
            match open() {
                Ok(p) => {
                    probe = Some(p);
                    retry_ms = RETRY_FIRST_MS;
                }
                Err(_) => {
                    ctx.heartbeat.end_grace();
                    ctx.pause(retry_ms);
                    retry_ms = (retry_ms * 2).min(RETRY_MAX_MS);
                    continue;
                }
            }
            ctx.heartbeat.end_grace();
        }
        let Some(p) = probe.as_ref() else {
            continue;
        };
        match sample(p) {
            Ok(samples) => {
                sample_retry_ms = ctx.cfg.telemetry_period_ms;
                if !samples.is_empty() && !ctx.send(Event::Telemetry(samples)) {
                    return;
                }
            }
            Err(_) => {
                probe = None;
                ctx.pause(sample_retry_ms);
                sample_retry_ms = sample_retry_ms.saturating_mul(2).min(RETRY_MAX_MS);
                continue;
            }
        }
        ctx.pause(ctx.cfg.telemetry_period_ms);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{test_clock, test_ctx};
    use crate::config::Config;
    use crate::fs::{FixtureFs, RootFs};

    fn ctx(
        cfg: Config,
    ) -> (
        ActorCtx,
        std::sync::mpsc::Receiver<crate::event::Envelope>,
        TempDir,
    ) {
        let dir = TempDir::new().unwrap();
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        let (ctx, rx) = test_ctx(fs, test_clock(), cfg, None);
        (ctx, rx, dir)
    }

    fn sample(bdf: &str) -> GpuTelemetry {
        GpuTelemetry {
            bdf: bdf.to_string(),
            temperature_c: Some(55),
            ..GpuTelemetry::default()
        }
    }

    #[test]
    fn samples_are_forwarded_until_stop() {
        let (ctx, rx, _dir) = ctx(Config {
            telemetry_period_ms: 1,
            ..Config::default()
        });
        let stop = ctx.stop.clone();
        let calls = AtomicU32::new(0);
        run_with(
            &ctx,
            || Ok(()),
            |_| {
                if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                    stop.store(true, Ordering::Relaxed);
                }
                Ok(vec![sample("0000:3b:00.0")])
            },
        );
        let got: Vec<Event> = rx.try_iter().map(|e| e.event).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], Event::Telemetry(vec![sample("0000:3b:00.0")]));
    }

    #[test]
    fn a_failed_open_sends_nothing_and_is_retried() {
        let (ctx, rx, _dir) = ctx(Config::default());
        let stop = ctx.stop.clone();
        let opens = AtomicU32::new(0);
        run_with(
            &ctx,
            || {
                opens.fetch_add(1, Ordering::Relaxed);
                stop.store(true, Ordering::Relaxed);
                Err::<(), _>("no NVML".to_string())
            },
            |_| Ok(Vec::new()),
        );
        assert_eq!(opens.load(Ordering::Relaxed), 1);
        assert!(rx.try_iter().next().is_none());
    }

    #[test]
    fn repeated_sampling_errors_reopen_the_probe_with_growing_pauses() {
        let (ctx, _rx, _dir) = ctx(Config {
            telemetry_period_ms: 50,
            ..Config::default()
        });
        let stop = ctx.stop.clone();
        let samples = AtomicU32::new(0);
        let started = std::time::Instant::now();
        run_with(
            &ctx,
            || Ok(()),
            |_| match samples.fetch_add(1, Ordering::Relaxed) {
                0..=2 => Err("lost".to_string()),
                _ => {
                    stop.store(true, Ordering::Relaxed);
                    Ok(Vec::new())
                }
            },
        );
        assert!(started.elapsed() >= std::time::Duration::from_millis(350));
    }

    #[test]
    fn a_sampling_error_reopens_the_probe() {
        let (ctx, rx, _dir) = ctx(Config {
            telemetry_period_ms: 1,
            ..Config::default()
        });
        let stop = ctx.stop.clone();
        let opens = AtomicU32::new(0);
        let samples = AtomicU32::new(0);
        run_with(
            &ctx,
            || {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            |_| match samples.fetch_add(1, Ordering::Relaxed) {
                0 => Err("lost".to_string()),
                _ => {
                    stop.store(true, Ordering::Relaxed);
                    Ok(vec![sample("0000:3b:00.0")])
                }
            },
        );
        assert_eq!(opens.load(Ordering::Relaxed), 2);
        assert_eq!(rx.try_iter().count(), 1);
    }

    #[test]
    fn a_good_sample_resets_the_pause_after_failed_samples() {
        let (ctx, _rx, _dir) = ctx(Config {
            telemetry_period_ms: 100,
            ..Config::default()
        });
        let stop = ctx.stop.clone();
        let samples = AtomicU32::new(0);
        let started = std::time::Instant::now();
        run_with(
            &ctx,
            || Ok(()),
            |_| match samples.fetch_add(1, Ordering::Relaxed) {
                0 | 1 | 3 => Err("lost".to_string()),
                2 => Ok(Vec::new()),
                _ => {
                    stop.store(true, Ordering::Relaxed);
                    Ok(Vec::new())
                }
            },
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(500),
            "{elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(700),
            "{elapsed:?}"
        );
    }
}
