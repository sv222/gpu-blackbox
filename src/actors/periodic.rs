use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::Duration;

use crate::actors::{ActorCtx, SLICE_MS, read_lock, write_lock};
use crate::event::Event;
use crate::scan::devcd::{DevcdDump, failing_bdf, list_devcd, read_devcd_guarded};
use crate::scan::devices::parse_proc_devices;
use crate::scan::nvidia::{NvidiaTable, read_nvidia};
use crate::scan::proc::{EnvCache, ScanCtx, scan_processes};
use crate::scan::ras::read_ras;

pub fn run_periodic(ctx: &ActorCtx, mut tick: impl FnMut(&ActorCtx) -> Vec<Event>) {
    loop {
        if ctx.should_exit() {
            return;
        }
        ctx.beat();
        let started = ctx.now_ms();
        let events = tick(ctx);
        ctx.beat();
        for event in events {
            if !ctx.send(event) {
                return;
            }
        }
        let deadline = started.saturating_add(ctx.cfg.period_ms);
        loop {
            if ctx.should_exit() {
                return;
            }
            let now = ctx.now_ms();
            if now >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis((deadline - now).min(SLICE_MS)));
            ctx.beat();
        }
    }
}

type CmdlineCache = BTreeMap<(u32, u64), Option<Vec<String>>>;

#[derive(Default)]
pub struct ProcScanActor {
    cmdline_cache: CmdlineCache,
    env_cache: EnvCache,
}

impl ProcScanActor {
    pub fn tick(&mut self, ctx: &ActorCtx) -> Vec<Event> {
        refresh_majors(ctx);
        let majors = read_lock(&ctx.shared.majors).clone();
        let nvidia_minors = read_lock(&ctx.shared.nvidia_minors).clone();
        let mut scan = ScanCtx {
            fs: &*ctx.fs,
            majors: &majors,
            nvidia_minors: &nvidia_minors,
            quarantine: &ctx.quarantine,
            inflight: &ctx.inflight,
            cmdline_cache: &mut self.cmdline_cache,
            env_allowlist: &ctx.cfg.env_allowlist,
            env_cache: &mut self.env_cache,
            read_cap: read_cap(ctx),
        };
        vec![Event::Proc(scan_processes(&mut scan))]
    }
}

fn read_cap(ctx: &ActorCtx) -> usize {
    usize::try_from(ctx.cfg.read_cap_bytes).unwrap_or(usize::MAX)
}

fn refresh_majors(ctx: &ActorCtx) {
    let incomplete = {
        let m = read_lock(&ctx.shared.majors);
        m.nvidia_uvm.is_none() || m.nvidia_caps.is_none() || m.kfd.is_none()
    };
    if !incomplete {
        return;
    }
    if let Ok(text) = ctx.fs.read_to_string("/proc/devices", read_cap(ctx)) {
        if ctx.should_exit() {
            return;
        }
        *write_lock(&ctx.shared.majors) = parse_proc_devices(&text);
    }
}

#[derive(Default)]
pub struct NvidiaProcActor {
    prev: Option<NvidiaTable>,
}

impl NvidiaProcActor {
    pub fn tick(&mut self, ctx: &ActorCtx) -> Vec<Event> {
        let Some(table) = read_nvidia(&*ctx.fs, &ctx.quarantine, &ctx.inflight, self.prev.as_ref())
        else {
            return Vec::new();
        };
        if ctx.should_exit() {
            return Vec::new();
        }
        *write_lock(&ctx.shared.nvidia_minors) = table.minors();
        self.prev = Some(table.clone());
        vec![Event::Nvidia(table)]
    }
}

pub struct RasActor;

impl RasActor {
    pub fn tick(&self, ctx: &ActorCtx) -> Vec<Event> {
        let reading = read_ras(&*ctx.fs, &ctx.quarantine, &ctx.inflight);
        if reading.blocks.is_empty() && reading.skipped.is_empty() {
            return Vec::new();
        }
        vec![Event::Ras(reading)]
    }
}

#[derive(Default)]
pub struct DevcdActor {
    sent: BTreeSet<String>,
}

impl DevcdActor {
    pub fn restored(ctx: &ActorCtx) -> Self {
        DevcdActor {
            sent: ctx.shared.known_devcd(),
        }
    }

    pub fn tick(&mut self, ctx: &ActorCtx) -> Vec<Event> {
        let fs = &*ctx.fs;
        let names = list_devcd(fs);
        self.sent.retain(|n| names.contains(n));
        if !ctx.heartbeat.is_closed() {
            ctx.shared.progress.forget_devcd_except(&names);
        }
        let cap = usize::try_from(ctx.cfg.max_devcd_bytes).unwrap_or(usize::MAX);
        let mut events = Vec::new();
        for name in names {
            if self.sent.contains(&name) {
                continue;
            }
            let dump = read_devcd_guarded(fs, &ctx.quarantine, &ctx.inflight, &name, cap)
                .unwrap_or_else(|reason| DevcdDump {
                    failing_bdf: failing_bdf(fs, &name),
                    name: name.clone(),
                    data: Vec::new(),
                    truncated: false,
                    error: Some(reason),
                    gpu_class: false,
                });
            self.sent.insert(name);
            events.push(Event::Devcd(dump));
        }
        events
    }
}

pub fn run_proc_scan(ctx: &ActorCtx) {
    let mut actor = ProcScanActor::default();
    run_periodic(ctx, |c| actor.tick(c));
}

pub fn run_nvidia_proc(ctx: &ActorCtx) {
    let mut actor = NvidiaProcActor::default();
    run_periodic(ctx, |c| actor.tick(c));
}

pub fn run_ras(ctx: &ActorCtx) {
    run_periodic(ctx, |c| RasActor.tick(c));
}

pub fn run_devcd(ctx: &ActorCtx) {
    let mut actor = DevcdActor::restored(ctx);
    run_periodic(ctx, |c| actor.tick(c));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{test_clock, test_ctx};
    use crate::classify::Bdf;
    use crate::classify::policy::QuarantineScope;
    use crate::clock::{Clock, Stamp};
    use crate::config::Config;
    use crate::event::Envelope;
    use crate::fs::{FixtureFs, RootFs};
    use crate::quarantine::{InFlight, QEntry, Target};
    use crate::scan::devcd::{load_handled, save_handled};
    use crate::scan::devices::Majors;
    use crate::scan::testfs::{ProbeFs, put};
    use std::sync::Arc;

    const LINK: &str = "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0";
    const INFO: &str =
        "Model: \t NVIDIA H100\nIRQ:   \t 99\nGPU UUID: \t GPU-1\nDevice Minor: \t 3\n";

    fn basic_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenarios/_shared/roots/basic")
    }

    fn fixture(root: &std::path::Path) -> Arc<dyn RootFs> {
        Arc::new(FixtureFs::new(root.to_path_buf()))
    }

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn quarantine(ctx: &ActorCtx, b: &str, scope: QuarantineScope) {
        ctx.quarantine.add(
            Target::Gpu(bdf(b)),
            QEntry {
                reason: "test".into(),
                scope,
                since: Stamp {
                    mono_us: 1,
                    wall_ms: 1,
                },
                incident: None,
            },
        );
    }

    fn detail(env: &Envelope) -> String {
        match &env.event {
            Event::KmsgIssue { detail, .. } => detail.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn runs_once_per_period_until_stopped() {
        let dir = TempDir::new().unwrap();
        let clock = test_clock();
        let cfg = Config {
            period_ms: 1000,
            ..Config::default()
        };
        let (ctx, rx) = test_ctx(fixture(dir.path()), clock.clone(), cfg, None);
        let stop = ctx.stop.clone();
        let hb = ctx.heartbeat.clone();
        let worker = thread::spawn(move || {
            let mut n = 0;
            run_periodic(&ctx, |_| {
                n += 1;
                vec![Event::KmsgIssue {
                    code: "tick".into(),
                    detail: n.to_string(),
                }]
            })
        });
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(detail(&first), "1");
        assert_eq!(first.at, clock.now());
        assert!(rx.recv_timeout(Duration::from_millis(450)).is_err());
        assert_eq!(hb.last(), clock.now().mono_us / 1000);
        clock.advance_ms(1000);
        let second = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(detail(&second), "2");
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
    }

    #[test]
    fn heartbeat_closed_during_read_sends_nothing() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        run_periodic(&ctx, |c| {
            c.heartbeat.close();
            vec![Event::KmsgIssue {
                code: "late".into(),
                detail: String::new(),
            }]
        });
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn leaked_nvidia_proc_writes_no_minors_and_sends_nothing() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information",
            INFO,
        );
        let hb = crate::actors::Heartbeat::default();
        let closer = hb.clone();
        let probe = Arc::new(
            ProbeFs::new(dir.path(), &InFlight::new()).after_read(move |_| closer.close()),
        );
        let (mut ctx, rx) = test_ctx(probe, test_clock(), Config::default(), None);
        ctx.heartbeat = hb.clone();
        run_nvidia_proc(&ctx);
        assert!(hb.is_closed());
        assert!(rx.try_recv().is_err());
        assert!(ctx.shared.nvidia_minors.read().unwrap().is_empty());
    }

    #[test]
    fn leaked_proc_scan_does_not_write_majors() {
        let hb = crate::actors::Heartbeat::default();
        let closer = hb.clone();
        let probe = Arc::new(ProbeFs::new(&basic_root(), &InFlight::new()).after_read(
            move |path| {
                if path == "/proc/devices" {
                    closer.close();
                }
            },
        ));
        let (mut ctx, _rx) = test_ctx(probe, test_clock(), Config::default(), None);
        ctx.heartbeat = hb.clone();
        refresh_majors(&ctx);
        assert!(hb.is_closed());
        assert_eq!(*ctx.shared.majors.read().unwrap(), Majors::default());
    }

    #[test]
    fn closed_heartbeat_ends_loop_without_running() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        ctx.heartbeat.close();
        run_periodic(&ctx, |_| panic!("must not run"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn proc_scan_rereads_incomplete_majors_and_reports_processes() {
        let inflight = InFlight::new();
        let probe = Arc::new(ProbeFs::new(&basic_root(), &inflight));
        let (ctx, _rx) = test_ctx(probe.clone(), test_clock(), Config::default(), None);
        assert_eq!(ctx.shared.majors.read().unwrap().nvidia_uvm, None);
        let mut actor = ProcScanActor::default();
        let events = actor.tick(&ctx);
        assert_eq!(ctx.shared.majors.read().unwrap().nvidia_uvm, Some(235));
        let [Event::Proc(snap)] = events.as_slice() else {
            panic!("{events:?}");
        };
        let pids: Vec<u32> = snap.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![100, 200, 400]);
        actor.tick(&ctx);
        let seen = probe.seen();
        let count = |p: &str| seen.iter().filter(|(path, _)| path == p).count();
        assert_eq!(count("/proc/devices"), 2);
        assert_eq!(count("/proc/100/cmdline"), 1);
    }

    #[test]
    fn proc_scan_skips_devices_read_when_majors_complete() {
        let inflight = InFlight::new();
        let probe = Arc::new(ProbeFs::new(&basic_root(), &inflight));
        let (ctx, _rx) = test_ctx(probe.clone(), test_clock(), Config::default(), None);
        *ctx.shared.majors.write().unwrap() = Majors {
            nvidia_uvm: Some(235),
            nvidia_caps: Some(236),
            kfd: Some(237),
            ..Majors::default()
        };
        ProcScanActor::default().tick(&ctx);
        assert!(!probe.seen().iter().any(|(p, _)| p == "/proc/devices"));
    }

    #[test]
    fn proc_scan_uses_nvidia_minors_from_shared_table() {
        let (ctx, _rx) = test_ctx(
            fixture(&basic_root()),
            test_clock(),
            Config::default(),
            None,
        );
        ctx.shared
            .nvidia_minors
            .write()
            .unwrap()
            .insert(3, bdf("0000:0b:00.0"));
        let events = ProcScanActor::default().tick(&ctx);
        let [Event::Proc(snap)] = events.as_slice() else {
            panic!("{events:?}");
        };
        let p400 = snap.processes.iter().find(|p| p.pid == 400).unwrap();
        assert_eq!(
            p400.handles[0].gpu,
            crate::scan::proc::GpuRef::Bdf(bdf("0000:0b:00.0"))
        );
    }

    #[test]
    fn nvidia_proc_publishes_minors() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information",
            INFO,
        );
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let mut actor = NvidiaProcActor::default();
        let events = actor.tick(&ctx);
        let [Event::Nvidia(table)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(table.gpus.len(), 1);
        assert_eq!(
            *ctx.shared.nvidia_minors.read().unwrap(),
            BTreeMap::from([(3, bdf("0000:3b:00.0"))])
        );
        quarantine(&ctx, "0000:3b:00.0", QuarantineScope::Boot);
        let events = actor.tick(&ctx);
        let [Event::Nvidia(table)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(table.gpus[0].skipped.as_deref(), Some("quarantined"));
        assert_eq!(table.gpus[0].minor, 3);
    }

    #[test]
    fn nvidia_proc_without_driver_sends_nothing() {
        let dir = TempDir::new().unwrap();
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        assert!(NvidiaProcActor::default().tick(&ctx).is_empty());
        assert!(ctx.shared.nvidia_minors.read().unwrap().is_empty());
    }

    #[test]
    fn ras_reports_counters() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/drm/card0/device.link", LINK);
        put(
            dir.path(),
            "sys/class/drm/card0/device/ras/umc_err_count",
            "ue: 1\nce: 2\n",
        );
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let events = RasActor.tick(&ctx);
        let [Event::Ras(reading)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(reading.blocks.len(), 1);
        assert_eq!(reading.blocks[0].ue, 1);
    }

    #[test]
    fn ras_without_cards_sends_nothing() {
        let dir = TempDir::new().unwrap();
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        assert!(RasActor.tick(&ctx).is_empty());
    }

    fn put_dump(root: &std::path::Path, name: &str, body: &str) {
        put(root, &format!("sys/class/devcoredump/{name}/data"), body);
        put(
            root,
            &format!("sys/class/devcoredump/{name}/failing_device.link"),
            LINK,
        );
        put(
            root,
            &format!("sys/class/devcoredump/{name}/failing_device/class"),
            "0x030000\n",
        );
    }

    fn dump_names(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .map(|e| match e {
                Event::Devcd(d) => d.name.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn devcd_sends_each_dump_once() {
        let dir = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let mut actor = DevcdActor::default();
        let events = actor.tick(&ctx);
        let [Event::Devcd(dump)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(dump.data, b"abc");
        assert_eq!(dump.failing_bdf, Some(bdf("0000:03:00.0")));
        assert!(actor.tick(&ctx).is_empty());
        put_dump(dir.path(), "devcd2", "def");
        assert_eq!(dump_names(&actor.tick(&ctx)), vec!["devcd2"]);
        std::fs::remove_dir_all(dir.path().join("sys/class/devcoredump/devcd1")).unwrap();
        assert!(actor.tick(&ctx).is_empty());
        put_dump(dir.path(), "devcd1", "ghi");
        assert_eq!(dump_names(&actor.tick(&ctx)), vec!["devcd1"]);
    }

    #[test]
    fn devcd_skips_read_only_on_boot_quarantine() {
        let dir = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let inflight = InFlight::new();
        let probe = Arc::new(ProbeFs::new(dir.path(), &inflight));
        let (ctx, _rx) = test_ctx(probe.clone(), test_clock(), Config::default(), None);
        quarantine(&ctx, "0000:03:00.0", QuarantineScope::Boot);
        let mut actor = DevcdActor::default();
        let events = actor.tick(&ctx);
        let [Event::Devcd(dump)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(dump.error.as_deref(), Some("quarantined"));
        assert_eq!(dump.failing_bdf, Some(bdf("0000:03:00.0")));
        assert!(dump.data.is_empty());
        assert!(!probe.seen().iter().any(|(p, _)| p.ends_with("/data")));
        assert!(actor.tick(&ctx).is_empty());
    }

    #[test]
    fn devcd_reads_under_recovery_quarantine() {
        let dir = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        quarantine(&ctx, "0000:03:00.0", QuarantineScope::UntilRecovery);
        let events = DevcdActor::default().tick(&ctx);
        let [Event::Devcd(dump)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(dump.data, b"abc");
        assert_eq!(dump.error, None);
    }

    #[test]
    fn devcd_respects_size_cap() {
        let dir = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abcdef");
        let cfg = Config {
            max_devcd_bytes: 4,
            ..Config::default()
        };
        let (ctx, _rx) = test_ctx(fixture(dir.path()), test_clock(), cfg, None);
        let events = DevcdActor::default().tick(&ctx);
        let [Event::Devcd(dump)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(dump.data, b"abcd");
        assert!(dump.truncated);
    }

    fn state_ctx(dir: &TempDir, state: &TempDir) -> ActorCtx {
        let (ctx, _rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        ctx
    }

    #[test]
    fn replacement_skips_dumps_the_engine_handled() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let ctx = state_ctx(&dir, &state);
        let mut before = DevcdActor::restored(&ctx);
        assert_eq!(dump_names(&before.tick(&ctx)), vec!["devcd1"]);
        ctx.shared.progress.handled_devcd("devcd1".to_string());

        let mut after = DevcdActor::restored(&ctx);
        assert!(after.tick(&ctx).is_empty());
        put_dump(dir.path(), "devcd2", "def");
        assert_eq!(dump_names(&after.tick(&ctx)), vec!["devcd2"]);
    }

    #[test]
    fn replacement_resends_a_dump_the_engine_has_not_handled() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let ctx = state_ctx(&dir, &state);
        let mut before = DevcdActor::restored(&ctx);
        assert_eq!(dump_names(&before.tick(&ctx)), vec!["devcd1"]);

        let mut after = DevcdActor::restored(&ctx);
        assert_eq!(dump_names(&after.tick(&ctx)), vec!["devcd1"]);
    }

    #[test]
    fn devcd_ledger_saved_before_a_restart_is_not_a_trigger_again() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let names: BTreeSet<String> = ["devcd1".to_string()].into();
        save_handled(state.path(), crate::actors::TEST_BOOT_ID, &names).unwrap();
        let ctx = state_ctx(&dir, &state);
        let mut actor = DevcdActor::restored(&ctx);
        assert!(actor.tick(&ctx).is_empty());
    }

    #[test]
    fn devcd_ledger_of_another_boot_is_ignored() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let names: BTreeSet<String> = ["devcd1".to_string()].into();
        save_handled(state.path(), "some-other-boot", &names).unwrap();
        let ctx = state_ctx(&dir, &state);
        let mut actor = DevcdActor::restored(&ctx);
        assert_eq!(dump_names(&actor.tick(&ctx)), vec!["devcd1"]);
    }

    #[test]
    fn devcd_name_that_vanished_can_trigger_again_after_restart() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let ctx = state_ctx(&dir, &state);
        let mut before = DevcdActor::restored(&ctx);
        before.tick(&ctx);
        ctx.shared.progress.handled_devcd("devcd1".to_string());
        std::fs::remove_dir_all(dir.path().join("sys/class/devcoredump/devcd1")).unwrap();
        assert!(before.tick(&ctx).is_empty());
        assert!(ctx.shared.progress.devcd_names().is_empty());

        let mut after = DevcdActor::restored(&ctx);
        assert!(after.tick(&ctx).is_empty());
        put_dump(dir.path(), "devcd1", "new");
        assert_eq!(dump_names(&after.tick(&ctx)), vec!["devcd1"]);
    }

    #[test]
    fn closed_heartbeat_does_not_prune_the_shared_ledger() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let ctx = state_ctx(&dir, &state);
        let mut actor = DevcdActor::restored(&ctx);
        actor.tick(&ctx);
        ctx.shared.progress.handled_devcd("devcd1".to_string());
        std::fs::remove_dir_all(dir.path().join("sys/class/devcoredump/devcd1")).unwrap();
        ctx.heartbeat.close();
        actor.tick(&ctx);
        assert_eq!(
            ctx.shared.progress.devcd_names(),
            BTreeSet::from(["devcd1".to_string()])
        );
    }

    #[test]
    fn run_devcd_never_writes_the_ledger() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        put_dump(dir.path(), "devcd1", "abc");
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        let stop = ctx.stop.clone();
        let boot = ctx.shared.boot_id.clone();
        let worker = thread::spawn(move || run_devcd(&ctx));
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first.event, Event::Devcd(ref d) if d.name == "devcd1"));
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        assert!(load_handled(state.path(), &boot).is_empty());
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
    }
}
