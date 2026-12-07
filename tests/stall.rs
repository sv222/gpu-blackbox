use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use gpu_blackbox::actors::persist::{Persister, Publisher, spawn_persister};
use gpu_blackbox::actors::supervisor::{Supervisor, run_supervised};
use gpu_blackbox::actors::{ActorCtx, ActorKind, Heartbeat, SharedTables};
use gpu_blackbox::bundle::BundleWriter;
use gpu_blackbox::clock::{Clock, FakeClock, Stamp};
use gpu_blackbox::config::Config;
use gpu_blackbox::core::engine::Engine;
use gpu_blackbox::core::redact::Redactor;
use gpu_blackbox::event::{Envelope, Event};
use gpu_blackbox::fs::{FixtureFs, RootFs};
use gpu_blackbox::kmsg::cursor::KmsgCursor;
use gpu_blackbox::quarantine::{InFlight, Quarantine, Target};
use gpu_blackbox::scan::devices::Majors;
use gpu_blackbox::schema::v1::NodeInfo;
use nix::sys::stat::Mode;
use nix::unistd::mkfifo;
use tempfile::TempDir;

const BOOT_ID: &str = "6f1c2a9e-0000-4000-8000-000000000001";

fn basic_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios/_shared/roots/basic")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn make_fifo(path: &Path) {
    if path.exists() {
        fs::remove_file(path).unwrap();
    }
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    mkfifo(path, Mode::from_bits_truncate(0o600)).unwrap();
}

fn wait_event(
    rx: &mpsc::Receiver<Envelope>,
    publisher: Publisher<'_>,
    engine: &mut Engine,
    within: Duration,
    seen: &mut Vec<Event>,
    pred: impl Fn(&Event) -> bool,
) -> Event {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(env) => {
                publisher.handle(engine, env.clone());
                seen.push(env.event.clone());
                if pred(&env.event) {
                    return env.event;
                }
            }
            Err(e) => panic!("no matching event within {within:?} ({e:?}); seen: {seen:?}"),
        }
    }
}

#[test]
fn stalled_proc_scan_is_replaced_and_its_gpu_quarantined() {
    let root = TempDir::new().unwrap();
    copy_tree(&basic_root(), root.path());
    let stuck = root.path().join("proc/100/fdinfo/3");
    make_fifo(&stuck);
    let kmsg = root.path().join("dev/kmsg");
    make_fifo(&kmsg);
    let mut kmsg_writer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&kmsg)
        .unwrap();
    let state = TempDir::new().unwrap();

    let cfg = Arc::new(Config {
        period_ms: 500,
        stall_min_ms: 1500,
        ..Config::default()
    });
    let clock = Arc::new(FakeClock::new(Stamp {
        mono_us: 1_000_000,
        wall_ms: 1_765_180_800_000,
    }));
    let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(root.path().to_path_buf()));
    let quarantine = Quarantine::new();
    let shared = Arc::new(SharedTables::new(
        Majors::default(),
        BOOT_ID.to_string(),
        Some(state.path().to_path_buf()),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Envelope>();
    let mut engine = Engine::new(
        (*cfg).clone(),
        NodeInfo {
            hostname: "stall-test".into(),
            boot_id: BOOT_ID.into(),
            kernel: "6.8.0".into(),
        },
        serde_json::json!({"kernel": "6.8.0"}),
        BundleWriter::new(state.path().join("bundles"), &cfg).unwrap(),
        quarantine.clone(),
        Redactor::new(&cfg).unwrap(),
    );

    let persister = spawn_persister(Persister {
        shared: shared.clone(),
        tx: tx.clone(),
        clock: clock.clone(),
        every: Duration::from_millis(1000),
        stop: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let publisher = Publisher {
        shared: &shared,
        cfg: &cfg,
    };

    let ticker = {
        let clock = clock.clone();
        let stop = stop.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
                clock.advance_ms(10);
            }
        })
    };

    let supervisor = {
        let sup = Supervisor::new(&cfg, quarantine.clone(), clock.clone());
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let quarantine = quarantine.clone();
        let tx_actor = tx.clone();
        let tx_sup = tx.clone();
        let stop_actor = stop.clone();
        let stop_sup = stop.clone();
        let shared = shared.clone();
        let cfg = cfg.clone();
        let fs = fs.clone();
        thread::spawn(move || {
            let factory =
                move |_kind: ActorKind, heartbeat: Heartbeat, inflight: InFlight| ActorCtx {
                    fs: fs.clone(),
                    clock: dyn_clock.clone(),
                    cfg: cfg.clone(),
                    quarantine: quarantine.clone(),
                    inflight,
                    heartbeat,
                    tx: tx_actor.clone(),
                    stop: stop_actor.clone(),
                    shared: shared.clone(),
                };
            run_supervised(
                factory,
                &[ActorKind::Kmsg, ActorKind::ProcScan],
                sup,
                tx_sup,
                stop_sup,
            )
        })
    };
    drop(tx);

    let mut seen = Vec::new();
    let stall = wait_event(
        &rx,
        publisher,
        &mut engine,
        Duration::from_secs(5),
        &mut seen,
        |e| matches!(e, Event::Stall(r) if r.actor == "proc-scan"),
    );
    let Event::Stall(record) = stall else {
        unreachable!()
    };
    assert_eq!(record.target.as_deref(), Some("gpu:0000:03:00.0"));
    assert!(record.replaced);
    assert!(quarantine.contains(&"gpu:0000:03:00.0".parse::<Target>().unwrap()));
    assert!(seen.contains(&Event::KmsgDrainComplete));
    assert!(!seen.iter().any(|e| matches!(e, Event::Proc(_))));

    let proc = wait_event(
        &rx,
        publisher,
        &mut engine,
        Duration::from_secs(5),
        &mut seen,
        |e| matches!(e, Event::Proc(s) if s.processes.iter().any(|p| p.pid == 400)),
    );
    let Event::Proc(snap) = proc else {
        unreachable!()
    };
    let p100 = snap.processes.iter().find(|p| p.pid == 100).unwrap();
    assert!(
        p100.handles
            .iter()
            .filter(|h| h.major == 226)
            .all(|h| h.skipped.as_deref() == Some("quarantined") && h.drm.is_none())
    );

    kmsg_writer
        .write_all(
            b"2,2001,812345678,-;NVRM: Xid (PCI:0000:03:00): 79, pid=100, name=python, GPU has fallen off the bus.\n",
        )
        .unwrap();
    let xid = wait_event(
        &rx,
        publisher,
        &mut engine,
        Duration::from_secs(2),
        &mut seen,
        |e| matches!(e, Event::Kmsg(r) if r.seq == 2001),
    );
    assert!(matches!(xid, Event::Kmsg(r) if !r.backfilled));
    let incidents = state.path().join("bundles/incidents");
    let ids: Vec<String> = fs::read_dir(&incidents)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(ids, vec!["6f1c2a9e-2001".to_string()]);
    let incident: serde_json::Value =
        serde_json::from_slice(&fs::read(incidents.join(&ids[0]).join("incident.json")).unwrap())
            .unwrap();
    let warnings = incident["collection"]["warnings"].as_array().unwrap();
    let stalled = warnings
        .iter()
        .find(|w| w["code"] == "snapshot_worker_stalled")
        .unwrap_or_else(|| panic!("no stall warning in {warnings:?}"));
    let detail = stalled["detail"].as_str().unwrap();
    assert!(detail.contains("actor=proc-scan"), "{detail}");
    assert!(detail.contains("target=gpu:0000:03:00.0"), "{detail}");
    assert!(
        incident["quarantine"]
            .as_array()
            .unwrap()
            .iter()
            .any(|q| q["target"] == "gpu:0000:03:00.0")
    );
    assert_eq!(incident["status"], "open");
    let cursor_deadline = Instant::now() + Duration::from_secs(2);
    while KmsgCursor::load(state.path()).map(|c| c.last_seq) != Some(2001) {
        assert!(Instant::now() < cursor_deadline, "cursor not saved");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(seen.iter().filter(|e| matches!(e, Event::Stall(_))).count() == 1);

    stop.store(true, Ordering::Relaxed);
    let unblock = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&stuck)
        .unwrap();
    drop(unblock);
    supervisor.join().unwrap();
    ticker.join().unwrap();
    assert!(persister.finish(Duration::from_secs(5)));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(_) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => panic!("actor threads still hold the channel"),
        }
    }
    drop(kmsg_writer);
}
