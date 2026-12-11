pub mod scenario;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};

use crate::bundle::BundleWriter;
use crate::classify::{Bdf, TriggerKind};
use crate::clock::{Clock, FakeClock, Stamp};
use crate::config::{Config, ConfigError};
use crate::core::engine::Engine;
use crate::core::redact::Redactor;
use crate::event::{Envelope, Event, NvmlEvent};
use crate::fs::{FixtureFs, RootFs};
use crate::kmsg::cursor::{KmsgCursor, should_skip};
use crate::kmsg::{KmsgRecord, LineFramer, parse_record};
use crate::quarantine::{InFlight, Quarantine};
use crate::scan::devcd::{DevcdDump, failing_bdf, list_devcd, read_devcd_guarded};
use crate::scan::devices::{Majors, parse_proc_devices};
use crate::scan::node::{build_environment, read_node, with_build_info};
use crate::scan::nvidia::{NvidiaTable, read_nvidia};
use crate::scan::proc::{EnvCache, ScanCtx, scan_processes};
use crate::scan::ras::read_ras;
use crate::schema::v1::NodeInfo;
use scenario::{Action, NvmlStep, Scenario, Step};

const SHARED_DIR: &str = "_shared";
const STATE_DIR: &str = "state";
const ACCESS_LOG: &str = "access.log";
const MARKER_FILE: &str = ".replay-output";
const MARKER_BODY: &str = "gpu-blackbox replay output
";
const REPLAY_VERSION: &str = "replay";
const DEFAULT_HOSTNAME: &str = "replay";
const UNKNOWN_KERNEL: &str = "unknown";

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("{}: {source}. Pass a scenario directory with scenario.toml and an --out directory you can write", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("scenario.toml: {0}")]
    Scenario(toml::de::Error),
    #[error("config: {0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Invalid(String),
    #[error("kmsg file {}: {detail}", path.display())]
    Kmsg { path: PathBuf, detail: String },
    #[error("invalid redact_extra in the scenario config: {0}")]
    Redact(regex::Error),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> ReplayError + '_ {
    move |source| ReplayError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn resolve(dir: &Path, rel: &str) -> Result<PathBuf, ReplayError> {
    let local = dir.join(rel);
    if local.exists() {
        return Ok(local);
    }
    let shared = dir.join("..").join(SHARED_DIR).join(rel);
    if shared.exists() {
        return Ok(shared);
    }
    Err(ReplayError::Invalid(format!(
        "{rel} not found in {} or in {SHARED_DIR}",
        dir.display()
    )))
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), ReplayError> {
    fs::create_dir_all(to).map_err(io_err(to))?;
    for entry in fs::read_dir(from).map_err(io_err(from))? {
        let entry = entry.map_err(io_err(from))?;
        let target = to.join(entry.file_name());
        let kind = entry.file_type().map_err(io_err(from))?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(io_err(&target))?;
        }
    }
    Ok(())
}

fn read_cap(cfg: &Config) -> usize {
    usize::try_from(cfg.read_cap_bytes).unwrap_or(usize::MAX)
}

#[derive(Default)]
struct ScanState {
    cmdline_cache: BTreeMap<(u32, u64), Option<Vec<String>>>,
    env_cache: EnvCache,
    majors: Majors,
    nvidia: Option<NvidiaTable>,
    devcd_sent: BTreeSet<String>,
}

struct Guards<'a> {
    cfg: &'a Config,
    quarantine: &'a Quarantine,
    inflight: &'a InFlight,
}

fn scan_root(fs: &FixtureFs, state: &mut ScanState, g: &Guards<'_>) -> Vec<Event> {
    let mut events = Vec::new();
    let table = read_nvidia(fs, g.quarantine, g.inflight, state.nvidia.as_ref());
    let minors = table.as_ref().map(NvidiaTable::minors).unwrap_or_default();
    if let Some(table) = table {
        state.nvidia = Some(table.clone());
        events.push(Event::Nvidia(table));
    }
    let incomplete = state.majors.nvidia_uvm.is_none()
        || state.majors.nvidia_caps.is_none()
        || state.majors.kfd.is_none();
    if incomplete && let Ok(text) = fs.read_to_string("/proc/devices", read_cap(g.cfg)) {
        state.majors = parse_proc_devices(&text);
    }
    let procs = scan_processes(&mut ScanCtx {
        fs,
        majors: &state.majors,
        nvidia_minors: &minors,
        quarantine: g.quarantine,
        inflight: g.inflight,
        cmdline_cache: &mut state.cmdline_cache,
        env_allowlist: &g.cfg.env_allowlist,
        env_cache: &mut state.env_cache,
        read_cap: read_cap(g.cfg),
    });
    events.push(Event::Proc(procs));
    let reading = read_ras(fs, g.quarantine, g.inflight);
    if !(reading.blocks.is_empty() && reading.skipped.is_empty()) {
        events.push(Event::Ras(reading));
    }
    let names = list_devcd(fs);
    state.devcd_sent.retain(|n| names.contains(n));
    let cap = usize::try_from(g.cfg.max_devcd_bytes).unwrap_or(usize::MAX);
    for name in names {
        if state.devcd_sent.contains(&name) {
            continue;
        }
        let dump =
            read_devcd_guarded(fs, g.quarantine, g.inflight, &name, cap).unwrap_or_else(|reason| {
                DevcdDump {
                    failing_bdf: failing_bdf(fs, &name),
                    name: name.clone(),
                    data: Vec::new(),
                    truncated: false,
                    error: Some(reason),
                    gpu_class: false,
                }
            });
        state.devcd_sent.insert(name);
        events.push(Event::Devcd(dump));
    }
    events
}

fn bootstrap(
    dir: &Path,
    scenario: &Scenario,
    steps: &[Step],
    cfg: &Config,
) -> Result<(NodeInfo, serde_json::Value), ReplayError> {
    let first_root = steps.iter().find_map(|s| match &s.action {
        Action::Snapshot(root) => Some(root),
        _ => None,
    });
    let (mut node, mut environment) = match first_root {
        Some(root) => {
            let fs = FixtureFs::new(resolve(dir, root)?);
            let table = read_nvidia(&fs, &Quarantine::new(), &InFlight::new(), None);
            (
                read_node(&fs),
                build_environment(&fs, table.as_ref(), cfg, REPLAY_VERSION),
            )
        }
        None => (
            NodeInfo {
                hostname: DEFAULT_HOSTNAME.to_string(),
                boot_id: String::new(),
                kernel: UNKNOWN_KERNEL.to_string(),
            },
            with_build_info(
                serde_json::json!({ "kernel": UNKNOWN_KERNEL, "gpus": [] }),
                REPLAY_VERSION,
                cfg,
            ),
        ),
    };
    node.boot_id = scenario.boot_id.clone();
    environment["boot_id"] = serde_json::Value::String(scenario.boot_id.clone());
    Ok((node, environment))
}

fn nvml_event(step: &NvmlStep) -> Result<NvmlEvent, ReplayError> {
    let bdf = Bdf::parse(&step.device)
        .ok_or_else(|| ReplayError::Invalid(format!("bad nvml device {}", step.device)))?;
    let kind = match (step.event.as_str(), step.code) {
        ("xid", Some(code)) => TriggerKind::NvmlXid { code },
        ("xid", None) => return Err(ReplayError::Invalid("nvml xid step needs a code".into())),
        ("dbe", _) => TriggerKind::NvmlDbe,
        (other, _) => {
            return Err(ReplayError::Invalid(format!("unknown nvml event {other}")));
        }
    };
    Ok(NvmlEvent {
        bdf: Some(bdf),
        kind,
    })
}

fn strip_comments(bytes: &[u8]) -> Vec<u8> {
    bytes
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| !line.starts_with(b"#"))
        .flatten()
        .copied()
        .collect()
}

struct Runner<'a> {
    dir: &'a Path,
    scenario: Scenario,
    cfg: Config,
    clock: FakeClock,
    now_ms: u64,
    next_tick_ms: u64,
    engine: Engine,
    quarantine: Quarantine,
    inflight: InFlight,
    roots: BTreeMap<PathBuf, FixtureFs>,
    current_root: Option<PathBuf>,
    scan: ScanState,
    drained: bool,
    cursor: Option<KmsgCursor>,
    index: usize,
    access: String,
}

impl Runner<'_> {
    fn send(&mut self, event: Event) {
        let at = self.clock.now();
        self.engine.handle(Envelope { at, event });
    }

    fn set_time(&mut self, at_ms: u64) {
        self.clock.advance_ms(at_ms.saturating_sub(self.now_ms));
        self.now_ms = self.now_ms.max(at_ms);
    }

    fn rescan(&mut self) {
        let Some(root) = self.current_root.clone() else {
            return;
        };
        let Some(fs) = self.roots.get(&root) else {
            return;
        };
        let mark = fs.access_mark();
        let guards = Guards {
            cfg: &self.cfg,
            quarantine: &self.quarantine,
            inflight: &self.inflight,
        };
        let events = scan_root(fs, &mut self.scan, &guards);
        for path in fs.accesses_since(mark) {
            let _ = writeln!(self.access, "{} {path}", self.index);
        }
        for event in events {
            self.send(event);
        }
    }

    fn tick(&mut self) {
        self.rescan();
        self.send(Event::Tick);
    }

    fn advance_to(&mut self, at_ms: u64) {
        while self.next_tick_ms < at_ms {
            self.set_time(self.next_tick_ms);
            self.tick();
            self.next_tick_ms += self.scenario.period_ms;
        }
        self.set_time(at_ms);
    }

    fn snapshot(&mut self, root: &str) -> Result<(), ReplayError> {
        let path = resolve(self.dir, root)?;
        self.roots
            .entry(path.clone())
            .or_insert_with(|| FixtureFs::new(path.clone()));
        self.current_root = Some(path);
        self.tick();
        if self.now_ms == self.next_tick_ms {
            self.next_tick_ms += self.scenario.period_ms;
        }
        Ok(())
    }

    fn skipped_by_cursor(&self, rec: &KmsgRecord) -> bool {
        should_skip(self.cursor.as_ref(), &self.scenario.boot_id, rec.seq)
    }

    fn kmsg(&mut self, file: &str, paced: bool) -> Result<(), ReplayError> {
        let path = resolve(self.dir, file)?;
        let bytes = fs::read(&path).map_err(io_err(&path))?;
        let framer = LineFramer::new(Cursor::new(strip_comments(&bytes)));
        for raw in framer {
            let raw = raw.map_err(io_err(&path))?;
            let mut rec = parse_record(&raw).map_err(|e| ReplayError::Kmsg {
                path: path.clone(),
                detail: format!("{e}: {}", raw.trim_end()),
            })?;
            if self.skipped_by_cursor(&rec) {
                continue;
            }
            if paced {
                self.advance_to(rec.ts_usec / 1000);
            }
            rec.backfilled = !self.drained;
            self.send(Event::Kmsg(rec));
        }
        Ok(())
    }

    fn execute(&mut self, step: &Step) -> Result<bool, ReplayError> {
        match &step.action {
            Action::Snapshot(root) => self.snapshot(root)?,
            Action::Kmsg(file) => self.kmsg(file, false)?,
            Action::KmsgPaced(file) => self.kmsg(file, true)?,
            Action::Nvml(nvml) => {
                let event = nvml_event(nvml)?;
                self.send(Event::Nvml(event));
            }
            Action::DrainComplete => {
                self.drained = true;
                self.send(Event::KmsgDrainComplete);
            }
            Action::End => return Ok(true),
        }
        Ok(false)
    }
}

fn prepare_out(out: &Path, state_dir: &Path, access_path: &Path) -> Result<(), ReplayError> {
    let marker = out.join(MARKER_FILE);
    let existing = state_dir.exists() || access_path.exists();
    if existing && !marker.is_file() {
        return Err(ReplayError::Invalid(format!(
            "{} has earlier output that this runner did not create (no {MARKER_FILE}), refusing to delete it; pass an empty directory or one made by replay",
            out.display()
        )));
    }
    if state_dir.exists() {
        fs::remove_dir_all(state_dir).map_err(io_err(state_dir))?;
    }
    if access_path.exists() {
        fs::remove_file(access_path).map_err(io_err(access_path))?;
    }
    crate::bundle::create_private_dir_all(state_dir).map_err(io_err(state_dir))?;
    fs::write(&marker, MARKER_BODY).map_err(io_err(&marker))
}

pub fn run_scenario(dir: &Path, out: &Path) -> Result<(), ReplayError> {
    let scenario = Scenario::load(dir)?;
    let steps = scenario.steps()?;
    let mut cfg = match &scenario.config {
        Some(rel) => {
            let path = resolve(dir, rel)?;
            let text = fs::read_to_string(&path).map_err(io_err(&path))?;
            Config::from_toml_str(&text)?
        }
        None => Config::default(),
    };
    cfg.period_ms = scenario.period_ms;

    let (node, environment) = bootstrap(dir, &scenario, &steps, &cfg)?;
    let state_dir = out.join(STATE_DIR);
    let access_path = out.join(ACCESS_LOG);
    prepare_out(out, &state_dir, &access_path)?;
    if let Some(seed) = &scenario.state_seed {
        copy_tree(&resolve(dir, seed)?, &state_dir)?;
    }
    let cursor = KmsgCursor::load(&state_dir);

    let writer = BundleWriter::new(state_dir.clone(), &cfg).map_err(io_err(&state_dir))?;
    writer
        .mark_interrupted_on_startup()
        .map_err(io_err(&state_dir))?;
    let redactor = Redactor::new(&cfg).map_err(ReplayError::Redact)?;
    let quarantine = Quarantine::new();
    writer.restore_quarantine(&node.boot_id, &quarantine);
    let engine = Engine::new(
        cfg.clone(),
        node,
        environment,
        writer,
        quarantine.clone(),
        redactor,
    );
    let clock = FakeClock::new(Stamp {
        mono_us: 0,
        wall_ms: scenario.start_wall_ms,
    });
    let drained = !scenario.backfill_until_drain;
    let mut runner = Runner {
        dir,
        scenario,
        cfg,
        clock,
        now_ms: 0,
        next_tick_ms: 0,
        engine,
        quarantine,
        inflight: InFlight::new(),
        roots: BTreeMap::new(),
        current_root: None,
        scan: ScanState::default(),
        drained,
        cursor,
        index: 0,
        access: String::new(),
    };
    if drained {
        runner.send(Event::KmsgDrainComplete);
    }
    for (index, step) in steps.iter().enumerate() {
        runner.index = index;
        runner.advance_to(step.at_ms);
        if runner.execute(step)? {
            break;
        }
    }
    let at = runner.clock.now();
    runner.engine.shutdown(at);
    fs::write(&access_path, runner.access).map_err(io_err(&access_path))
}
