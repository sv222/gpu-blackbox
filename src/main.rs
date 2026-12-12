use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

use gpu_blackbox::clock::{Clock, RealClock};
use gpu_blackbox::config::Config;
use gpu_blackbox::core::redact::Redactor;
use gpu_blackbox::core::ring::{Phase, RingEntry};
use gpu_blackbox::daemon::{RunOpts, run};
use gpu_blackbox::doctor::{DEFAULT_STATE_DIR, doctor_guarded, render_table};
use gpu_blackbox::event::Part;
use gpu_blackbox::fs::{FixtureFs, RealFs, RootFs};
use gpu_blackbox::guard::{Bounded, DEFAULT_TIMEOUT_SECONDS, STUCK_EXIT_CODE, run_bounded};
use gpu_blackbox::history::summary::{render_json, render_text, summarize};
use gpu_blackbox::history::{self, DEFAULT_DAYS};
use gpu_blackbox::quarantine::{InFlight, Quarantine};
use gpu_blackbox::replay::run_scenario;
use gpu_blackbox::report::npd::{self, DEFAULT_SINCE_SECONDS, Verdict};
use gpu_blackbox::report::{self, render::render_markdown};
use gpu_blackbox::scan::devices::{Majors, parse_proc_devices};
use gpu_blackbox::scan::nvidia::read_nvidia;
use gpu_blackbox::scan::proc::{ScanCtx, scan_processes};
use gpu_blackbox::scan::ras::read_ras;
use gpu_blackbox::schema::schema_json;

const SIGNAL_POLL_MS: u64 = 25;

static TERMINATED: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(name = "gpu-blackbox", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct Source {
    #[arg(
        long,
        default_value = "/",
        help = "Read this directory as the root of the node"
    )]
    root: PathBuf,
    #[arg(long, hide = true)]
    fixture_fs: bool,
    #[arg(long, help = "Config file (default /etc/gpu-blackbox/config.toml)")]
    config: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Md,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum HistoryFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum NpdClassArg {
    Hardware,
    Application,
}

#[derive(Subcommand)]
enum Command {
    #[command(
        about = "Run the daemon: keep a ring of node snapshots and write a bundle when a GPU faults"
    )]
    Run {
        #[command(flatten)]
        source: Source,
        #[arg(long, default_value = DEFAULT_STATE_DIR, help = "Where bundles are written")]
        state_dir: PathBuf,
    },
    #[command(about = "Check each data source on this node and print what to fix")]
    Doctor {
        #[command(flatten)]
        source: Source,
        #[arg(long, default_value = DEFAULT_STATE_DIR, help = "State dir to check")]
        state_dir: PathBuf,
        #[arg(long, value_name = "SECONDS", help = "Total time for all checks", default_value_t = DEFAULT_TIMEOUT_SECONDS, value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
    },
    #[command(about = "Print one redacted node snapshot as JSON")]
    Snapshot {
        #[command(flatten)]
        source: Source,
        #[arg(long, value_name = "SECONDS", help = "Stop after this time if a driver read is stuck", default_value_t = DEFAULT_TIMEOUT_SECONDS, value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
    },
    #[command(about = "Print the JSON Schema of incident.json")]
    Schema,
    #[command(
        about = "Replay a recorded scenario with no GPU and no root, and write the bundle it would write"
    )]
    Replay {
        #[arg(value_name = "SCENARIO_DIR", help = "Directory with scenario.toml")]
        scenario_dir: PathBuf,
        #[arg(long, help = "Directory for the output (state/ and access.log)")]
        out: PathBuf,
    },
    #[command(about = "Turn one incident bundle into a postmortem")]
    Report {
        #[arg(
            value_name = "BUNDLE_DIR",
            help = "Bundle directory with incident.json"
        )]
        bundle_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = ReportFormat::Md, help = "Output format")]
        format: ReportFormat,
        #[arg(long, help = "Write to this file instead of stdout")]
        out: Option<PathBuf>,
    },
    #[command(
        about = "Show which GPU keeps failing across boots, with a verdict replace, watch or ok"
    )]
    History {
        #[arg(long, default_value = DEFAULT_STATE_DIR, help = "State dir of the daemon")]
        state_dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_DAYS, help = "Look back this many days")]
        days: u64,
        #[arg(long, value_enum, default_value_t = HistoryFormat::Text, help = "Output format")]
        format: HistoryFormat,
    },
    #[command(about = "Print one line for node-problem-detector: exit 0 ok, 1 fault, 2 unknown")]
    NpdCheck {
        #[arg(long, default_value = DEFAULT_STATE_DIR, help = "State dir of the daemon")]
        state_dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SINCE_SECONDS, help = "Look back this many seconds")]
        since: u64,
        #[arg(long, value_enum, default_value_t = NpdClassArg::Hardware, help = "Fault class to report: hardware or application")]
        class: NpdClassArg,
    },
}

impl Source {
    fn check_root(&self) -> Result<(), String> {
        if self.root.is_dir() {
            return Ok(());
        }
        Err(format!(
            "--root {}: not a directory. Pass an existing directory, or leave --root out to read the host at /",
            self.root.display()
        ))
    }

    fn open(&self) -> Result<(Arc<dyn RootFs>, Config), String> {
        self.check_root()?;
        let cfg = Config::load(self.config.as_deref()).map_err(|e| e.to_string())?;
        let fs: Arc<dyn RootFs> = if self.fixture_fs {
            Arc::new(FixtureFs::new(self.root.clone()))
        } else {
            Arc::new(RealFs::new(self.root.clone()))
        };
        Ok((fs, cfg))
    }
}

fn snapshot_entry(fs: &dyn RootFs, cfg: &Config, clock: &dyn Clock) -> RingEntry {
    let quarantine = Quarantine::new();
    let inflight = InFlight::new();
    let majors = fs
        .read_to_string("/proc/devices", 65_536)
        .map(|text| parse_proc_devices(&text))
        .unwrap_or_else(|_| Majors::default());
    let table = read_nvidia(fs, &quarantine, &inflight, None);
    let minors = table.as_ref().map(|t| t.minors()).unwrap_or_default();
    let mut cmdline_cache = BTreeMap::new();
    let mut env_cache = BTreeMap::new();
    let procs = scan_processes(&mut ScanCtx {
        fs,
        majors: &majors,
        nvidia_minors: &minors,
        quarantine: &quarantine,
        inflight: &inflight,
        cmdline_cache: &mut cmdline_cache,
        env_allowlist: &cfg.env_allowlist,
        env_cache: &mut env_cache,
        read_cap: cfg.read_cap_bytes as usize,
    });
    let ras = read_ras(fs, &quarantine, &inflight);
    RingEntry {
        seq: 0,
        at: clock.now(),
        phase: Phase::Pre,
        procs: Part::Fresh {
            data: procs,
            age_ms: 0,
        },
        nvidia: match table {
            Some(data) => Part::Fresh { data, age_ms: 0 },
            None => Part::Missing,
        },
        ras: Part::Fresh {
            data: ras,
            age_ms: 0,
        },
        telemetry: Part::Missing,
    }
}

fn exit_now(code: u8) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    unsafe { libc::_exit(i32::from(code)) }
}

fn run_doctor(source: &Source, state_dir: &Path, timeout: u64) -> Result<ExitCode, String> {
    let (fs, cfg) = source.open()?;
    let report = doctor_guarded(
        fs,
        Arc::new(cfg),
        state_dir.to_path_buf(),
        Duration::from_secs(timeout),
    );
    print!("{}", render_table(&report.checks));
    if report.timed_out {
        exit_now(STUCK_EXIT_CODE);
    }
    let kmsg_ok = report.checks.iter().any(|c| c.name == "kmsg" && c.ok);
    Ok(if kmsg_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn run_snapshot(source: &Source, timeout: u64) -> Result<ExitCode, String> {
    let (fs, cfg) = source.open()?;
    let redactor =
        Redactor::new(&cfg).map_err(|e| format!("invalid redact_extra in the config: {e}"))?;
    let work = move || -> Result<String, String> {
        let entry = snapshot_entry(fs.as_ref(), &cfg, &RealClock);
        let entry = redactor.redact_entry(&entry, &mut BTreeMap::new());
        serde_json::to_string(&entry).map_err(|e| e.to_string())
    };
    match run_bounded("gbb-snapshot", Duration::from_secs(timeout), work) {
        Bounded::Done(text) => {
            println!("{}", text?);
            Ok(ExitCode::SUCCESS)
        }
        Bounded::TimedOut => {
            eprintln!("snapshot timed out after {timeout} s: a GPU driver read is stuck");
            exit_now(STUCK_EXIT_CODE)
        }
        Bounded::Panicked => Err("the snapshot worker panicked".to_string()),
        Bounded::Failed(reason) => Err(reason),
    }
}

fn run_replay(scenario_dir: &std::path::Path, out: &std::path::Path) -> Result<ExitCode, String> {
    run_scenario(scenario_dir, out).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

fn run_report(
    bundle_dir: &Path,
    format: ReportFormat,
    out: Option<&Path>,
) -> Result<ExitCode, String> {
    let loaded = report::load(bundle_dir).map_err(|e| e.to_string())?;
    let text = match format {
        ReportFormat::Md => render_markdown(&loaded),
        ReportFormat::Json => report::render_json(&loaded),
    };
    match out {
        Some(path) => {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| {
                    format!(
                        "cannot write {}: {e}; check that the directory exists and is writable",
                        path.display()
                    )
                })?;
            file.write_all(text.as_bytes()).map_err(|e| {
                format!(
                    "cannot write {}: {e}; check that the disk has free space",
                    path.display()
                )
            })?;
        }
        None => print!("{text}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn run_npd_check(state_dir: &Path, since: u64, class: NpdClassArg) -> Result<ExitCode, String> {
    let now_ms = RealClock.now().wall_ms;
    let boot_id = npd::current_boot_id();
    let class = match class {
        NpdClassArg::Hardware => npd::NpdClass::Hardware,
        NpdClassArg::Application => npd::NpdClass::Application,
    };
    let verdict = npd::check_class_at(
        state_dir,
        since,
        now_ms,
        boot_id.as_deref(),
        class,
        npd::boot_started_ms(now_ms),
    );
    println!("{}", verdict.line());
    if let Verdict::Unknown(why) = &verdict {
        eprintln!("npd-check: {}", npd::unknown_detail(state_dir, why));
    }
    Ok(ExitCode::from(verdict.exit_code()))
}

fn run_history(state_dir: &Path, days: u64, format: HistoryFormat) -> Result<ExitCode, String> {
    let loaded = history::load(state_dir)?;
    let summary = summarize(&loaded, days, RealClock.now().wall_ms);
    match format {
        HistoryFormat::Text => print!("{}", render_text(&summary)),
        HistoryFormat::Json => print!("{}", render_json(&summary)),
    }
    Ok(if summary.any_replace() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

extern "C" fn on_terminate(_signal: libc::c_int) {
    TERMINATED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() -> Result<(), String> {
    let terminate = SigAction::new(
        SigHandler::Handler(on_terminate),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    let ignore = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
    for (signal, action) in [
        (Signal::SIGTERM, &terminate),
        (Signal::SIGINT, &terminate),
        (Signal::SIGHUP, &ignore),
    ] {
        unsafe { sigaction(signal, action) }
            .map_err(|e| format!("cannot install the {signal} handler: {e}"))?;
    }
    Ok(())
}

fn forward_termination(stop: Arc<AtomicBool>) -> Result<(), String> {
    thread::Builder::new()
        .name("gbb-signals".to_string())
        .spawn(move || {
            while !TERMINATED.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(SIGNAL_POLL_MS));
            }
            stop.store(true, Ordering::SeqCst);
        })
        .map(|_| ())
        .map_err(|e| format!("cannot start the signal thread: {e}"))
}

fn run_daemon(source: &Source, state_dir: &Path) -> Result<ExitCode, String> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    source.check_root()?;
    install_signal_handlers()?;
    let stop = Arc::new(AtomicBool::new(false));
    forward_termination(stop.clone())?;
    let opts = RunOpts {
        root: source.root.clone(),
        state_dir: state_dir.to_path_buf(),
        config: source.config.clone(),
        fixture: source.fixture_fs,
    };
    run(opts, stop).map_err(|e| e.to_string())?;
    std::process::exit(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Run { source, state_dir }) => run_daemon(&source, &state_dir),
        Some(Command::Doctor {
            source,
            state_dir,
            timeout,
        }) => run_doctor(&source, &state_dir, timeout),
        Some(Command::Snapshot { source, timeout }) => run_snapshot(&source, timeout),
        Some(Command::Replay { scenario_dir, out }) => run_replay(&scenario_dir, &out),
        Some(Command::Report {
            bundle_dir,
            format,
            out,
        }) => run_report(&bundle_dir, format, out.as_deref()),
        Some(Command::NpdCheck {
            state_dir,
            since,
            class,
        }) => run_npd_check(&state_dir, since, class),
        Some(Command::History {
            state_dir,
            days,
            format,
        }) => run_history(&state_dir, days, format),
        Some(Command::Schema) => {
            print!("{}", schema_json());
            Ok(ExitCode::SUCCESS)
        }
        None => {
            let _ = Cli::command().print_help();
            println!();
            Ok(ExitCode::from(2))
        }
    };
    result.unwrap_or_else(|message| {
        eprintln!("error: {message}");
        ExitCode::from(2)
    })
}
