use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::unistd::{AccessFlags, faccessat};

use crate::config::Config;
use crate::fs::RootFs;
use crate::guard::{Bounded, run_bounded};
use crate::kmsg::device::open_source;
use crate::nvml::nvml_device_count;

pub const DEFAULT_STATE_DIR: &str = "/var/lib/gpu-blackbox";

const DRM_DIR: &str = "/sys/class/drm";
const DEVCD_DIR: &str = "/sys/class/devcoredump";
const PROC_FD_PROBE: &str = "/proc/1/fd";
const COUNTER_SUFFIX: &str = "_err_count";
const TIMEOUT_DETAIL: &str = "timed out (driver read stuck)";
const TIMEOUT_FIX: &str = "check dmesg for GPU errors; the driver may need a reset";
const NOT_RUN_DETAIL: &str = "not run: timeout reached";
const NOT_RUN_FIX: &str = "raise --timeout, or fix the stuck check above first";
const PANIC_DETAIL: &str = "check panicked";
const KMSG_PERM_FIX: &str = "run as root or grant CAP_SYSLOG; check kernel.dmesg_restrict";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
    pub fix: Option<String>,
}

impl Check {
    fn pass(name: &'static str, detail: impl Into<String>) -> Check {
        Check {
            name,
            ok: true,
            detail: detail.into(),
            fix: None,
        }
    }

    fn fail(name: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Check {
        Check {
            name,
            ok: false,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
}

fn is_permission_denied(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
        || err.kind() == io::ErrorKind::PermissionDenied
}

fn kmsg_failure(err: &io::Error) -> Check {
    let fix = if is_permission_denied(err) {
        KMSG_PERM_FIX
    } else {
        "check kmsg_path in the config and that the kernel log device exists"
    };
    Check::fail("kmsg", err.to_string(), fix)
}

fn check_kmsg(fs: &dyn RootFs, cfg: &Config) -> Check {
    let path = cfg.kmsg_path.to_string_lossy().into_owned();
    let mut source = match open_source(fs, &path) {
        Ok(source) => source,
        Err(e) => return kmsg_failure(&e),
    };
    match source.next_record() {
        Ok(_) => Check::pass("kmsg", format!("{path} readable")),
        Err(e) => kmsg_failure(&e),
    }
}

fn check_proc_fd(fs: &dyn RootFs) -> Check {
    match fs.read_dir(PROC_FD_PROBE) {
        Ok(entries) => Check::pass(
            "proc_fd",
            format!("{PROC_FD_PROBE} readable ({} entries)", entries.len()),
        ),
        Err(e) => Check::fail(
            "proc_fd",
            format!("{PROC_FD_PROBE}: {e}"),
            "needs root or CAP_SYS_PTRACE",
        ),
    }
}

type NvmlProbe<'a> = &'a dyn Fn(Option<&Path>) -> Result<u32, String>;

fn check_nvml(cfg: &Config, probe: NvmlProbe) -> Check {
    match probe(cfg.nvml_lib.as_deref()) {
        Ok(count) => Check::pass("nvml", format!("loaded, {count} device(s)")),
        Err(reason) => Check::fail(
            "nvml",
            reason,
            "NVIDIA metrics are skipped; kmsg and /proc sources still work; set nvml_lib in the config if the library is not on the default search path",
        ),
    }
}

fn card_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("card")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn drm_cards(fs: &dyn RootFs) -> Vec<String> {
    fs.read_dir(DRM_DIR)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| card_number(n).is_some())
        .collect()
}

fn check_drm(cards: &[String]) -> Check {
    if cards.is_empty() {
        Check::fail(
            "drm",
            format!("no {DRM_DIR}/card* entries"),
            "load a GPU driver (amdgpu, nvidia-drm, i915) or ignore on nodes without DRM",
        )
    } else {
        Check::pass("drm", format!("{} card(s)", cards.len()))
    }
}

fn check_amdgpu_ras(fs: &dyn RootFs, cards: &[String]) -> Check {
    let count: usize = cards
        .iter()
        .filter_map(|card| fs.read_dir(&format!("{DRM_DIR}/{card}/device/ras")).ok())
        .map(|names| names.iter().filter(|n| n.ends_with(COUNTER_SUFFIX)).count())
        .sum();
    if count == 0 {
        Check::fail(
            "amdgpu_ras",
            format!("no *{COUNTER_SUFFIX} files"),
            "needs an AMD GPU with RAS support; ignore on other nodes",
        )
    } else {
        Check::pass("amdgpu_ras", format!("{count} counter file(s)"))
    }
}

fn check_devcoredump(fs: &dyn RootFs) -> Check {
    if fs.exists(DEVCD_DIR) {
        Check::pass("devcoredump", format!("{DEVCD_DIR} present"))
    } else {
        Check::fail(
            "devcoredump",
            format!("{DEVCD_DIR} missing"),
            "enable CONFIG_DEV_COREDUMP in the kernel",
        )
    }
}

fn check_pmsg(fs: &dyn RootFs, cfg: &Config) -> Check {
    let path = cfg.pmsg_path.to_string_lossy().into_owned();
    if !fs.exists(&path) {
        return Check::fail(
            "pmsg",
            format!("{path} missing"),
            "needs the pstore pmsg backend (CONFIG_PSTORE_PMSG and a ramoops region)",
        );
    }
    match fs.open_write_existing(&path) {
        Ok(_) => Check::pass("pmsg", format!("{path} writable")),
        Err(e) => Check::fail(
            "pmsg",
            format!("{path}: {e}"),
            "run as root or fix the device permissions",
        ),
    }
}

fn state_dir_check(dir: &Path) -> Check {
    let shown = dir.display();
    let mut probe = dir;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => break,
        }
    }
    if !probe.is_dir() {
        return Check::fail(
            "state_dir",
            format!("{} is not a directory", probe.display()),
            "use --state-dir with a writable directory",
        );
    }
    match faccessat(AT_FDCWD, probe, AccessFlags::W_OK, AtFlags::AT_EACCESS) {
        Ok(()) if probe == dir => Check::pass("state_dir", format!("{shown} writable")),
        Ok(()) => Check::pass("state_dir", format!("{shown} will be created")),
        Err(e) => Check::fail(
            "state_dir",
            format!("{}: {e}", probe.display()),
            "run as root or use --state-dir with a writable directory",
        ),
    }
}

pub type NvmlProbeFn = dyn Fn(Option<&Path>) -> Result<u32, String> + Send + Sync;

type Job = (&'static str, Box<dyn FnOnce() -> Check + Send>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub checks: Vec<Check>,
    pub timed_out: bool,
}

fn timed_out_check(name: &'static str) -> Check {
    Check::fail(name, TIMEOUT_DETAIL, TIMEOUT_FIX)
}

fn doctor_jobs(
    fs: Arc<dyn RootFs>,
    cfg: Arc<Config>,
    state_dir: PathBuf,
    probe: Arc<NvmlProbeFn>,
) -> Vec<Job> {
    let job = |name: &'static str, run: Box<dyn FnOnce() -> Check + Send>| -> Job { (name, run) };
    vec![
        job("kmsg", {
            let (fs, cfg) = (fs.clone(), cfg.clone());
            Box::new(move || check_kmsg(&*fs, &cfg))
        }),
        job("proc_fd", {
            let fs = fs.clone();
            Box::new(move || check_proc_fd(&*fs))
        }),
        job("nvml", {
            let cfg = cfg.clone();
            Box::new(move || check_nvml(&cfg, &*probe))
        }),
        job("drm", {
            let fs = fs.clone();
            Box::new(move || check_drm(&drm_cards(&*fs)))
        }),
        job("amdgpu_ras", {
            let fs = fs.clone();
            Box::new(move || check_amdgpu_ras(&*fs, &drm_cards(&*fs)))
        }),
        job("devcoredump", {
            let fs = fs.clone();
            Box::new(move || check_devcoredump(&*fs))
        }),
        job("pmsg", {
            let (fs, cfg) = (fs.clone(), cfg.clone());
            Box::new(move || check_pmsg(&*fs, &cfg))
        }),
        job("state_dir", Box::new(move || state_dir_check(&state_dir))),
    ]
}

fn run_jobs(jobs: Vec<Job>, timeout: Duration) -> Report {
    let deadline = Instant::now() + timeout;
    let mut checks = Vec::with_capacity(jobs.len());
    let mut timed_out = false;
    for (name, run) in jobs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            timed_out = true;
            checks.push(Check::fail(name, NOT_RUN_DETAIL, NOT_RUN_FIX));
            continue;
        }
        let check = match run_bounded(&format!("gbb-doctor-{name}"), left, run) {
            Bounded::Done(check) => check,
            Bounded::TimedOut => {
                timed_out = true;
                timed_out_check(name)
            }
            Bounded::Panicked => Check {
                name,
                ok: false,
                detail: PANIC_DETAIL.to_string(),
                fix: None,
            },
            Bounded::Failed(reason) => Check {
                name,
                ok: false,
                detail: reason,
                fix: None,
            },
        };
        checks.push(check);
    }
    Report { checks, timed_out }
}

fn doctor_probing(
    fs: Arc<dyn RootFs>,
    cfg: Arc<Config>,
    state_dir: PathBuf,
    probe: Arc<NvmlProbeFn>,
    timeout: Duration,
) -> Report {
    run_jobs(doctor_jobs(fs, cfg, state_dir, probe), timeout)
}

pub fn doctor_guarded(
    fs: Arc<dyn RootFs>,
    cfg: Arc<Config>,
    state_dir: PathBuf,
    timeout: Duration,
) -> Report {
    doctor_probing(fs, cfg, state_dir, Arc::new(nvml_device_count), timeout)
}

pub fn render_table(checks: &[Check]) -> String {
    let rows: Vec<[String; 4]> = std::iter::once([
        "NAME".to_string(),
        "OK".to_string(),
        "DETAIL".to_string(),
        "FIX".to_string(),
    ])
    .chain(checks.iter().map(|c| {
        [
            c.name.to_string(),
            if c.ok { "yes" } else { "no" }.to_string(),
            c.detail.clone(),
            c.fix.clone().unwrap_or_else(|| "-".to_string()),
        ]
    }))
    .collect();
    let widths: Vec<usize> = (0..3)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for row in &rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(&widths) {
            line.push_str(cell);
            line.push_str(&" ".repeat(width - cell.chars().count() + 2));
        }
        line.push_str(&row[3]);
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, mpsc};
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::fs::FixtureFs;

    fn basic_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenarios/_shared/roots/basic")
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    fn no_nvml(_lib: Option<&Path>) -> Result<u32, String> {
        Err("NVML init failed: test".to_string())
    }

    fn doctor_offline(fs: FixtureFs, cfg: &Config) -> Vec<Check> {
        doctor_probing(
            Arc::new(fs),
            Arc::new(cfg.clone()),
            PathBuf::from(DEFAULT_STATE_DIR),
            Arc::new(no_nvml),
            Duration::from_secs(30),
        )
        .checks
    }

    fn by_name<'a>(checks: &'a [Check], name: &str) -> &'a Check {
        checks.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn doctor_on_fixture_root() {
        let dir = TempDir::new().unwrap();
        copy_tree(&basic_root(), dir.path());
        fs::create_dir_all(dir.path().join("dev")).unwrap();
        fs::write(dir.path().join("dev/kmsg"), "6,1,100,-;hello\n").unwrap();
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let checks = doctor_offline(fx, &Config::default());
        let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            vec![
                "kmsg",
                "proc_fd",
                "nvml",
                "drm",
                "amdgpu_ras",
                "devcoredump",
                "pmsg",
                "state_dir"
            ]
        );
        assert!(by_name(&checks, "kmsg").ok);
        let nvml = by_name(&checks, "nvml");
        assert!(!nvml.ok);
        assert!(!nvml.detail.is_empty());
        assert!(!by_name(&checks, "pmsg").ok);
    }

    fn blocking_probe() -> (Arc<NvmlProbeFn>, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel::<()>();
        let rx = Mutex::new(rx);
        let probe = Arc::new(move |_lib: Option<&Path>| {
            let _ = rx.lock().unwrap().recv();
            Ok(1)
        });
        (probe, tx)
    }

    #[test]
    fn a_stuck_check_fails_with_the_timeout_text_and_the_rest_are_not_run() {
        let dir = TempDir::new().unwrap();
        copy_tree(&basic_root(), dir.path());
        fs::create_dir_all(dir.path().join("dev")).unwrap();
        fs::write(dir.path().join("dev/kmsg"), "6,1,100,-;hello\n").unwrap();
        let (probe, _keep_blocked) = blocking_probe();
        let started = Instant::now();
        let report = doctor_probing(
            Arc::new(FixtureFs::new(dir.path().to_path_buf())),
            Arc::new(Config::default()),
            dir.path().to_path_buf(),
            probe,
            Duration::from_secs(1),
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(report.timed_out);
        assert_eq!(report.checks.len(), 8);
        let nvml = by_name(&report.checks, "nvml");
        assert!(!nvml.ok);
        assert_eq!(nvml.detail, "timed out (driver read stuck)");
        assert_eq!(
            nvml.fix.as_deref(),
            Some("check dmesg for GPU errors; the driver may need a reset")
        );
        assert!(by_name(&report.checks, "kmsg").ok);
        for name in ["drm", "amdgpu_ras", "devcoredump", "pmsg", "state_dir"] {
            let check = by_name(&report.checks, name);
            assert!(!check.ok, "{name}");
            assert_eq!(check.detail, "not run: timeout reached", "{name}");
        }
    }

    #[test]
    fn the_timeout_is_a_total_deadline() {
        let slow: Job = (
            "slow",
            Box::new(|| {
                thread::sleep(Duration::from_millis(600));
                Check::pass("slow", "done")
            }),
        );
        let quick: Job = ("quick", Box::new(|| Check::pass("quick", "done")));
        let report = run_jobs(vec![slow, quick], Duration::from_millis(300));
        assert!(report.timed_out);
        assert_eq!(report.checks[0].detail, "timed out (driver read stuck)");
        assert_eq!(report.checks[1].detail, "not run: timeout reached");
        let roomy: Job = ("quick", Box::new(|| Check::pass("quick", "done")));
        assert!(!run_jobs(vec![roomy], Duration::from_secs(5)).timed_out);
    }

    #[test]
    fn a_panicking_check_fails_without_a_driver_fix() {
        let boom: Job = ("boom", Box::new(|| panic!("boom")));
        let after: Job = ("after", Box::new(|| Check::pass("after", "done")));
        let report = run_jobs(vec![boom, after], Duration::from_secs(5));
        assert!(!report.timed_out);
        assert!(!report.checks[0].ok);
        assert_eq!(report.checks[0].detail, "check panicked");
        assert_eq!(report.checks[0].fix, None);
        assert!(report.checks[1].ok);
    }

    #[test]
    fn a_finished_run_is_not_marked_timed_out() {
        let dir = TempDir::new().unwrap();
        let report = doctor_probing(
            Arc::new(FixtureFs::new(dir.path().to_path_buf())),
            Arc::new(Config::default()),
            dir.path().to_path_buf(),
            Arc::new(no_nvml),
            Duration::from_secs(30),
        );
        assert!(!report.timed_out);
        assert_eq!(report.checks.len(), 8);
    }

    fn file_set(root: &Path) -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                out.push(path.clone());
                if path.is_dir() {
                    walk(&path, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(root, &mut out);
        out.sort();
        out
    }

    #[test]
    fn doctor_never_creates_files_in_the_root() {
        let dir = TempDir::new().unwrap();
        copy_tree(&basic_root(), dir.path());
        fs::create_dir_all(dir.path().join("dev")).unwrap();
        fs::write(dir.path().join("dev/kmsg"), "6,1,100,-;hello\n").unwrap();
        fs::write(dir.path().join("dev/pmsg0.rdev"), "249:0\n").unwrap();
        let before = file_set(dir.path());
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let checks = doctor_offline(fx, &Config::default());
        assert!(by_name(&checks, "pmsg").ok);
        assert_eq!(file_set(dir.path()), before);
        assert!(!dir.path().join("dev/pmsg0").exists());
    }

    #[test]
    fn pmsg_check_fails_when_the_device_is_missing() {
        let dir = TempDir::new().unwrap();
        let before = file_set(dir.path());
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let check = check_pmsg(&fx, &Config::default());
        assert!(!check.ok);
        assert_eq!(file_set(dir.path()), before);
    }

    #[test]
    fn nvml_check_reports_load_failure_reason() {
        let check = check_nvml(&Config::default(), &no_nvml);
        assert!(!check.ok);
        assert!(check.detail.contains("NVML init failed"));
        assert!(check.fix.is_some());
    }

    #[test]
    fn nvml_check_passes_with_device_count_and_forwards_configured_lib() {
        let cfg = Config {
            nvml_lib: Some(PathBuf::from("/opt/libnvidia-ml.so.1")),
            ..Config::default()
        };
        let probe = |lib: Option<&Path>| {
            assert_eq!(lib, Some(Path::new("/opt/libnvidia-ml.so.1")));
            Ok(2)
        };
        let check = check_nvml(&cfg, &probe);
        assert!(check.ok);
        assert_eq!(check.detail, "loaded, 2 device(s)");
    }

    #[test]
    fn missing_kmsg_is_not_ok() {
        let fx = FixtureFs::new(basic_root());
        let checks = doctor_offline(fx, &Config::default());
        let kmsg = by_name(&checks, "kmsg");
        assert!(!kmsg.ok);
        assert!(kmsg.fix.is_some());
    }

    #[test]
    fn eperm_on_kmsg_names_the_fix() {
        let err = std::io::Error::from_raw_os_error(libc::EPERM);
        let check = kmsg_failure(&err);
        assert!(!check.ok);
        assert_eq!(
            check.fix.as_deref(),
            Some("run as root or grant CAP_SYSLOG; check kernel.dmesg_restrict")
        );
    }

    #[test]
    fn drm_and_ras_counts() {
        let dir = TempDir::new().unwrap();
        for card in ["card0", "card1"] {
            let ras = dir.path().join(format!("sys/class/drm/{card}/device/ras"));
            fs::create_dir_all(&ras).unwrap();
            fs::write(ras.join("umc_err_count"), "ue: 0\nce: 0\n").unwrap();
            fs::write(ras.join("gfx_err_count"), "ue: 0\nce: 0\n").unwrap();
            fs::write(ras.join("features"), "x\n").unwrap();
        }
        fs::create_dir_all(dir.path().join("sys/class/drm/card0-DP-1")).unwrap();
        fs::create_dir_all(dir.path().join("sys/class/devcoredump")).unwrap();
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let checks = doctor_offline(fx, &Config::default());
        let drm = by_name(&checks, "drm");
        assert!(drm.ok);
        assert!(drm.detail.starts_with('2'));
        let ras = by_name(&checks, "amdgpu_ras");
        assert!(ras.ok);
        assert!(ras.detail.starts_with('4'));
        assert!(by_name(&checks, "devcoredump").ok);
    }

    #[test]
    fn state_dir_writable_and_missing() {
        let dir = TempDir::new().unwrap();
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let cfg = Config::default();
        let ok = state_dir_check(dir.path());
        assert!(ok.ok);
        let missing = state_dir_check(&dir.path().join("nope/deeper"));
        assert!(missing.ok);
        let file = dir.path().join("plain");
        fs::write(&file, "x").unwrap();
        assert!(!state_dir_check(&file).ok);
        let checks = doctor_probing(
            Arc::new(fx),
            Arc::new(cfg),
            dir.path().to_path_buf(),
            Arc::new(no_nvml),
            Duration::from_secs(30),
        )
        .checks;
        assert!(by_name(&checks, "state_dir").ok);
    }

    #[test]
    fn table_is_aligned() {
        let checks = vec![
            Check {
                name: "kmsg",
                ok: true,
                detail: "readable".into(),
                fix: None,
            },
            Check {
                name: "amdgpu_ras",
                ok: false,
                detail: "0 counters".into(),
                fix: Some("none".into()),
            },
        ];
        let table = render_table(&checks);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("NAME"));
        let fix_col = lines[0].find("FIX").unwrap();
        assert_eq!(lines[2].find("none"), Some(fix_col));
        assert_eq!(lines[1].find('-'), Some(fix_col));
        assert!(lines.iter().all(|l| !l.ends_with(' ')));
    }
}
