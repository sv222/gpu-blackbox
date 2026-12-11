use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::{Display, Write as _};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::actors::supervisor::join_bounded;

const FILE_MODE: u32 = 0o644;

pub type IncidentKey = (String, Option<u32>, String);
pub type GpuKey = (String, String);

pub struct Sample<'a> {
    pub version: &'a str,
    pub incidents: &'a BTreeMap<IncidentKey, u64>,
    pub gpu_incidents: &'a BTreeMap<GpuKey, u64>,
    pub suppressed: &'a BTreeMap<String, u64>,
    pub followups: u64,
    pub incident_open: bool,
    pub last_incident_unix_s: &'a BTreeMap<String, i64>,
    pub quarantined_gpus: usize,
    pub sources: &'a [(String, bool)],
    pub warnings: u64,
    pub bundle_write_failures: u64,
}

pub fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn escape_help(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

struct Exposition(String);

impl Exposition {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl Display) {
        self.0.push_str(name);
        if !labels.is_empty() {
            self.0.push('{');
            for (index, (key, label)) in labels.iter().enumerate() {
                if index > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{key}=\"{}\"", escape_label_value(label));
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }
}

pub fn render(sample: &Sample<'_>) -> String {
    let mut out = Exposition(String::new());
    if !sample.incidents.is_empty() {
        out.family(
            "gpu_blackbox_incidents_total",
            "counter",
            "Incidents opened since the daemon started, by the kind and code of the first trigger and the fault class of the incident. Series for the default triggers start at 0.",
        );
        for ((kind, code, class), count) in sample.incidents {
            let code = code.map(|c| c.to_string()).unwrap_or_default();
            out.sample(
                "gpu_blackbox_incidents_total",
                &[
                    ("kind", kind.as_str()),
                    ("code", code.as_str()),
                    ("class", class.as_str()),
                ],
                count,
            );
        }
    }
    if !sample.gpu_incidents.is_empty() {
        out.family(
            "gpu_blackbox_gpu_incidents_total",
            "counter",
            "Incidents opened since the daemon started, by GPU and fault class. Series for the GPUs the daemon knows start at 0.",
        );
        for ((gpu, class), count) in sample.gpu_incidents {
            out.sample(
                "gpu_blackbox_gpu_incidents_total",
                &[("gpu", gpu.as_str()), ("class", class.as_str())],
                count,
            );
        }
    }
    if !sample.suppressed.is_empty() {
        out.family(
            "gpu_blackbox_suppressed_triggers_total",
            "counter",
            "Triggers that opened no incident because the hourly budget of their fault class was spent. Hardware triggers have no budget, so that series stays 0 unless the backfill cap or a restart limit dropped one.",
        );
        for (class, count) in sample.suppressed {
            out.sample(
                "gpu_blackbox_suppressed_triggers_total",
                &[("class", class.as_str())],
                count,
            );
        }
    }
    out.family(
        "gpu_blackbox_followups_total",
        "counter",
        "Repeated triggers that were recorded as follow-ups of an existing incident since the daemon started.",
    );
    out.sample("gpu_blackbox_followups_total", &[], sample.followups);
    out.family(
        "gpu_blackbox_incident_open",
        "gauge",
        "1 while an incident is open, else 0.",
    );
    out.sample(
        "gpu_blackbox_incident_open",
        &[],
        u8::from(sample.incident_open),
    );
    if !sample.last_incident_unix_s.is_empty() {
        out.family(
            "gpu_blackbox_last_incident_timestamp_seconds",
            "gauge",
            "Unix time when the last incident of a fault class opened. Read from the stored bundles at start, so a daemon restart keeps it.",
        );
        for (class, unix_s) in sample.last_incident_unix_s {
            out.sample(
                "gpu_blackbox_last_incident_timestamp_seconds",
                &[("class", class.as_str())],
                unix_s,
            );
        }
    }
    out.family(
        "gpu_blackbox_quarantined_gpus",
        "gauge",
        "GPUs the daemon does not query because of a quarantine.",
    );
    out.sample(
        "gpu_blackbox_quarantined_gpus",
        &[],
        sample.quarantined_gpus,
    );
    if !sample.sources.is_empty() {
        out.family(
            "gpu_blackbox_source_up",
            "gauge",
            "1 when an input source works, 0 when the daemon could not open it.",
        );
        for (source, up) in sample.sources {
            out.sample(
                "gpu_blackbox_source_up",
                &[("source", source.as_str())],
                u8::from(*up),
            );
        }
    }
    out.family(
        "gpu_blackbox_warnings",
        "gauge",
        "Warnings the daemon currently holds in memory.",
    );
    out.sample("gpu_blackbox_warnings", &[], sample.warnings);
    out.family(
        "gpu_blackbox_bundle_write_failures_total",
        "counter",
        "Failed bundle writes since the daemon started.",
    );
    out.sample(
        "gpu_blackbox_bundle_write_failures_total",
        &[],
        sample.bundle_write_failures,
    );
    out.family(
        "gpu_blackbox_build_info",
        "gauge",
        "Daemon version. The value is always 1.",
    );
    out.sample("gpu_blackbox_build_info", &[("version", sample.version)], 1);
    out.0
}

fn temp_path_of(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "metrics path has no file name")
    })?;
    let mut temp = OsString::from(".");
    temp.push(name);
    temp.push(".tmp");
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    Ok(dir.unwrap_or_else(|| Path::new(".")).join(temp))
}

pub fn write_textfile(path: &Path, text: &str) -> io::Result<()> {
    let temp = temp_path_of(path)?;
    let staged = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .and_then(|mut file| {
            file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
            file.write_all(text.as_bytes())
        });
    let result = staged.and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[derive(Default)]
struct SlotState {
    pending: Option<String>,
    closed: bool,
}

#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    wake: Condvar,
}

impl Slot {
    fn put(&self, text: Option<String>, close: bool) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if text.is_some() {
            state.pending = text;
        }
        state.closed |= close;
        self.wake.notify_one();
    }

    fn take(&self) -> (Option<String>, bool) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.pending.is_none() && !state.closed {
            state = self
                .wake
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        (state.pending.take(), state.closed)
    }
}

pub struct TextfileWriter {
    slot: Arc<Slot>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl TextfileWriter {
    pub fn spawn(path: PathBuf) -> io::Result<TextfileWriter> {
        let slot = Arc::new(Slot::default());
        let thread = {
            let slot = slot.clone();
            thread::Builder::new()
                .name("gbb-metrics".to_string())
                .spawn(move || write_loop(&path, &slot))?
        };
        Ok(TextfileWriter {
            slot,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn submit(&self, text: String) {
        self.slot.put(Some(text), false);
    }

    pub fn finish(&self, text: String, within: Duration) -> bool {
        self.slot.put(Some(text), true);
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match thread {
            Some(thread) => join_bounded(vec![thread], within) == 0,
            None => true,
        }
    }
}

impl Drop for TextfileWriter {
    fn drop(&mut self) {
        self.slot.put(None, true);
    }
}

fn write_loop(path: &Path, slot: &Slot) {
    let mut failed = false;
    loop {
        let (text, closed) = slot.take();
        if let Some(text) = text {
            match write_textfile(path, &text) {
                Ok(()) => {
                    if std::mem::take(&mut failed) {
                        tracing::info!(path = %path.display(), "metrics file written again");
                    }
                }
                Err(e) if !failed => {
                    failed = true;
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "cannot write the metrics file, retrying on every tick"
                    );
                }
                Err(_) => {}
            }
        }
        if closed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tempfile::TempDir;

    use super::*;

    static NO_INCIDENTS: BTreeMap<IncidentKey, u64> = BTreeMap::new();
    static NO_GPU_INCIDENTS: BTreeMap<GpuKey, u64> = BTreeMap::new();
    static NO_SUPPRESSED: BTreeMap<String, u64> = BTreeMap::new();
    static NO_LAST: BTreeMap<String, i64> = BTreeMap::new();

    fn sample_with<'a>(
        incidents: &'a BTreeMap<IncidentKey, u64>,
        sources: &'a [(String, bool)],
    ) -> Sample<'a> {
        Sample {
            version: "1.2.3",
            incidents,
            gpu_incidents: &NO_GPU_INCIDENTS,
            suppressed: &NO_SUPPRESSED,
            followups: 0,
            incident_open: false,
            last_incident_unix_s: &NO_LAST,
            quarantined_gpus: 0,
            sources,
            warnings: 0,
            bundle_write_failures: 0,
        }
    }

    fn quiet() -> String {
        render(&sample_with(&NO_INCIDENTS, &[]))
    }

    #[test]
    fn a_quiet_node_has_the_gauges_but_no_incident_counters() {
        let text = quiet();
        assert!(!text.contains("gpu_blackbox_incidents_total"), "{text}");
        assert!(
            !text.contains("gpu_blackbox_last_incident_timestamp_seconds"),
            "{text}"
        );
        assert!(text.contains("gpu_blackbox_incident_open 0\n"), "{text}");
        assert!(text.contains("gpu_blackbox_followups_total 0\n"), "{text}");
        assert!(text.contains("gpu_blackbox_quarantined_gpus 0\n"), "{text}");
        assert!(text.contains("gpu_blackbox_warnings 0\n"), "{text}");
        assert!(
            text.contains("gpu_blackbox_bundle_write_failures_total 0\n"),
            "{text}"
        );
        assert!(
            text.contains("gpu_blackbox_build_info{version=\"1.2.3\"} 1\n"),
            "{text}"
        );
    }

    #[test]
    fn every_family_has_help_and_type_before_its_samples() {
        let incidents = BTreeMap::from([(
            ("nvidia_xid".to_string(), Some(79), "hardware".to_string()),
            2,
        )]);
        let gpu_incidents =
            BTreeMap::from([(("0000:3b:00.0".to_string(), "hardware".to_string()), 2)]);
        let suppressed = BTreeMap::from([("application".to_string(), 4)]);
        let last = BTreeMap::from([("hardware".to_string(), 1_765_180_812)]);
        let sources = [("kmsg".to_string(), true)];
        let mut sample = sample_with(&incidents, &sources);
        sample.gpu_incidents = &gpu_incidents;
        sample.suppressed = &suppressed;
        sample.last_incident_unix_s = &last;
        let text = render(&sample);
        let mut declared = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert!(["counter", "gauge"].contains(&kind), "{line}");
                assert!(!declared.contains(&name), "{name} declared twice");
                declared.push(name);
            } else if !line.starts_with('#') {
                let name = line.split(['{', ' ']).next().unwrap();
                assert!(declared.contains(&name), "sample before TYPE: {line}");
            }
        }
        assert_eq!(declared.len(), 11, "{declared:?}");
        assert!(text.ends_with('\n'));
        for name in &declared {
            assert!(text.contains(&format!("# HELP {name} ")), "{name}");
        }
    }

    #[test]
    fn incident_counters_carry_kind_and_code() {
        let incidents = BTreeMap::from([
            (
                ("nvidia_xid".to_string(), Some(79), "hardware".to_string()),
                3,
            ),
            (
                (
                    "nvidia_xid".to_string(),
                    Some(154),
                    "informational".to_string(),
                ),
                1,
            ),
            (
                ("amd_ring_timeout".to_string(), None, "hardware".to_string()),
                2,
            ),
        ]);
        let text = render(&sample_with(&incidents, &[]));
        assert!(
            text.contains("gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"79\",class=\"hardware\"} 3\n"),
            "{text}"
        );
        assert!(
            text.contains("gpu_blackbox_incidents_total{kind=\"nvidia_xid\",code=\"154\",class=\"informational\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("gpu_blackbox_incidents_total{kind=\"amd_ring_timeout\",code=\"\",class=\"hardware\"} 2\n"),
            "{text}"
        );
        assert!(text.contains("# TYPE gpu_blackbox_incidents_total counter\n"));
    }

    #[test]
    fn gauges_reflect_the_sample() {
        let incidents = BTreeMap::new();
        let last = BTreeMap::from([("hardware".to_string(), 1_765_180_812)]);
        let sources = [
            ("kmsg".to_string(), true),
            ("nvml".to_string(), false),
            ("pmsg".to_string(), false),
        ];
        let mut sample = sample_with(&incidents, &sources);
        sample.incident_open = true;
        sample.last_incident_unix_s = &last;
        sample.quarantined_gpus = 2;
        sample.warnings = 7;
        sample.bundle_write_failures = 5;
        let text = render(&sample);
        for expected in [
            "gpu_blackbox_incident_open 1\n",
            "gpu_blackbox_last_incident_timestamp_seconds{class=\"hardware\"} 1765180812\n",
            "gpu_blackbox_quarantined_gpus 2\n",
            "gpu_blackbox_source_up{source=\"kmsg\"} 1\n",
            "gpu_blackbox_source_up{source=\"nvml\"} 0\n",
            "gpu_blackbox_source_up{source=\"pmsg\"} 0\n",
            "gpu_blackbox_warnings 7\n",
            "gpu_blackbox_bundle_write_failures_total 5\n",
        ] {
            assert!(text.contains(expected), "{expected} missing in\n{text}");
        }
    }

    #[test]
    fn label_values_escape_backslash_quote_and_newline() {
        assert_eq!(escape_label_value("plain"), "plain");
        assert_eq!(escape_label_value("a\\b"), "a\\\\b");
        assert_eq!(escape_label_value("say \"hi\""), "say \\\"hi\\\"");
        assert_eq!(escape_label_value("one\ntwo"), "one\\ntwo");
        assert_eq!(escape_label_value("\\\"\n"), "\\\\\\\"\\n");
        assert_eq!(escape_label_value("ünï \t"), "ünï \t");
    }

    #[test]
    fn hostile_label_values_never_break_the_line_format() {
        let incidents = BTreeMap::from([(
            ("a\"b\\c\nd".to_string(), Some(1), "hardware".to_string()),
            1,
        )]);
        let sources = [("so\"urce\nx".to_string(), true)];
        let mut sample = sample_with(&incidents, &sources);
        sample.version = "v\"1\\\n";
        let text = render(&sample);
        assert!(
            text.contains("gpu_blackbox_incidents_total{kind=\"a\\\"b\\\\c\\nd\",code=\"1\",class=\"hardware\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("gpu_blackbox_source_up{source=\"so\\\"urce\\nx\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("gpu_blackbox_build_info{version=\"v\\\"1\\\\\\n\"} 1\n"),
            "{text}"
        );
        for line in text.lines() {
            assert!(
                line.starts_with('#') || line.starts_with("gpu_blackbox_"),
                "stray line {line:?}"
            );
        }
    }

    #[test]
    fn write_textfile_creates_a_world_readable_file_and_leaves_no_temp() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("gpu_blackbox.prom");
        write_textfile(&path, "first\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        write_textfile(&path, "second\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["gpu_blackbox.prom"]);
    }

    #[test]
    fn write_textfile_ignores_the_umask_and_replaces_a_strict_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("m.prom");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        write_textfile(&path, "new").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn the_temp_file_sits_in_the_same_dir_and_is_not_a_prom_file() {
        let temp = temp_path_of(Path::new("/var/lib/node_exporter/gpu.prom")).unwrap();
        assert_eq!(temp, PathBuf::from("/var/lib/node_exporter/.gpu.prom.tmp"));
        let relative = temp_path_of(Path::new("gpu.prom")).unwrap();
        assert_eq!(relative, PathBuf::from("./.gpu.prom.tmp"));
        assert!(temp_path_of(Path::new("/")).is_err());
    }

    #[test]
    fn a_failed_write_keeps_the_old_file_and_removes_the_temp() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("m.prom");
        write_textfile(&path, "good\n").unwrap();
        let blocked = dir.path().join("sub");
        fs::create_dir(&blocked).unwrap();
        let target = blocked.join("m.prom");
        fs::create_dir(&target).unwrap();
        assert!(write_textfile(&target, "x").is_err());
        assert!(!blocked.join(".m.prom.tmp").exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), "good\n");
    }

    #[test]
    fn a_missing_directory_is_an_error_not_a_panic() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("absent").join("m.prom");
        assert!(write_textfile(&path, "x").is_err());
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_writer_thread_keeps_the_latest_text_and_flushes_on_finish() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("m.prom");
        let writer = TextfileWriter::spawn(path.clone()).unwrap();
        writer.submit("one\n".to_string());
        wait_for("first write", || fs::read_to_string(&path).is_ok());
        writer.submit("two\n".to_string());
        assert!(writer.finish("last\n".to_string(), Duration::from_secs(5)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "last\n");
    }

    #[test]
    fn a_stuck_textfile_never_blocks_the_caller() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("m.prom");
        let temp = temp_path_of(&path).unwrap();
        nix::unistd::mkfifo(&temp, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let writer = TextfileWriter::spawn(path).unwrap();
        let started = Instant::now();
        for i in 0..1000 {
            writer.submit(format!("sample {i}\n"));
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        let finished = Instant::now();
        assert!(!writer.finish("last\n".to_string(), Duration::from_millis(200)));
        assert!(finished.elapsed() < Duration::from_secs(2));
        let release = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&temp);
        drop(release);
    }

    fn wait_taken(slot: &Slot) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while slot
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .is_some()
        {
            assert!(Instant::now() < deadline, "the writer never took the text");
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn a_write_error_is_logged_once_and_the_recovery_once() {
        let dir = TempDir::new().unwrap();
        let target_dir = dir.path().join("later");
        let path = target_dir.join("m.prom");
        let slot = Arc::new(Slot::default());
        let feeder = {
            let slot = slot.clone();
            let target_dir = target_dir.clone();
            thread::spawn(move || {
                for text in ["a\n", "b\n", "c\n"] {
                    slot.put(Some(text.to_string()), false);
                    wait_taken(&slot);
                }
                fs::create_dir(&target_dir).unwrap();
                for text in ["d\n", "e\n"] {
                    slot.put(Some(text.to_string()), false);
                    wait_taken(&slot);
                }
                slot.put(None, true);
            })
        };
        let (_, log) = crate::testlog::capture(|| write_loop(&path, &slot));
        feeder.join().unwrap();
        assert_eq!(log.matches("cannot write").count(), 1, "{log}");
        assert_eq!(log.matches("written again").count(), 1, "{log}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "e\n");
    }
}
