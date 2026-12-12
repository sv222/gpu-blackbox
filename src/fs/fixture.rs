use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::RootFs;

const MAX_KEPT_ACCESSES: usize = 65_536;

struct AccessLog {
    total: usize,
    kept: VecDeque<String>,
    recording: bool,
    sink: Option<File>,
}

impl AccessLog {
    fn new(recording: bool, sink: Option<File>) -> Self {
        AccessLog {
            total: 0,
            kept: VecDeque::new(),
            recording,
            sink,
        }
    }
}

pub struct FixtureFs {
    root: PathBuf,
    log: Mutex<AccessLog>,
}

fn not_found(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("fixture has no entry for {path}"),
    )
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

fn decode(name: &str) -> String {
    name.replace("%3A", ":")
}

fn parse_rdev(text: &str) -> io::Result<Option<(u32, u32)>> {
    let (major, minor) = text
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("bad rdev"))?;
    let major: u32 = major.parse().map_err(|_| invalid("bad major"))?;
    let minor: u32 = minor.parse().map_err(|_| invalid("bad minor"))?;
    if major == 0 && minor == 0 {
        Ok(None)
    } else {
        Ok(Some((major, minor)))
    }
}

struct FdEntry {
    number: String,
    rdev: String,
    target: String,
}

impl FixtureFs {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            log: Mutex::new(AccessLog::new(true, None)),
        }
    }

    pub fn unlogged(root: PathBuf) -> Self {
        Self {
            root,
            log: Mutex::new(AccessLog::new(false, None)),
        }
    }

    pub fn with_access_log(root: PathBuf, path: &Path) -> io::Result<Self> {
        let sink = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            root,
            log: Mutex::new(AccessLog::new(true, Some(sink))),
        })
    }

    fn log(&self) -> std::sync::MutexGuard<'_, AccessLog> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn access_mark(&self) -> usize {
        self.log().total
    }

    pub fn accesses_since(&self, mark: usize) -> Vec<String> {
        let log = self.log();
        let first = log.total - log.kept.len();
        log.kept
            .iter()
            .skip(mark.saturating_sub(first))
            .cloned()
            .collect()
    }

    fn record(&self, entry: String) {
        let mut log = self.log();
        if !log.recording {
            return;
        }
        let index = log.total;
        if let Some(sink) = log.sink.as_mut() {
            let _ = sink.write_all(format!("{index} {entry}\n").as_bytes());
        }
        log.total += 1;
        if log.kept.len() == MAX_KEPT_ACCESSES {
            log.kept.pop_front();
        }
        log.kept.push_back(entry);
    }

    fn encoded(&self, path: &str) -> PathBuf {
        let mut p = self.root.clone();
        for part in path.split('/').filter(|s| !s.is_empty()) {
            p.push(part.replace(':', "%3A"));
        }
        p
    }

    fn suffixed(&self, path: &str, suffix: &str) -> PathBuf {
        let mut os = self.encoded(path).into_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }

    fn split_parent(path: &str) -> Option<(&str, &str)> {
        let trimmed = path.trim_end_matches('/');
        trimmed.rsplit_once('/')
    }

    fn fd_entries(&self, fd_dir: &str) -> Option<io::Result<Vec<FdEntry>>> {
        let (parent, name) = Self::split_parent(fd_dir)?;
        if name != "fd" {
            return None;
        }
        let file = self.suffixed(&format!("{parent}/fd"), ".links");
        if !file.is_file() {
            return None;
        }
        Some(fs::read_to_string(file).and_then(|text| {
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let mut it = l.splitn(3, ' ');
                    match (it.next(), it.next(), it.next()) {
                        (Some(n), Some(r), Some(t)) => Ok(FdEntry {
                            number: n.to_string(),
                            rdev: r.to_string(),
                            target: t.to_string(),
                        }),
                        _ => Err(invalid("bad fd.links line")),
                    }
                })
                .collect()
        }))
    }

    fn fd_entry(&self, path: &str) -> Option<io::Result<FdEntry>> {
        let (dir, number) = Self::split_parent(path)?;
        let entries = self.fd_entries(dir)?;
        Some(entries.and_then(|list| {
            list.into_iter()
                .find(|e| e.number == number)
                .ok_or_else(|| not_found(path))
        }))
    }

    fn read_capped(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        File::open(self.encoded(path))?
            .take(cap as u64)
            .read_to_end(&mut buf)?;
        Ok(buf)
    }
}

impl RootFs for FixtureFs {
    fn read_to_string(&self, path: &str, cap: usize) -> io::Result<String> {
        self.record(path.to_string());
        let bytes = self.read_capped(path, cap)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
        self.record(path.to_string());
        self.read_capped(path, cap)
    }

    fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
        self.record(path.to_string());
        if let Some(entries) = self.fd_entries(path) {
            let mut names: Vec<String> = entries?.into_iter().map(|e| e.number).collect();
            names.sort();
            return Ok(names);
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(self.encoded(path))? {
            let raw = entry?.file_name().to_string_lossy().into_owned();
            let name = if let Some(base) = raw.strip_suffix(".links") {
                base.to_string()
            } else if let Some(base) = raw.strip_suffix(".link") {
                base.to_string()
            } else if let Some(base) = raw.strip_suffix(".rdev") {
                base.to_string()
            } else {
                raw
            };
            names.push(decode(&name));
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        self.record(path.to_string());
        if let Some(entry) = self.fd_entry(path) {
            return Ok(entry?.target);
        }
        let text = fs::read_to_string(self.suffixed(path, ".link"))?;
        Ok(text.trim_end_matches('\n').to_string())
    }

    fn stat_rdev(&self, path: &str) -> io::Result<Option<(u32, u32)>> {
        self.record(format!("stat:{path}"));
        if let Some(entry) = self.fd_entry(path) {
            return parse_rdev(&entry?.rdev);
        }
        match fs::read_to_string(self.suffixed(path, ".rdev")) {
            Ok(text) => parse_rdev(&text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn stat_file_id(&self, path: &str) -> io::Result<(u64, u64)> {
        self.record(format!("id:{path}"));
        Err(not_found(path))
    }

    fn exists(&self, path: &str) -> bool {
        self.record(path.to_string());
        self.encoded(path).exists()
            || self.suffixed(path, ".link").exists()
            || self.suffixed(path, ".links").exists()
            || self.suffixed(path, ".rdev").exists()
            || matches!(self.fd_entry(path), Some(Ok(_)))
    }

    fn is_char_device(&self, path: &str) -> bool {
        matches!(self.stat_rdev(path), Ok(Some(_)))
    }

    fn open_read(&self, path: &str) -> io::Result<File> {
        self.record(path.to_string());
        let plain = self.encoded(path);
        if !plain.exists() && self.suffixed(path, ".rdev").is_file() {
            return File::open("/dev/null");
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(self.encoded(path))
    }

    fn open_rw(&self, path: &str) -> io::Result<File> {
        self.record(format!("rw:{path}"));
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.encoded(path))
    }

    fn open_append(&self, path: &str) -> io::Result<File> {
        self.record(format!("append:{path}"));
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.encoded(path))
    }

    fn open_write_existing(&self, path: &str) -> io::Result<File> {
        self.record(format!("write:{path}"));
        let plain = self.encoded(path);
        if !plain.exists() && self.suffixed(path, ".rdev").is_file() {
            return OpenOptions::new().write(true).open("/dev/null");
        }
        OpenOptions::new().write(true).open(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FixtureFs, RootFs};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn put(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    #[test]
    fn colon_paths_are_percent_encoded() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "sys/bus/pci/devices/0000%3A3b%3A00.0/vendor",
            "0x10de\n",
        );
        let fx = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(
            fx.read_to_string("/sys/bus/pci/devices/0000:3b:00.0/vendor", 4096)
                .unwrap(),
            "0x10de\n"
        );
    }

    #[test]
    fn fd_links_answer_read_dir_read_link_and_rdev() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "proc/42/fd.links",
            "3 226:128 /dev/dri/renderD128\n7 0:0 socket:[991]\n",
        );
        let fx = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(fx.read_dir("/proc/42/fd").unwrap(), vec!["3", "7"]);
        assert_eq!(
            fx.read_link("/proc/42/fd/3").unwrap(),
            "/dev/dri/renderD128"
        );
        assert_eq!(fx.stat_rdev("/proc/42/fd/3").unwrap(), Some((226, 128)));
        assert_eq!(fx.stat_rdev("/proc/42/fd/7").unwrap(), None);
    }

    #[test]
    fn link_files_answer_read_link_and_read_dir() {
        let dir = TempDir::new().unwrap();
        let target = "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0";
        put(dir.path(), "sys/dev/char/226%3A128/device.link", target);
        let fx = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(
            fx.read_link("/sys/dev/char/226:128/device").unwrap(),
            target
        );
        assert_eq!(
            fx.read_dir("/sys/dev/char/226:128").unwrap(),
            vec!["device"]
        );
    }

    #[test]
    fn access_log_keeps_a_bounded_tail_and_counts_every_access() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let total = super::MAX_KEPT_ACCESSES * 3 + 7;
        for _ in 0..total {
            fx.read_to_string("/a", 10).unwrap();
        }
        assert_eq!(fx.access_mark(), total);
        assert_eq!(fx.log().kept.len(), super::MAX_KEPT_ACCESSES);
        assert_eq!(fx.accesses_since(0).len(), super::MAX_KEPT_ACCESSES);
        assert_eq!(fx.accesses_since(total - 2), vec!["/a", "/a"]);
        assert!(fx.accesses_since(total).is_empty());
    }

    #[test]
    fn access_marks_taken_before_the_tail_window_still_work() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        put(dir.path(), "b", "2");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        fx.read_to_string("/a", 10).unwrap();
        let mark = fx.access_mark();
        for _ in 0..super::MAX_KEPT_ACCESSES {
            fx.read_to_string("/a", 10).unwrap();
        }
        fx.read_to_string("/b", 10).unwrap();
        let since = fx.accesses_since(mark);
        assert_eq!(since.len(), super::MAX_KEPT_ACCESSES);
        assert_eq!(since.last().map(String::as_str), Some("/b"));
    }

    #[test]
    fn unlogged_fixture_keeps_nothing() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        let fx = FixtureFs::unlogged(dir.path().to_path_buf());
        for _ in 0..1000 {
            fx.read_to_string("/a", 10).unwrap();
        }
        assert_eq!(fx.access_mark(), 0);
        assert!(fx.log().kept.is_empty());
        assert!(fx.accesses_since(0).is_empty());
    }

    #[test]
    fn open_read_logs_access() {
        use std::io::Read;
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/k%3Ax", "hello");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let mark = fx.access_mark();
        let mut body = String::new();
        fx.open_read("/dev/k:x")
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        assert_eq!(body, "hello");
        assert_eq!(fx.accesses_since(mark), vec!["/dev/k:x"]);
    }

    #[test]
    fn rdev_only_entry_is_listed_by_read_dir() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/nvidia0.rdev", "195:0\n");
        put(dir.path(), "dev/null", "");
        put(dir.path(), "dev/k%3Ax.rdev", "1:3\n");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(fx.read_dir("/dev").unwrap(), vec!["k:x", "null", "nvidia0"]);
        assert_eq!(fx.stat_rdev("/dev/nvidia0").unwrap(), Some((195, 0)));
    }

    #[test]
    fn rdev_only_entry_opens_as_empty_char_device() {
        use std::io::Read;
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/nvidia0.rdev", "195:0\n");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let mark = fx.access_mark();
        let mut body = Vec::new();
        fx.open_read("/dev/nvidia0")
            .unwrap()
            .read_to_end(&mut body)
            .unwrap();
        assert!(body.is_empty());
        assert_eq!(fx.accesses_since(mark), vec!["/dev/nvidia0"]);
        assert!(fx.open_read("/dev/missing").is_err());
    }

    #[test]
    fn write_opens_are_logged() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let mark = fx.access_mark();
        fx.open_rw("/a").unwrap();
        fx.open_append("/b").unwrap();
        assert_eq!(fx.accesses_since(mark), vec!["rw:/a", "append:/b"]);
    }

    #[test]
    fn write_existing_never_creates() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        put(dir.path(), "dev/pmsg0.rdev", "249:0\n");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let mark = fx.access_mark();
        fx.open_write_existing("/a").unwrap();
        fx.open_write_existing("/dev/pmsg0").unwrap();
        assert_eq!(
            fx.open_write_existing("/b").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!dir.path().join("b").exists());
        assert!(!dir.path().join("dev/pmsg0").exists());
        assert_eq!(
            fx.accesses_since(mark),
            vec!["write:/a", "write:/dev/pmsg0", "write:/b"]
        );
    }

    #[test]
    fn accesses_are_logged_in_order() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        put(dir.path(), "b", "2");
        let fx = FixtureFs::new(dir.path().to_path_buf());
        let mark = fx.access_mark();
        fx.read_to_string("/a", 10).unwrap();
        fx.read_to_string("/b", 10).unwrap();
        assert_eq!(fx.accesses_since(mark), vec!["/a", "/b"]);
        assert_eq!(fx.accesses_since(mark + 1), vec!["/b"]);
    }

    #[test]
    fn read_caps_are_applied() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "big", &"x".repeat(100));
        let fx = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(fx.read_to_string("/big", 10).unwrap().len(), 10);
        assert_eq!(fx.read_bytes("/big", 10).unwrap().len(), 10);
    }

    #[test]
    fn access_log_file_gets_one_indexed_line_per_access() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        put(dir.path(), "b%3Ax", "2");
        let log = dir.path().join("access.log");
        let fx = FixtureFs::with_access_log(dir.path().to_path_buf(), &log).unwrap();
        fx.read_to_string("/a", 10).unwrap();
        fx.read_to_string("/b:x", 10).unwrap();
        fx.stat_rdev("/a").unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "0 /a\n1 /b:x\n2 stat:/a\n"
        );
        assert_eq!(fx.accesses_since(1), vec!["/b:x", "stat:/a"]);
    }

    #[test]
    fn access_log_file_is_truncated_on_open() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("access.log");
        fs::write(&log, "old line\n").unwrap();
        let fx = FixtureFs::with_access_log(dir.path().to_path_buf(), &log).unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap(), "");
        assert_eq!(fx.access_mark(), 0);
    }

    #[test]
    fn access_log_file_orders_lines_across_threads() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "a", "1");
        let log = dir.path().join("access.log");
        let fx = std::sync::Arc::new(
            FixtureFs::with_access_log(dir.path().to_path_buf(), &log).unwrap(),
        );
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let fx = fx.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        fx.read_to_string("/a", 10).unwrap();
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let text = fs::read_to_string(&log).unwrap();
        let indexes: Vec<usize> = text
            .lines()
            .map(|l| l.split(' ').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(indexes, (0..200).collect::<Vec<_>>());
    }
}
