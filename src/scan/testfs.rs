use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Mutex;

use crate::fs::{FixtureFs, RootFs};
use crate::quarantine::{InFlight, Target};

pub fn put(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

type AfterRead = Box<dyn Fn(&str) + Send + Sync>;

pub struct ProbeFs {
    inner: FixtureFs,
    inflight: InFlight,
    seen: Mutex<Vec<(String, Option<Target>)>>,
    after_read: Option<AfterRead>,
    failing_suffix: Option<String>,
}

impl ProbeFs {
    pub fn new(root: &Path, inflight: &InFlight) -> Self {
        Self {
            inner: FixtureFs::new(root.to_path_buf()),
            inflight: inflight.clone(),
            seen: Mutex::new(Vec::new()),
            after_read: None,
            failing_suffix: None,
        }
    }

    pub fn after_read(mut self, f: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.after_read = Some(Box::new(f));
        self
    }

    pub fn failing_reads_ending(mut self, suffix: &str) -> Self {
        self.failing_suffix = Some(suffix.to_string());
        self
    }

    fn injected(&self, path: &str) -> io::Result<()> {
        match &self.failing_suffix {
            Some(s) if path.ends_with(s.as_str()) => Err(io::Error::from_raw_os_error(5)),
            _ => Ok(()),
        }
    }

    pub fn seen(&self) -> Vec<(String, Option<Target>)> {
        self.seen.lock().unwrap().clone()
    }

    fn note(&self, path: &str) {
        self.seen
            .lock()
            .unwrap()
            .push((path.to_string(), self.inflight.get()));
    }
}

impl RootFs for ProbeFs {
    fn read_to_string(&self, path: &str, cap: usize) -> io::Result<String> {
        self.note(path);
        self.injected(path)?;
        let out = self.inner.read_to_string(path, cap);
        if let Some(f) = &self.after_read {
            f(path);
        }
        out
    }

    fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
        self.note(path);
        self.injected(path)?;
        let out = self.inner.read_bytes(path, cap);
        if let Some(f) = &self.after_read {
            f(path);
        }
        out
    }

    fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
        self.note(path);
        self.inner.read_dir(path)
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        self.inner.read_link(path)
    }

    fn stat_rdev(&self, path: &str) -> io::Result<Option<(u32, u32)>> {
        self.inner.stat_rdev(path)
    }

    fn stat_file_id(&self, path: &str) -> io::Result<(u64, u64)> {
        self.inner.stat_file_id(path)
    }

    fn exists(&self, path: &str) -> bool {
        self.inner.exists(path)
    }

    fn is_char_device(&self, path: &str) -> bool {
        self.inner.is_char_device(path)
    }

    fn open_read(&self, path: &str) -> io::Result<File> {
        self.inner.open_read(path)
    }

    fn open_rw(&self, path: &str) -> io::Result<File> {
        self.inner.open_rw(path)
    }

    fn open_append(&self, path: &str) -> io::Result<File> {
        self.inner.open_append(path)
    }

    fn open_write_existing(&self, path: &str) -> io::Result<File> {
        self.inner.open_write_existing(path)
    }
}
