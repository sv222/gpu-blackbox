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

pub struct ProbeFs {
    inner: FixtureFs,
    inflight: InFlight,
    seen: Mutex<Vec<(String, Option<Target>)>>,
}

impl ProbeFs {
    pub fn new(root: &Path, inflight: &InFlight) -> Self {
        Self {
            inner: FixtureFs::new(root.to_path_buf()),
            inflight: inflight.clone(),
            seen: Mutex::new(Vec::new()),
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
        self.inner.read_to_string(path, cap)
    }

    fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
        self.note(path);
        self.inner.read_bytes(path, cap)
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
}
