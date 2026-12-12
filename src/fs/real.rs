use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use super::RootFs;

pub struct RealFs {
    root: PathBuf,
}

impl RealFs {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn resolve(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

impl RootFs for RealFs {
    fn read_to_string(&self, path: &str, cap: usize) -> io::Result<String> {
        let bytes = self.read_bytes(path, cap)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(cap.min(4096));
        File::open(self.resolve(path))?
            .take(cap as u64)
            .read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.resolve(path))? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        let target = fs::read_link(self.resolve(path))?.into_os_string();
        Ok(target
            .into_string()
            .unwrap_or_else(|raw| raw.to_string_lossy().into_owned()))
    }

    fn stat_rdev(&self, path: &str) -> io::Result<Option<(u32, u32)>> {
        let meta = fs::metadata(self.resolve(path))?;
        if !meta.file_type().is_char_device() {
            return Ok(None);
        }
        let rdev = meta.rdev();
        Ok(Some((libc::major(rdev), libc::minor(rdev))))
    }

    fn stat_file_id(&self, path: &str) -> io::Result<(u64, u64)> {
        let meta = fs::metadata(self.resolve(path))?;
        Ok((meta.dev(), meta.ino()))
    }

    fn exists(&self, path: &str) -> bool {
        fs::symlink_metadata(self.resolve(path)).is_ok()
    }

    fn is_char_device(&self, path: &str) -> bool {
        matches!(self.stat_rdev(path), Ok(Some(_)))
    }

    fn open_read(&self, path: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(self.resolve(path))
    }

    fn open_rw(&self, path: &str) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.resolve(path))
    }

    fn open_append(&self, path: &str) -> io::Result<File> {
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.resolve(path))
    }

    fn open_write_existing(&self, path: &str) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(self.resolve(path))
    }
}
