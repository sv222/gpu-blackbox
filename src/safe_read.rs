use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const BUNDLE_FILE_CAP: u64 = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum FileRead {
    Missing,
    Text(String),
    Skipped,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DirState {
    Missing,
    Plain,
    Other,
}

pub fn read_regular_capped(path: &Path, cap: u64) -> FileRead {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return FileRead::Missing,
        Err(_) => return FileRead::Skipped,
    };
    let Ok(meta) = file.metadata() else {
        return FileRead::Skipped;
    };
    if !meta.is_file() || meta.len() > cap {
        return FileRead::Skipped;
    }
    let mut bytes = Vec::new();
    if file.take(cap + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > cap {
        return FileRead::Skipped;
    }
    FileRead::Text(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn dir_state(path: &Path) -> DirState {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => DirState::Plain,
        Ok(_) => DirState::Other,
        Err(e) if e.kind() == io::ErrorKind::NotFound => DirState::Missing,
        Err(_) => DirState::Other,
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn a_regular_file_is_read_and_a_missing_one_is_missing() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("a"), "hi").unwrap();
        assert_eq!(
            read_regular_capped(&dir.path().join("a"), 10),
            FileRead::Text("hi".to_string())
        );
        assert_eq!(
            read_regular_capped(&dir.path().join("b"), 10),
            FileRead::Missing
        );
    }

    #[test]
    fn a_file_of_exactly_the_cap_is_read_and_one_byte_more_is_skipped() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("a"), "12345").unwrap();
        assert!(matches!(
            read_regular_capped(&dir.path().join("a"), 5),
            FileRead::Text(_)
        ));
        assert_eq!(
            read_regular_capped(&dir.path().join("a"), 4),
            FileRead::Skipped
        );
    }

    #[test]
    fn links_fifos_and_sockets_are_skipped() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("real"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        nix::unistd::mkfifo(
            &dir.path().join("fifo"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(dir.path().join("sock")).unwrap();
        for name in ["link", "fifo", "sock"] {
            assert_eq!(
                read_regular_capped(&dir.path().join(name), 10),
                FileRead::Skipped,
                "{name}"
            );
        }
    }

    #[test]
    fn a_symlinked_dir_is_not_plain() {
        let dir = TempDir::new().unwrap();
        fs::create_dir(dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        assert_eq!(dir_state(&dir.path().join("real")), DirState::Plain);
        assert_eq!(dir_state(&dir.path().join("link")), DirState::Other);
        assert_eq!(dir_state(&dir.path().join("none")), DirState::Missing);
    }
}
