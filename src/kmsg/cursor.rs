use crate::bundle::create_private_file;
use crate::safe_read::{FileRead, read_regular_capped};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const CURSOR_FILE: &str = "kmsg-cursor.json";
const CURSOR_CAP: u64 = 64 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tmp_name() -> String {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{CURSOR_FILE}.{}.{n}.tmp", std::process::id())
}

fn is_stale_tmp_name(name: &str) -> bool {
    name.strip_prefix(CURSOR_FILE)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|middle| {
            let mut parts = middle.split('.');
            let numeric = |p: Option<&str>| {
                p.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            };
            numeric(parts.next()) && numeric(parts.next()) && parts.next().is_none()
        })
}

fn remove_stale_tmp_files(state_dir: &Path) {
    let Ok(entries) = fs::read_dir(state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(is_stale_tmp_name) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsgCursor {
    pub boot_id: String,
    pub last_seq: u64,
}

impl KmsgCursor {
    pub fn load_at_startup(state_dir: &Path) -> Option<KmsgCursor> {
        remove_stale_tmp_files(state_dir);
        let path = state_dir.join(CURSOR_FILE);
        match read_regular_capped(&path, CURSOR_CAP) {
            FileRead::Text(text) => serde_json::from_str(&text).ok(),
            FileRead::Missing => None,
            FileRead::Skipped => {
                tracing::error!(
                    path = %path.display(),
                    "kmsg cursor is not a readable regular file, so the kernel log is read from the start: remove it or fix its type and mode"
                );
                None
            }
        }
    }

    pub fn load(state_dir: &Path) -> Option<KmsgCursor> {
        match read_regular_capped(&state_dir.join(CURSOR_FILE), CURSOR_CAP) {
            FileRead::Text(text) => serde_json::from_str(&text).ok(),
            FileRead::Missing | FileRead::Skipped => None,
        }
    }

    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        let tmp = state_dir.join(tmp_name());
        let saved = self.save_through(state_dir, &tmp);
        if saved.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        saved
    }

    fn save_through(&self, state_dir: &Path, tmp: &Path) -> io::Result<()> {
        let body = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut file = create_private_file(tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, state_dir.join(CURSOR_FILE))?;
        File::open(state_dir)?.sync_all()
    }
}

pub fn should_skip(cursor: Option<&KmsgCursor>, boot_id: &str, seq: u64) -> bool {
    match cursor {
        Some(c) => c.boot_id == boot_id && seq <= c.last_seq,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cursor = KmsgCursor {
            boot_id: "abc-123".into(),
            last_seq: 42,
        };
        cursor.save(dir.path()).unwrap();
        assert_eq!(KmsgCursor::load(dir.path()), Some(cursor));
        let raw = fs::read_to_string(dir.path().join(CURSOR_FILE)).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&raw).is_ok());
        assert_eq!(dir_names(dir.path()), vec![CURSOR_FILE.to_string()]);
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_save_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(CURSOR_FILE)).unwrap();
        let cursor = KmsgCursor {
            boot_id: "abc-123".into(),
            last_seq: 1,
        };
        assert!(cursor.save(dir.path()).is_err());
        assert_eq!(dir_names(dir.path()), vec![CURSOR_FILE.to_string()]);
    }

    #[test]
    fn concurrent_saves_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let writers: Vec<_> = (0..4u64)
            .map(|w| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..200u64 {
                        KmsgCursor {
                            boot_id: format!("writer-{w}"),
                            last_seq: i,
                        }
                        .save(&path)
                        .unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let saved = KmsgCursor::load(&path).unwrap();
        assert_eq!(saved.last_seq, 199);
        assert_eq!(dir_names(&path), vec![CURSOR_FILE.to_string()]);
    }

    #[test]
    fn startup_load_removes_stale_tmp_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let cursor = KmsgCursor {
            boot_id: "b1".into(),
            last_seq: 7,
        };
        cursor.save(dir.path()).unwrap();
        fs::write(dir.path().join("kmsg-cursor.json.123.0.tmp"), "{").unwrap();
        fs::write(dir.path().join("kmsg-cursor.json.99999.17.tmp"), "").unwrap();
        fs::write(dir.path().join("kmsg-cursor.json.x.tmp"), "keep").unwrap();
        fs::write(dir.path().join("other.json.1.2.tmp"), "keep").unwrap();
        assert_eq!(KmsgCursor::load_at_startup(dir.path()), Some(cursor));
        assert_eq!(
            dir_names(dir.path()),
            vec![
                CURSOR_FILE.to_string(),
                "kmsg-cursor.json.x.tmp".to_string(),
                "other.json.1.2.tmp".to_string()
            ]
        );
    }

    #[test]
    fn startup_load_without_cursor_still_cleans() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("kmsg-cursor.json.5.1.tmp"), "{").unwrap();
        assert_eq!(KmsgCursor::load_at_startup(dir.path()), None);
        assert!(dir_names(dir.path()).is_empty());
    }

    #[test]
    fn load_missing_or_corrupt_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(KmsgCursor::load(dir.path()), None);
        fs::write(dir.path().join(CURSOR_FILE), "not json").unwrap();
        assert_eq!(KmsgCursor::load(dir.path()), None);
    }

    fn fifo_at(dir: &Path) {
        nix::unistd::mkfifo(
            &dir.join(CURSOR_FILE),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
    }

    fn within_seconds<R: Send + 'static>(
        secs: u64,
        run: impl FnOnce() -> R + Send + 'static,
    ) -> Option<R> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(run());
        });
        rx.recv_timeout(std::time::Duration::from_secs(secs)).ok()
    }

    #[test]
    fn a_fifo_in_place_of_the_cursor_does_not_block_the_load() {
        let dir = tempfile::tempdir().unwrap();
        fifo_at(dir.path());
        let path = dir.path().to_path_buf();
        assert_eq!(
            within_seconds(5, move || KmsgCursor::load(&path)),
            Some(None)
        );
    }

    #[test]
    fn a_fifo_at_startup_is_logged_as_an_error() {
        let dir = tempfile::tempdir().unwrap();
        fifo_at(dir.path());
        let path = dir.path().to_path_buf();
        let (loaded, log) = within_seconds(5, move || {
            crate::testlog::capture(|| KmsgCursor::load_at_startup(&path))
        })
        .expect("load_at_startup blocked on the FIFO");
        assert_eq!(loaded, None);
        assert!(log.contains("ERROR"), "{log}");
        assert!(log.contains(CURSOR_FILE), "{log}");
    }

    #[test]
    fn a_missing_cursor_at_startup_logs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (loaded, log) = crate::testlog::capture(|| KmsgCursor::load_at_startup(dir.path()));
        assert_eq!(loaded, None);
        assert!(log.is_empty(), "{log}");
    }

    #[test]
    fn cursor_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cursor = KmsgCursor {
            boot_id: "abc-123".into(),
            last_seq: 1,
        };
        cursor.save(dir.path()).unwrap();
        cursor.save(dir.path()).unwrap();
        let mode = fs::metadata(dir.path().join(CURSOR_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn skip_rules() {
        let c = KmsgCursor {
            boot_id: "b1".into(),
            last_seq: 10,
        };
        assert!(should_skip(Some(&c), "b1", 10));
        assert!(should_skip(Some(&c), "b1", 3));
        assert!(!should_skip(Some(&c), "b1", 11));
        assert!(!should_skip(Some(&c), "b2", 3));
        assert!(!should_skip(None, "b1", 3));
    }
}
