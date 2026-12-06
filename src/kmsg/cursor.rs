use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const CURSOR_FILE: &str = "kmsg-cursor.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tmp_name() -> String {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{CURSOR_FILE}.{}.{n}.tmp", std::process::id())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsgCursor {
    pub boot_id: String,
    pub last_seq: u64,
}

impl KmsgCursor {
    pub fn load(state_dir: &Path) -> Option<KmsgCursor> {
        let bytes = fs::read(state_dir.join(CURSOR_FILE)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        let tmp = state_dir.join(tmp_name());
        let body = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut file = File::create(&tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, state_dir.join(CURSOR_FILE))?;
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
    fn load_missing_or_corrupt_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(KmsgCursor::load(dir.path()), None);
        fs::write(dir.path().join(CURSOR_FILE), "not json").unwrap();
        assert_eq!(KmsgCursor::load(dir.path()), None);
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
