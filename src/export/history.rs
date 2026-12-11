use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{EventKind, IncidentEvent};
use crate::bundle::append_lines;
use crate::history::{
    GpuIdentity, LEDGER_FILE, LEDGER_MAX_BYTES, Line, ROTATED_FILE, lines_for_incident,
};
use crate::scan::nvidia::NvidiaTable;

pub struct HistoryLedger {
    dir: PathBuf,
    boot_id: String,
    identities: BTreeMap<String, GpuIdentity>,
    failing: AtomicBool,
    unwritten: Mutex<VecDeque<Line>>,
}

const MAX_UNWRITTEN_LINES: usize = 64;

pub fn identities_of(table: Option<&NvidiaTable>) -> BTreeMap<String, GpuIdentity> {
    table
        .map(|t| {
            t.gpus
                .iter()
                .map(|g| {
                    (
                        g.bdf.as_str().to_string(),
                        GpuIdentity {
                            uuid: g.uuid.clone(),
                            model: g.model.clone(),
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

impl HistoryLedger {
    pub fn new(
        dir: PathBuf,
        boot_id: String,
        identities: BTreeMap<String, GpuIdentity>,
    ) -> HistoryLedger {
        HistoryLedger {
            dir,
            boot_id,
            identities,
            failing: AtomicBool::new(false),
            unwritten: Mutex::new(VecDeque::new()),
        }
    }

    fn retry_unwritten(&self) {
        let mut queue = self
            .unwritten
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(line) = queue.front() {
            if self.append(line).is_err() {
                return;
            }
            queue.pop_front();
            self.note_result(true);
        }
    }

    fn keep_unwritten(&self, line: Line) {
        let mut queue = self
            .unwritten
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if queue.len() >= MAX_UNWRITTEN_LINES {
            queue.pop_front();
        }
        queue.push_back(line);
    }

    pub fn record(&self, event: &IncidentEvent) {
        self.retry_unwritten();
        if event.event != EventKind::Opened {
            return;
        }
        let lines = lines_for_incident(
            &event.incident_id,
            &self.boot_id,
            event.at.wall_ms,
            &event.triggers,
            &self.identities,
            (&event.kind, event.code),
        );
        for line in lines {
            let result = self.append(&line);
            let first_failure = self.note_result(result.is_ok());
            if let Err(e) = &result {
                if first_failure {
                    tracing::error!(
                        path = %self.dir.join(LEDGER_FILE).display(),
                        error = %e,
                        "cannot write the GPU history ledger, will retry on the next incident event"
                    );
                }
                self.keep_unwritten(line);
            }
        }
    }

    fn note_result(&self, ok: bool) -> bool {
        if ok {
            self.failing.store(false, Ordering::Relaxed);
            false
        } else {
            !self.failing.swap(true, Ordering::Relaxed)
        }
    }

    fn append(&self, line: &Line) -> io::Result<()> {
        let path = self.dir.join(LEDGER_FILE);
        self.rotate_if_full(&path)?;
        append_lines(&path, std::slice::from_ref(line))
    }

    fn rotate_if_full(&self, path: &Path) -> io::Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.len() > LEDGER_MAX_BYTES => {
                fs::rename(path, self.dir.join(ROTATED_FILE))
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;
    use crate::clock::Stamp;
    use crate::history::TriggerBrief;

    fn identities() -> BTreeMap<String, GpuIdentity> {
        BTreeMap::from([(
            "0000:3b:00.0".to_string(),
            GpuIdentity {
                uuid: Some("GPU-aaa".to_string()),
                model: Some("NVIDIA H100".to_string()),
            },
        )])
    }

    fn event(kind: EventKind, id: &str) -> IncidentEvent {
        IncidentEvent {
            event: kind,
            incident_id: id.to_string(),
            bundle_dir: PathBuf::from("/x"),
            kind: "nvidia_xid".to_string(),
            code: Some(79),
            class: crate::classify::FaultClass::Hardware,
            gpu: Some("0000:3b:00.0".to_string()),
            triggers: vec![TriggerBrief {
                gpu: Some("0000:3b:00.0".to_string()),
                kind: "nvidia_xid".to_string(),
                code: Some(79),
                hardware: true,
            }],
            container_id: None,
            pod_uid: None,
            slurm_job_id: None,
            at: Stamp {
                mono_us: 0,
                wall_ms: 1_700_000_000_000,
            },
        }
    }

    fn ledger(dir: &TempDir) -> HistoryLedger {
        HistoryLedger::new(dir.path().to_path_buf(), "boot-1".to_string(), identities())
    }

    fn read_lines(path: &Path) -> Vec<Line> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn an_opened_event_appends_one_line_with_the_identity() {
        let dir = TempDir::new().unwrap();
        let ledger = ledger(&dir);
        ledger.record(&event(EventKind::Opened, "i1"));
        ledger.record(&event(EventKind::Closed, "i1"));
        let lines = read_lines(&dir.path().join(LEDGER_FILE));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].incident_id, "i1");
        assert_eq!(lines[0].boot_id, "boot-1");
        assert_eq!(lines[0].at_ms, 1_700_000_000_000);
        assert_eq!(lines[0].gpu_bdf.as_deref(), Some("0000:3b:00.0"));
        assert_eq!(lines[0].gpu_uuid.as_deref(), Some("GPU-aaa"));
        assert_eq!(lines[0].model.as_deref(), Some("NVIDIA H100"));
        assert_eq!(lines[0].kind, "nvidia_xid");
        assert_eq!(lines[0].code, Some(79));
    }

    #[test]
    fn the_file_is_private() {
        let dir = TempDir::new().unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        let mode = fs::metadata(dir.path().join(LEDGER_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn an_incident_on_two_gpus_writes_two_lines() {
        let dir = TempDir::new().unwrap();
        let mut e = event(EventKind::Opened, "i1");
        e.triggers.push(TriggerBrief {
            gpu: Some("0000:86:00.0".to_string()),
            kind: "nvidia_xid".to_string(),
            code: Some(79),
            hardware: true,
        });
        ledger(&dir).record(&e);
        let lines = read_lines(&dir.path().join(LEDGER_FILE));
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].gpu_uuid, None);
    }

    #[test]
    fn a_big_file_is_rotated_and_the_old_rotation_is_replaced() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(ROTATED_FILE), "stale\n").unwrap();
        fs::write(
            dir.path().join(LEDGER_FILE),
            vec![b'x'; (LEDGER_MAX_BYTES + 1) as usize],
        )
        .unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        let rotated = fs::read(dir.path().join(ROTATED_FILE)).unwrap();
        assert_eq!(rotated.len() as u64, LEDGER_MAX_BYTES + 1);
        let fresh = read_lines(&dir.path().join(LEDGER_FILE));
        assert_eq!(fresh.len(), 1);
    }

    #[test]
    fn a_file_at_the_limit_is_not_rotated() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(LEDGER_FILE),
            vec![b'x'; LEDGER_MAX_BYTES as usize],
        )
        .unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        assert!(!dir.path().join(ROTATED_FILE).exists());
    }

    #[test]
    fn a_planted_symlink_is_never_followed() {
        let dir = TempDir::new().unwrap();
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, "keep\n").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join(LEDGER_FILE)).unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
    }

    #[test]
    fn a_torn_last_line_is_closed_before_the_next_line() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(LEDGER_FILE), "{\"at_ms\":1,\"boot").unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        let text = fs::read_to_string(dir.path().join(LEDGER_FILE)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(serde_json::from_str::<Line>(lines[0]).is_err());
        assert_eq!(
            serde_json::from_str::<Line>(lines[1]).unwrap().incident_id,
            "i1"
        );
    }

    #[test]
    fn the_line_keeps_the_documented_key_order() {
        let dir = TempDir::new().unwrap();
        ledger(&dir).record(&event(EventKind::Opened, "i1"));
        let text = fs::read_to_string(dir.path().join(LEDGER_FILE)).unwrap();
        assert!(text.starts_with("{\"at_ms\":1700000000000,\"boot_id\":\"boot-1\""));
    }

    #[test]
    fn a_failure_is_logged_once_until_a_write_succeeds() {
        let dir = TempDir::new().unwrap();
        let ledger = ledger(&dir);
        assert!(ledger.note_result(false));
        assert!(!ledger.note_result(false));
        assert!(!ledger.note_result(false));
        assert!(!ledger.note_result(true));
        assert!(ledger.note_result(false));
    }

    #[test]
    fn a_line_that_failed_is_written_on_the_next_event() {
        let dir = TempDir::new().unwrap();
        let blocked = dir.path().join(LEDGER_FILE);
        fs::create_dir(&blocked).unwrap();
        let ledger = ledger(&dir);
        ledger.record(&event(EventKind::Opened, "i1"));
        fs::remove_dir(&blocked).unwrap();
        ledger.record(&event(EventKind::Closed, "i1"));
        let lines = read_lines(&blocked);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].incident_id, "i1");
        ledger.record(&event(EventKind::Closed, "i1"));
        assert_eq!(read_lines(&blocked).len(), 1);
    }

    #[test]
    fn a_fifo_at_the_ledger_path_does_not_block_the_record() {
        let dir = TempDir::new().unwrap();
        nix::unistd::mkfifo(
            &dir.path().join(LEDGER_FILE),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_path_buf();
        std::thread::spawn(move || {
            let ledger = HistoryLedger::new(path, "boot-1".to_string(), identities());
            ledger.record(&event(EventKind::Opened, "i1"));
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("the ledger blocked on a FIFO");
    }

    #[test]
    fn a_write_error_does_not_panic() {
        let ledger = HistoryLedger::new(
            PathBuf::from("/nonexistent-gbb-dir/deeper"),
            "b".to_string(),
            BTreeMap::new(),
        );
        ledger.record(&event(EventKind::Opened, "i1"));
    }

    #[test]
    fn identities_come_from_the_nvidia_table() {
        use crate::classify::bdf::Bdf;
        use crate::scan::nvidia::NvidiaGpu;
        let table = NvidiaTable {
            gpus: vec![NvidiaGpu {
                bdf: Bdf::parse("0000:3b:00.0").unwrap(),
                minor: 0,
                model: Some("NVIDIA H100".to_string()),
                uuid: Some("GPU-aaa".to_string()),
                skipped: None,
            }],
            driver_version: None,
        };
        assert_eq!(identities_of(Some(&table)), identities());
        assert!(identities_of(None).is_empty());
    }
}
