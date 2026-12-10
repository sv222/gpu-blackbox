use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::{EventKind, IncidentEvent};
use crate::history::{
    GpuIdentity, LEDGER_FILE, LEDGER_MAX_BYTES, Line, ROTATED_FILE, lines_for_incident,
};
use crate::scan::nvidia::NvidiaTable;

pub struct HistoryLedger {
    dir: PathBuf,
    boot_id: String,
    identities: BTreeMap<String, GpuIdentity>,
}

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
        }
    }

    pub fn record(&self, event: &IncidentEvent) {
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
            if let Err(e) = self.append(&line) {
                tracing::error!(
                    path = %self.dir.join(LEDGER_FILE).display(),
                    error = %e,
                    "cannot write the GPU history ledger"
                );
            }
        }
    }

    fn append(&self, line: &Line) -> io::Result<()> {
        let path = self.dir.join(LEDGER_FILE);
        self.rotate_if_full(&path)?;
        let mut text = serde_json::to_string(line).map_err(io::Error::other)?;
        text.push('\n');
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(text.as_bytes())?;
        file.flush()
    }

    fn rotate_if_full(&self, path: &Path) -> io::Result<()> {
        match fs::metadata(path) {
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
