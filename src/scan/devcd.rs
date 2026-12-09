use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::classify::bdf::Bdf;
use crate::classify::policy::QuarantineScope;
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine, Target};

const DEVCD_DIR: &str = "/sys/class/devcoredump";
const CLASS_CAP: usize = 64;
const LEDGER_FILE: &str = "devcd-handled.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct DevcdDump {
    pub name: String,
    pub failing_bdf: Option<Bdf>,
    pub data: Vec<u8>,
    pub truncated: bool,
    pub error: Option<String>,
    pub gpu_class: bool,
}

pub fn list_devcd(fs: &dyn RootFs) -> Vec<String> {
    let mut names: Vec<String> = fs
        .read_dir(DEVCD_DIR)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.starts_with("devcd"))
        .collect();
    names.sort_by_key(|n| (n.len(), n.clone()));
    names
}

pub fn failing_bdf(fs: &dyn RootFs, name: &str) -> Option<Bdf> {
    let target = fs
        .read_link(&format!("{DEVCD_DIR}/{name}/failing_device"))
        .ok()?;
    Bdf::parse(target.trim_end_matches('/').rsplit('/').next()?)
}

pub fn is_gpu_device(fs: &dyn RootFs, name: &str) -> bool {
    let base = format!("{DEVCD_DIR}/{name}/failing_device");
    let class = fs
        .read_to_string(&format!("{base}/class"), CLASS_CAP)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    class.starts_with("0x03")
        || class.starts_with("0x12")
        || fs.exists(&format!("{base}/drm"))
        || fs.exists(&format!("{base}/accel"))
}

fn not_read(name: &str, failing_bdf: Option<Bdf>) -> DevcdDump {
    DevcdDump {
        name: name.to_string(),
        failing_bdf,
        data: Vec::new(),
        truncated: false,
        error: None,
        gpu_class: false,
    }
}

fn load(fs: &dyn RootFs, name: &str, failing_bdf: Option<Bdf>, cap: usize) -> DevcdDump {
    let read = fs.read_bytes(&format!("{DEVCD_DIR}/{name}/data"), cap.saturating_add(1));
    let (data, truncated, error) = match read {
        Ok(mut data) => {
            let truncated = data.len() > cap;
            data.truncate(cap);
            (data, truncated, None)
        }
        Err(e) => (Vec::new(), false, Some(e.to_string())),
    };
    DevcdDump {
        name: name.to_string(),
        failing_bdf,
        data,
        truncated,
        error,
        gpu_class: true,
    }
}

pub fn read_devcd(fs: &dyn RootFs, name: &str, cap: usize) -> DevcdDump {
    let bdf = failing_bdf(fs, name);
    if !is_gpu_device(fs, name) {
        return not_read(name, bdf);
    }
    load(fs, name, bdf, cap)
}

pub fn read_devcd_guarded(
    fs: &dyn RootFs,
    q: &Quarantine,
    inflight: &InFlight,
    name: &str,
    cap: usize,
) -> Result<DevcdDump, String> {
    let bdf = failing_bdf(fs, name);
    let Some(b) = &bdf else {
        inflight.clear();
        if !is_gpu_device(fs, name) {
            return Ok(not_read(name, None));
        }
        return Ok(load(fs, name, None, cap));
    };
    let target = Target::Gpu(b.clone());
    if q.scope_of(&target) == Some(QuarantineScope::Boot) {
        return Err("quarantined".to_string());
    }
    if !is_gpu_device(fs, name) {
        return Ok(not_read(name, bdf));
    }
    let _guard = inflight.enter(target);
    Ok(load(fs, name, bdf, cap))
}

#[derive(Serialize, Deserialize)]
struct Ledger {
    boot_id: String,
    names: Vec<String>,
}

fn is_stale_ledger_tmp(name: &str) -> bool {
    name.strip_prefix(LEDGER_FILE)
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

fn sweep_stale_ledger_tmp(state_dir: &Path) {
    let Ok(entries) = fs::read_dir(state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(is_stale_ledger_tmp) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn load_handled_at_startup(state_dir: &Path, boot_id: &str) -> BTreeSet<String> {
    sweep_stale_ledger_tmp(state_dir);
    load_handled(state_dir, boot_id)
}

pub fn load_handled(state_dir: &Path, boot_id: &str) -> BTreeSet<String> {
    fs::read(state_dir.join(LEDGER_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Ledger>(&bytes).ok())
        .filter(|ledger| ledger.boot_id == boot_id)
        .map(|ledger| ledger.names.into_iter().collect())
        .unwrap_or_default()
}

pub fn save_handled(state_dir: &Path, boot_id: &str, names: &BTreeSet<String>) -> io::Result<()> {
    let body = serde_json::to_vec(&Ledger {
        boot_id: boot_id.to_string(),
        names: names.iter().cloned().collect(),
    })
    .map_err(io::Error::other)?;
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = state_dir.join(format!("{LEDGER_FILE}.{}.{n}.tmp", std::process::id()));
    let mut file = crate::bundle::create_private_file(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, state_dir.join(LEDGER_FILE))?;
    File::open(state_dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::policy::QuarantineScope;
    use crate::clock::Stamp;
    use crate::fs::FixtureFs;
    use crate::quarantine::{QEntry, Target};
    use crate::scan::testfs::{ProbeFs, put};
    use tempfile::TempDir;

    const LINK: &str = "../../../devices/pci0000:00/0000:00:01.0/0000:3b:00.0";

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn devcd_root(len: usize) -> TempDir {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "sys/class/devcoredump/devcd1/data",
            &"d".repeat(len),
        );
        put(
            dir.path(),
            "sys/class/devcoredump/devcd1/failing_device.link",
            LINK,
        );
        put(
            dir.path(),
            "sys/class/devcoredump/devcd1/failing_device/class",
            "0x030000\n",
        );
        dir
    }

    fn device_root(class: Option<&str>, child: Option<&str>) -> TempDir {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/devcoredump/devcd1/data", "dump");
        put(
            dir.path(),
            "sys/class/devcoredump/devcd1/failing_device.link",
            LINK,
        );
        if let Some(class) = class {
            put(
                dir.path(),
                "sys/class/devcoredump/devcd1/failing_device/class",
                class,
            );
        }
        if let Some(child) = child {
            put(
                dir.path(),
                &format!("sys/class/devcoredump/devcd1/failing_device/{child}/card0/dev"),
                "226:0\n",
            );
        }
        dir
    }

    fn guarded(dir: &TempDir) -> (DevcdDump, Vec<String>) {
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let mark = fs.access_mark();
        let dump =
            read_devcd_guarded(&fs, &Quarantine::new(), &InFlight::new(), "devcd1", 64).unwrap();
        (dump, fs.accesses_since(mark))
    }

    #[test]
    fn devcd_reads_capped_and_bdf() {
        let dir = devcd_root(100);
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let dump = read_devcd(&fs, "devcd1", 10);
        assert_eq!(dump.name, "devcd1");
        assert_eq!(dump.data, vec![b'd'; 10]);
        assert!(dump.truncated);
        assert_eq!(dump.failing_bdf, Some(bdf("0000:3b:00.0")));
    }

    #[test]
    fn devcd_at_exactly_cap_is_not_truncated() {
        let dir = devcd_root(10);
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let dump = read_devcd(&fs, "devcd1", 10);
        assert_eq!(dump.data.len(), 10);
        assert!(!dump.truncated);
        let dump = read_devcd(&fs, "devcd1", 11);
        assert_eq!(dump.data.len(), 10);
        assert!(!dump.truncated);
    }

    #[test]
    fn devcd_never_opens_data_for_write() {
        let dir = devcd_root(100);
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let mark = fs.access_mark();
        read_devcd(&fs, "devcd1", 10);
        let log = fs.accesses_since(mark);
        assert!(
            log.iter()
                .any(|a| a == "/sys/class/devcoredump/devcd1/data"),
            "{log:?}"
        );
        assert!(
            log.iter()
                .all(|a| !a.starts_with("rw:") && !a.starts_with("append:")),
            "{log:?}"
        );
        let on_disk = std::fs::read(dir.path().join("sys/class/devcoredump/devcd1/data")).unwrap();
        assert_eq!(on_disk.len(), 100);
    }

    #[test]
    fn devcd_without_failing_device_or_data() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/devcoredump/devcd2/placeholder", "");
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let dump = read_devcd(&fs, "devcd2", 10);
        assert_eq!(dump.failing_bdf, None);
        assert!(dump.data.is_empty());
        assert!(!dump.truncated);
        assert!(!dump.gpu_class);
        assert_eq!(dump.error, None);
    }

    #[test]
    fn devcd_read_error_is_reported() {
        let dir = devcd_root(100);
        let inflight = InFlight::new();
        let fs = ProbeFs::new(dir.path(), &inflight).failing_reads_ending("/data");
        let dump = read_devcd(&fs, "devcd1", 10);
        assert!(dump.data.is_empty());
        assert!(!dump.truncated);
        assert!(dump.error.as_deref().is_some_and(|e| !e.is_empty()));
        assert_eq!(dump.failing_bdf, Some(bdf("0000:3b:00.0")));
    }

    #[test]
    fn devcd_successful_read_has_no_error() {
        let dir = devcd_root(100);
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(read_devcd(&fs, "devcd1", 10).error, None);
    }

    #[test]
    fn list_devcd_sorted_and_filtered() {
        let dir = devcd_root(1);
        put(dir.path(), "sys/class/devcoredump/devcd10/data", "x");
        put(dir.path(), "sys/class/devcoredump/other/data", "x");
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(list_devcd(&fs), vec!["devcd1", "devcd10"]);
    }

    #[test]
    fn list_devcd_absent_is_empty() {
        let dir = TempDir::new().unwrap();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert!(list_devcd(&fs).is_empty());
    }

    fn quarantine_with(scope: QuarantineScope) -> Quarantine {
        let q = Quarantine::new();
        q.add(
            Target::Gpu(bdf("0000:3b:00.0")),
            QEntry {
                reason: "hang".into(),
                scope,
                since: Stamp {
                    mono_us: 1,
                    wall_ms: 1,
                },
                incident: Some("inc-1".into()),
            },
        );
        q
    }

    #[test]
    fn guarded_skips_boot_quarantined_gpu_without_reading_data() {
        let dir = devcd_root(100);
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = quarantine_with(QuarantineScope::Boot);
        let mark = fs.access_mark();
        let out = read_devcd_guarded(&fs, &q, &InFlight::new(), "devcd1", 10);
        assert_eq!(out, Err("quarantined".to_string()));
        assert!(
            fs.accesses_since(mark)
                .iter()
                .all(|a| !a.ends_with("/data"))
        );
    }

    #[test]
    fn guarded_reads_with_inflight_set_for_recoverable_scopes() {
        for scope in [QuarantineScope::UntilRecovery, QuarantineScope::Incident] {
            let dir = devcd_root(100);
            let inflight = InFlight::new();
            let fs = ProbeFs::new(dir.path(), &inflight);
            let q = quarantine_with(scope);
            let dump = read_devcd_guarded(&fs, &q, &inflight, "devcd1", 10).unwrap();
            assert_eq!(dump.data.len(), 10, "{scope:?}");
            let data_reads: Vec<_> = fs
                .seen()
                .into_iter()
                .filter(|(p, _)| p.ends_with("/data"))
                .collect();
            assert_eq!(data_reads.len(), 1, "{scope:?}");
            assert_eq!(
                data_reads[0].1,
                Some(Target::Gpu(bdf("0000:3b:00.0"))),
                "{scope:?}"
            );
            assert_eq!(inflight.get(), None);
        }
    }

    #[test]
    fn guarded_sets_inflight_only_during_data_read() {
        let dir = devcd_root(100);
        let inflight = InFlight::new();
        let fs = ProbeFs::new(dir.path(), &inflight);
        let dump = read_devcd_guarded(&fs, &Quarantine::new(), &inflight, "devcd1", 10).unwrap();
        assert_eq!(dump.data.len(), 10);
        let data_reads: Vec<_> = fs
            .seen()
            .into_iter()
            .filter(|(p, _)| p.ends_with("/data"))
            .collect();
        assert_eq!(data_reads.len(), 1);
        assert_eq!(data_reads[0].1, Some(Target::Gpu(bdf("0000:3b:00.0"))));
        assert_eq!(inflight.get(), None);
    }

    #[test]
    fn handled_ledger_round_trips_for_the_same_boot() {
        let state = TempDir::new().unwrap();
        let names: BTreeSet<String> = ["devcd1", "devcd7"].map(String::from).into();
        save_handled(state.path(), "boot-a", &names).unwrap();
        assert_eq!(load_handled(state.path(), "boot-a"), names);
        assert!(load_handled(state.path(), "boot-b").is_empty());
    }

    #[test]
    fn handled_ledger_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let state = TempDir::new().unwrap();
        let names: BTreeSet<String> = ["devcd1"].map(String::from).into();
        save_handled(state.path(), "boot-a", &names).unwrap();
        save_handled(state.path(), "boot-a", &names).unwrap();
        let mode = std::fs::metadata(state.path().join("devcd-handled.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn handled_ledger_missing_or_corrupt_is_empty() {
        let state = TempDir::new().unwrap();
        assert!(load_handled(state.path(), "boot-a").is_empty());
        std::fs::write(state.path().join("devcd-handled.json"), "{not json").unwrap();
        assert!(load_handled(state.path(), "boot-a").is_empty());
    }

    #[test]
    fn handled_ledger_save_leaves_no_temp_files() {
        let state = TempDir::new().unwrap();
        let names: BTreeSet<String> = ["devcd1"].map(String::from).into();
        save_handled(state.path(), "boot-a", &names).unwrap();
        save_handled(state.path(), "boot-a", &names).unwrap();
        let files: Vec<String> = std::fs::read_dir(state.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files, vec!["devcd-handled.json".to_string()]);
    }

    #[test]
    fn handled_ledger_startup_load_sweeps_stale_temp_files() {
        let state = TempDir::new().unwrap();
        let stale = state.path().join("devcd-handled.json.123.4.tmp");
        std::fs::write(&stale, "x").unwrap();
        let other = state.path().join("keep.tmp");
        std::fs::write(&other, "x").unwrap();
        load_handled(state.path(), "boot-a");
        assert!(stale.exists());
        load_handled_at_startup(state.path(), "boot-a");
        assert!(!stale.exists());
        assert!(other.exists());
    }

    #[test]
    fn display_and_accelerator_classes_are_gpus() {
        for class in ["0x030000\n", "0x030200\n", "0x120000\n"] {
            let dir = device_root(Some(class), None);
            let (dump, _) = guarded(&dir);
            assert!(dump.gpu_class, "{class}");
            assert_eq!(dump.data, b"dump".to_vec(), "{class}");
        }
    }

    #[test]
    fn drm_or_accel_child_marks_a_gpu() {
        for child in ["drm", "accel"] {
            let dir = device_root(None, Some(child));
            let (dump, _) = guarded(&dir);
            assert!(dump.gpu_class, "{child}");
            assert_eq!(dump.data, b"dump".to_vec(), "{child}");
        }
    }

    #[test]
    fn other_device_dump_is_not_read() {
        for class in [Some("0x028000\n"), None] {
            let dir = device_root(class, None);
            let (dump, log) = guarded(&dir);
            assert!(!dump.gpu_class, "{class:?}");
            assert!(dump.data.is_empty(), "{class:?}");
            assert_eq!(dump.error, None, "{class:?}");
            assert_eq!(dump.failing_bdf, Some(bdf("0000:3b:00.0")));
            assert!(log.iter().all(|a| !a.ends_with("/data")), "{log:?}");
        }
    }
}
