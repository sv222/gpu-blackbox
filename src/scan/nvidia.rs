use std::collections::BTreeMap;

use serde::Serialize;

use crate::classify::bdf::Bdf;
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine, Target};

const GPUS_DIR: &str = "/proc/driver/nvidia/gpus";
const VERSION_FILE: &str = "/proc/driver/nvidia/version";
const READ_CAP: usize = 65_536;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct NvidiaGpu {
    pub bdf: Bdf,
    pub minor: u32,
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub skipped: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct NvidiaTable {
    pub gpus: Vec<NvidiaGpu>,
    pub driver_version: Option<String>,
}

impl NvidiaTable {
    pub fn minors(&self) -> BTreeMap<u32, Bdf> {
        self.gpus.iter().map(|g| (g.minor, g.bdf.clone())).collect()
    }
}

fn parse_information(text: &str) -> Option<(Option<String>, Option<String>, u32)> {
    let mut model = None;
    let mut uuid = None;
    let mut minor = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Model" if !value.is_empty() => model = Some(value.to_string()),
            "GPU UUID" if !value.is_empty() => uuid = Some(value.to_string()),
            "Device Minor" => minor = value.parse().ok(),
            _ => {}
        }
    }
    minor.map(|m| (model, uuid, m))
}

fn parse_driver_version(text: &str) -> Option<String> {
    let line = text.lines().next()?;
    line.split_whitespace()
        .find(|t| {
            t.starts_with(|c: char| c.is_ascii_digit())
                && t.contains('.')
                && t.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .map(str::to_string)
}

fn skipped_from_prev(prev_row: Option<&NvidiaGpu>, reason: &str) -> Option<NvidiaGpu> {
    prev_row.map(|row| NvidiaGpu {
        skipped: Some(reason.to_string()),
        ..row.clone()
    })
}

pub fn gpu_candidates(fs: &dyn RootFs, q: &Quarantine) -> Result<Option<Vec<Bdf>>, String> {
    match fs.read_dir(GPUS_DIR) {
        Ok(names) => {
            let mut gpus: Vec<Bdf> = names.iter().filter_map(|n| Bdf::parse(n)).collect();
            gpus.sort();
            gpus.dedup();
            Ok(Some(gpus))
        }
        Err(e)
            if q.snapshot()
                .iter()
                .any(|(t, _)| matches!(t, Target::Gpu(_))) =>
        {
            Err(format!(
                "{GPUS_DIR} is unreadable ({e}) and a GPU is quarantined: NVML cannot tell which device to leave alone"
            ))
        }
        Err(_) => Ok(None),
    }
}

pub fn read_nvidia(
    fs: &dyn RootFs,
    q: &Quarantine,
    inflight: &InFlight,
    prev: Option<&NvidiaTable>,
) -> Option<NvidiaTable> {
    let names = fs.read_dir(GPUS_DIR).ok()?;
    let mut gpus = Vec::new();
    for name in names {
        let Some(bdf) = Bdf::parse(&name) else {
            continue;
        };
        let prev_row = prev.and_then(|p| p.gpus.iter().find(|g| g.bdf == bdf));
        let target = Target::Gpu(bdf.clone());
        if q.contains(&target) {
            gpus.extend(skipped_from_prev(prev_row, "quarantined"));
            continue;
        }
        let text = {
            let _guard = inflight.enter(target);
            fs.read_to_string(&format!("{GPUS_DIR}/{name}/information"), READ_CAP)
        };
        let row = match text {
            Err(_) => skipped_from_prev(prev_row, "unreadable"),
            Ok(text) => match parse_information(&text) {
                Some((model, uuid, minor)) => Some(NvidiaGpu {
                    bdf,
                    minor,
                    model,
                    uuid,
                    skipped: None,
                }),
                None => skipped_from_prev(prev_row, "unparsable"),
            },
        };
        gpus.extend(row);
    }
    gpus.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    let driver_version = fs
        .read_to_string(VERSION_FILE, READ_CAP)
        .ok()
        .and_then(|t| parse_driver_version(&t));
    Some(NvidiaTable {
        gpus,
        driver_version,
    })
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

    const INFO: &str =
        "Model: \t NVIDIA H100\nIRQ:   \t 99\nGPU UUID: \t GPU-1\nDevice Minor: \t 3\n";

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn quarantine_gpu(q: &Quarantine, b: &Bdf) {
        q.add(
            Target::Gpu(b.clone()),
            QEntry {
                reason: "xid79".into(),
                scope: QuarantineScope::Boot,
                since: Stamp {
                    mono_us: 1,
                    wall_ms: 1,
                },
                incident: None,
            },
        );
    }

    fn one_gpu_root() -> TempDir {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information",
            INFO,
        );
        put(
            dir.path(),
            "proc/driver/nvidia/version",
            "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.54.15  Tue Mar  5 2024\nGCC version: gcc 12\n",
        );
        dir
    }

    #[test]
    fn nvidia_information_parsed() {
        let dir = one_gpu_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = read_nvidia(&fs, &Quarantine::new(), &InFlight::new(), None).unwrap();
        assert_eq!(table.driver_version.as_deref(), Some("550.54.15"));
        assert_eq!(
            table.gpus,
            vec![NvidiaGpu {
                bdf: bdf("0000:3b:00.0"),
                minor: 3,
                model: Some("NVIDIA H100".into()),
                uuid: Some("GPU-1".into()),
                skipped: None,
            }]
        );
        assert_eq!(table.minors(), BTreeMap::from([(3, bdf("0000:3b:00.0"))]));
    }

    #[test]
    fn nvidia_absent_is_none() {
        let dir = TempDir::new().unwrap();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert!(read_nvidia(&fs, &Quarantine::new(), &InFlight::new(), None).is_none());
    }

    #[test]
    fn nvidia_quarantined_keeps_prev_row() {
        let dir = one_gpu_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = Quarantine::new();
        let inflight = InFlight::new();
        let prev = read_nvidia(&fs, &q, &inflight, None).unwrap();
        quarantine_gpu(&q, &bdf("0000:3b:00.0"));
        let mark = fs.access_mark();
        let table = read_nvidia(&fs, &q, &inflight, Some(&prev)).unwrap();
        assert_eq!(table.gpus.len(), 1);
        assert_eq!(table.gpus[0].minor, 3);
        assert_eq!(table.gpus[0].model.as_deref(), Some("NVIDIA H100"));
        assert_eq!(table.gpus[0].skipped.as_deref(), Some("quarantined"));
        assert!(
            fs.accesses_since(mark)
                .iter()
                .all(|a| !a.contains("information")),
            "{:?}",
            fs.accesses_since(mark)
        );
        assert_eq!(inflight.get(), None);
    }

    #[test]
    fn nvidia_quarantined_without_prev_is_not_read() {
        let dir = one_gpu_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = Quarantine::new();
        quarantine_gpu(&q, &bdf("0000:3b:00.0"));
        let mark = fs.access_mark();
        let table = read_nvidia(&fs, &q, &InFlight::new(), None).unwrap();
        assert!(table.gpus.is_empty());
        assert!(
            fs.accesses_since(mark)
                .iter()
                .all(|a| !a.contains("information"))
        );
    }

    #[test]
    fn nvidia_only_quarantined_gpu_is_skipped() {
        let dir = one_gpu_root();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A5e%3A00.0/information",
            "Model: \t NVIDIA H100\nDevice Minor: \t 4\n",
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = Quarantine::new();
        quarantine_gpu(&q, &bdf("0000:5e:00.0"));
        let table = read_nvidia(&fs, &q, &InFlight::new(), None).unwrap();
        assert_eq!(table.gpus.len(), 1);
        assert_eq!(table.gpus[0].bdf, bdf("0000:3b:00.0"));
    }

    #[test]
    fn nvidia_inflight_is_set_only_during_information_read() {
        let dir = one_gpu_root();
        let inflight = InFlight::new();
        let fs = ProbeFs::new(dir.path(), &inflight);
        read_nvidia(&fs, &Quarantine::new(), &inflight, None).unwrap();
        let info: Vec<_> = fs
            .seen()
            .into_iter()
            .filter(|(p, _)| p.ends_with("/information"))
            .collect();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].1, Some(Target::Gpu(bdf("0000:3b:00.0"))));
        assert_eq!(inflight.get(), None);
    }

    #[test]
    fn nvidia_unparsable_information_keeps_prev_with_reason() {
        let dir = one_gpu_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = Quarantine::new();
        let inflight = InFlight::new();
        let prev = read_nvidia(&fs, &q, &inflight, None).unwrap();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information",
            "garbage\n",
        );
        let table = read_nvidia(&fs, &q, &inflight, Some(&prev)).unwrap();
        assert_eq!(table.gpus[0].minor, 3);
        assert_eq!(table.gpus[0].skipped.as_deref(), Some("unparsable"));
    }

    #[test]
    fn nvidia_missing_version_leaves_driver_version_empty() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "proc/driver/nvidia/gpus/0000%3A3b%3A00.0/information",
            INFO,
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = read_nvidia(&fs, &Quarantine::new(), &InFlight::new(), None).unwrap();
        assert_eq!(table.driver_version, None);
    }

    #[test]
    fn nvidia_open_module_version_line() {
        let dir = one_gpu_root();
        put(
            dir.path(),
            "proc/driver/nvidia/version",
            "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  560.35.03  Release Build\n",
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = read_nvidia(&fs, &Quarantine::new(), &InFlight::new(), None).unwrap();
        assert_eq!(table.driver_version.as_deref(), Some("560.35.03"));
    }
}
