use std::collections::{BTreeMap, BTreeSet};

use crate::classify::bdf::Bdf;
use crate::config::Config;
use crate::fs::RootFs;
use crate::scan::nvidia::NvidiaTable;
use crate::schema::v1::NodeInfo;

const UNKNOWN: &str = "unknown";
const SMALL_CAP: usize = 4096;
const PCI_DEVICES: &str = "/sys/bus/pci/devices";

fn read_trimmed(fs: &dyn RootFs, path: &str) -> Option<String> {
    let text = fs.read_to_string(path, SMALL_CAP).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

pub fn read_node(fs: &dyn RootFs) -> NodeInfo {
    let or_unknown = |v: Option<String>| v.unwrap_or_else(|| UNKNOWN.to_string());
    NodeInfo {
        hostname: or_unknown(
            read_trimmed(fs, "/etc/hostname")
                .or_else(|| read_trimmed(fs, "/proc/sys/kernel/hostname")),
        ),
        boot_id: or_unknown(read_trimmed(fs, "/proc/sys/kernel/random/boot_id")),
        kernel: or_unknown(read_trimmed(fs, "/proc/sys/kernel/osrelease")),
    }
}

fn is_gpu_class(class: &str) -> bool {
    let class = class.trim().to_ascii_lowercase();
    class.starts_with("0x03") || class.starts_with("0x12")
}

pub fn gpu_pci_paths(
    fs: &dyn RootFs,
    nvidia: Option<&NvidiaTable>,
) -> BTreeMap<String, Vec<String>> {
    let listed: BTreeSet<&Bdf> = nvidia
        .map(|t| t.gpus.iter().map(|g| &g.bdf).collect())
        .unwrap_or_default();
    let mut paths = BTreeMap::new();
    for name in fs.read_dir(PCI_DEVICES).unwrap_or_default() {
        let Some(bdf) = Bdf::parse(&name) else {
            continue;
        };
        let device = format!("{PCI_DEVICES}/{name}");
        let gpu = listed.contains(&bdf)
            || fs
                .read_to_string(&format!("{device}/class"), SMALL_CAP)
                .is_ok_and(|c| is_gpu_class(&c));
        if !gpu {
            continue;
        }
        let Ok(target) = fs.read_link(&device) else {
            continue;
        };
        let chain = target
            .split('/')
            .filter_map(Bdf::parse)
            .take_while(|b| *b != bdf)
            .map(|b| b.as_str().to_string())
            .collect();
        paths.insert(bdf.as_str().to_string(), chain);
    }
    paths
}

pub fn read_environment(fs: &dyn RootFs, nvidia: Option<&NvidiaTable>) -> serde_json::Value {
    let node = read_node(fs);
    let version_line = fs
        .read_to_string("/proc/driver/nvidia/version", SMALL_CAP)
        .ok()
        .and_then(|t| t.lines().next().map(|l| l.trim().to_string()))
        .filter(|l| !l.is_empty());
    let gpus: Vec<serde_json::Value> = nvidia
        .map(|t| {
            t.gpus
                .iter()
                .map(|g| {
                    let mut gpu = serde_json::json!({
                        "bdf": g.bdf.as_str(),
                        "minor": g.minor,
                        "model": g.model,
                        "skipped": g.skipped,
                    });
                    if let Some(uuid) = &g.uuid {
                        gpu["uuid"] = serde_json::Value::String(uuid.clone());
                    }
                    gpu
                })
                .collect()
        })
        .unwrap_or_default();
    let mut environment = serde_json::json!({
        "kernel": node.kernel,
        "boot_id": node.boot_id,
        "nvidia_version": version_line,
        "gpus": gpus,
    });
    let paths = gpu_pci_paths(fs, nvidia);
    if !paths.is_empty() {
        environment["gpu_pci_paths"] = serde_json::json!(paths);
    }
    environment
}

pub fn with_build_info(
    mut environment: serde_json::Value,
    daemon_version: &str,
    cfg: &Config,
) -> serde_json::Value {
    environment["daemon_version"] = serde_json::Value::String(daemon_version.to_string());
    environment["config_hash"] = serde_json::Value::String(cfg.hash());
    environment
}

pub fn build_environment(
    fs: &dyn RootFs,
    nvidia: Option<&NvidiaTable>,
    cfg: &Config,
    daemon_version: &str,
) -> serde_json::Value {
    with_build_info(read_environment(fs, nvidia), daemon_version, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::bdf::Bdf;
    use crate::fs::FixtureFs;
    use crate::scan::nvidia::NvidiaGpu;
    use crate::scan::testfs::put;
    use serde_json::json;
    use tempfile::TempDir;

    fn node_root() -> TempDir {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "etc/hostname", "gpu-node-7\n");
        put(dir.path(), "proc/sys/kernel/hostname", "kernel-name\n");
        put(
            dir.path(),
            "proc/sys/kernel/random/boot_id",
            "6f1c0d3a-aaaa-bbbb-cccc-0123456789ab\n",
        );
        put(
            dir.path(),
            "proc/sys/kernel/osrelease",
            "6.8.0-45-generic\n",
        );
        dir
    }

    #[test]
    fn node_info_read() {
        let dir = node_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(
            read_node(&fs),
            NodeInfo {
                hostname: "gpu-node-7".into(),
                boot_id: "6f1c0d3a-aaaa-bbbb-cccc-0123456789ab".into(),
                kernel: "6.8.0-45-generic".into(),
            }
        );
    }

    #[test]
    fn node_hostname_falls_back_to_proc() {
        let dir = node_root();
        std::fs::remove_file(dir.path().join("etc/hostname")).unwrap();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(read_node(&fs).hostname, "kernel-name");
    }

    #[test]
    fn node_empty_etc_hostname_falls_back_to_proc() {
        let dir = node_root();
        put(dir.path(), "etc/hostname", "\n");
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(read_node(&fs).hostname, "kernel-name");
    }

    #[test]
    fn node_missing_everything_is_unknown() {
        let dir = TempDir::new().unwrap();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(
            read_node(&fs),
            NodeInfo {
                hostname: "unknown".into(),
                boot_id: "unknown".into(),
                kernel: "unknown".into(),
            }
        );
    }

    #[test]
    fn environment_lists_kernel_version_line_and_gpus() {
        let dir = node_root();
        put(
            dir.path(),
            "proc/driver/nvidia/version",
            "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.54.15  Tue\nGCC version: gcc 12\n",
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = NvidiaTable {
            gpus: vec![NvidiaGpu {
                bdf: Bdf::parse("0000:3b:00.0").unwrap(),
                minor: 3,
                model: Some("NVIDIA H100".into()),
                uuid: None,
                skipped: None,
            }],
            driver_version: Some("550.54.15".into()),
        };
        let env = read_environment(&fs, Some(&table));
        assert_eq!(
            env,
            json!({
                "kernel": "6.8.0-45-generic",
                "boot_id": "6f1c0d3a-aaaa-bbbb-cccc-0123456789ab",
                "nvidia_version": "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.54.15  Tue",
                "gpus": [{"bdf": "0000:3b:00.0", "minor": 3, "model": "NVIDIA H100", "skipped": null}],
            })
        );
    }

    #[test]
    fn build_environment_adds_version_and_config_hash() {
        let dir = node_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let cfg = Config::default();
        let env = build_environment(&fs, None, &cfg, "9.9.9");
        assert_eq!(env["daemon_version"], "9.9.9");
        assert_eq!(env["config_hash"], cfg.hash());
        assert_eq!(env["kernel"], "6.8.0-45-generic");
    }

    #[test]
    fn environment_without_nvidia() {
        let dir = node_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let env = read_environment(&fs, None);
        assert_eq!(env["nvidia_version"], serde_json::Value::Null);
        assert_eq!(env["gpus"], json!([]));
    }

    #[test]
    fn environment_lists_upstream_ports_of_gpus() {
        let dir = node_root();
        let devices = "sys/bus/pci/devices";
        let gpu = "0000%3A03%3A00.0";
        put(
            dir.path(),
            &format!("{devices}/{gpu}.link"),
            "../../../devices/pci0000:00/0000:00:01.0/0000:01:00.0/0000:02:08.0/0000:03:00.0",
        );
        put(dir.path(), &format!("{devices}/{gpu}/class"), "0x030200\n");
        let accel = "0000%3A04%3A00.0";
        put(
            dir.path(),
            &format!("{devices}/{accel}.link"),
            "../../../devices/pci0000:00/0000:00:01.0/0000:01:00.0/0000:02:10.0/0000:04:00.0",
        );
        put(
            dir.path(),
            &format!("{devices}/{accel}/class"),
            "0x120000\n",
        );
        let nic = "0000%3A05%3A00.0";
        put(
            dir.path(),
            &format!("{devices}/{nic}.link"),
            "../../../devices/pci0000:00/0000:00:1c.0/0000:05:00.0",
        );
        put(dir.path(), &format!("{devices}/{nic}/class"), "0x020000\n");
        let bridge = "0000%3A02%3A08.0";
        put(
            dir.path(),
            &format!("{devices}/{bridge}.link"),
            "../../../devices/pci0000:00/0000:00:01.0/0000:01:00.0/0000:02:08.0",
        );
        put(
            dir.path(),
            &format!("{devices}/{bridge}/class"),
            "0x060400\n",
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let env = read_environment(&fs, None);
        assert_eq!(
            env["gpu_pci_paths"],
            json!({
                "0000:03:00.0": ["0000:00:01.0", "0000:01:00.0", "0000:02:08.0"],
                "0000:04:00.0": ["0000:00:01.0", "0000:01:00.0", "0000:02:10.0"],
            })
        );
    }

    #[test]
    fn nvidia_gpu_without_class_still_gets_its_ports() {
        let dir = node_root();
        put(
            dir.path(),
            "sys/bus/pci/devices/0000%3A3b%3A00.0.link",
            "../../../devices/pci0000:3a/0000:3a:00.0/0000:3b:00.0",
        );
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = NvidiaTable {
            gpus: vec![NvidiaGpu {
                bdf: Bdf::parse("0000:3b:00.0").unwrap(),
                minor: 0,
                model: None,
                uuid: None,
                skipped: None,
            }],
            driver_version: None,
        };
        let env = read_environment(&fs, Some(&table));
        assert_eq!(
            env["gpu_pci_paths"],
            json!({"0000:3b:00.0": ["0000:3a:00.0"]})
        );
    }

    #[test]
    fn environment_lists_the_gpu_uuid_when_known() {
        let dir = node_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let table = NvidiaTable {
            gpus: vec![NvidiaGpu {
                bdf: Bdf::parse("0000:3b:00.0").unwrap(),
                minor: 0,
                model: None,
                uuid: Some("GPU-aaa".into()),
                skipped: None,
            }],
            driver_version: None,
        };
        let env = read_environment(&fs, Some(&table));
        assert_eq!(env["gpus"][0]["uuid"], "GPU-aaa");
        let bare = read_environment(&fs, None);
        assert_eq!(bare["gpus"], json!([]));
    }

    #[test]
    fn environment_without_pci_tree_has_no_port_map() {
        let dir = node_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let env = read_environment(&fs, None);
        assert!(env.get("gpu_pci_paths").is_none());
    }
}
