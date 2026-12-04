use crate::classify::bdf::Bdf;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DrmUsage {
    pub driver: Option<String>,
    pub client_id: Option<u64>,
    pub pdev: Option<Bdf>,
    pub memory: BTreeMap<String, u64>,
    pub engines: BTreeMap<String, u64>,
    pub missing_keys: Vec<String>,
}

fn parse_amount(value: &str, memory: bool) -> Option<u64> {
    let mut parts = value.split_whitespace();
    let num: u64 = parts.next()?.parse().ok()?;
    let unit = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let mult = match (unit, memory) {
        (None, _) => 1,
        (Some("B"), true) => 1,
        (Some("KiB" | "kB"), true) => 1 << 10,
        (Some("MiB"), true) => 1 << 20,
        (Some("GiB"), true) => 1 << 30,
        (Some("ns"), false) => 1,
        _ => return None,
    };
    num.checked_mul(mult)
}

pub fn parse_fdinfo(text: &str) -> DrmUsage {
    let mut usage = DrmUsage::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "drm-driver" => {
                if !value.is_empty() {
                    usage.driver = Some(value.to_string());
                }
            }
            "drm-client-id" => usage.client_id = value.parse().ok(),
            "drm-pdev" | "pdev" => usage.pdev = Bdf::parse(value),
            "vram mem" | "gtt mem" | "cpu mem" => {
                if let Some(n) = parse_amount(value, true) {
                    let name = key.trim_end_matches(" mem");
                    usage.memory.insert(name.to_string(), n);
                }
            }
            _ => {
                if let Some(region) = key.strip_prefix("drm-memory-")
                    && let Some(n) = parse_amount(value, true)
                {
                    usage.memory.insert(region.to_string(), n);
                } else if key.starts_with("drm-total-cycles-") {
                } else if let Some(region) = key.strip_prefix("drm-total-")
                    && let Some(n) = parse_amount(value, true)
                {
                    usage.memory.insert(format!("total-{region}"), n);
                } else if let Some(region) = key.strip_prefix("drm-resident-")
                    && let Some(n) = parse_amount(value, true)
                {
                    usage.memory.insert(format!("resident-{region}"), n);
                } else if let Some(engine) = key.strip_prefix("drm-engine-")
                    && !engine.starts_with("capacity-")
                    && let Some(n) = parse_amount(value, false)
                {
                    usage.engines.insert(engine.to_string(), n);
                }
            }
        }
    }
    if usage.driver.is_none() {
        usage.missing_keys.push("drm-driver".to_string());
    }
    if usage.client_id.is_none() {
        usage.missing_keys.push("drm-client-id".to_string());
    }
    if usage.pdev.is_none() {
        usage.missing_keys.push("drm-pdev".to_string());
    }
    usage
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdinfo_amdgpu_modern() {
        let t = "pos:\t0\nflags:\t02100002\ndrm-driver:\tamdgpu\ndrm-client-id:\t17\ndrm-pdev:\t0000:03:00.0\ndrm-memory-vram:\t1024 KiB\ndrm-engine-gfx:\t5000 ns\n";
        let u = parse_fdinfo(t);
        assert_eq!(u.driver.as_deref(), Some("amdgpu"));
        assert_eq!(u.client_id, Some(17));
        assert_eq!(u.pdev, Bdf::parse("0000:03:00.0"));
        assert_eq!(u.memory["vram"], 1048576);
        assert_eq!(u.engines["gfx"], 5000);
        assert!(u.missing_keys.is_empty());
    }

    #[test]
    fn fdinfo_amdgpu_legacy() {
        let u = parse_fdinfo("pdev:\t0000:03:00.0\nvram mem:\t2048 KiB\ngtt mem:\t1 MiB\n");
        assert_eq!(u.memory["vram"], 2097152);
        assert_eq!(u.memory["gtt"], 1048576);
        assert_eq!(u.pdev, Bdf::parse("0000:03:00.0"));
        assert!(u.missing_keys.contains(&"drm-client-id".to_string()));
        assert!(u.missing_keys.contains(&"drm-driver".to_string()));
        assert!(!u.missing_keys.contains(&"drm-pdev".to_string()));
    }

    #[test]
    fn fdinfo_amdgpu_legacy_kb() {
        let u = parse_fdinfo("vram mem:\t2048 kB\ndrm-memory-gtt:\t1 kB\n");
        assert_eq!(u.memory["vram"], 2097152);
        assert_eq!(u.memory["gtt"], 1024);
    }

    #[test]
    fn fdinfo_cycles_not_memory() {
        let u = parse_fdinfo(
            "drm-total-cycles-rcs:\t12345\ndrm-cycles-rcs:\t99\ndrm-maxfreq-rcs:\t1000 Hz\ndrm-total-vram0:\t4 KiB\n",
        );
        assert_eq!(u.memory.len(), 1);
        assert_eq!(u.memory["total-vram0"], 4096);
        assert!(u.engines.is_empty());
    }

    #[test]
    fn fdinfo_i915() {
        let u = parse_fdinfo(
            "drm-driver:\ti915\ndrm-client-id:\t3\ndrm-pdev:\t0000:00:02.0\ndrm-engine-render:\t123 ns\ndrm-engine-capacity-render:\t1\n",
        );
        assert_eq!(u.driver.as_deref(), Some("i915"));
        assert_eq!(u.engines["render"], 123);
        assert_eq!(u.engines.len(), 1);
    }

    #[test]
    fn fdinfo_units_and_total_resident() {
        let u = parse_fdinfo(
            "drm-total-vram0:\t2 GiB\ndrm-resident-vram0:\t3\ndrm-memory-gtt:\t4 MiB\n",
        );
        assert_eq!(u.memory["total-vram0"], 2 * 1024 * 1024 * 1024);
        assert_eq!(u.memory["resident-vram0"], 3);
        assert_eq!(u.memory["gtt"], 4 * 1024 * 1024);
    }

    #[test]
    fn fdinfo_malformed_never_panics() {
        let u = parse_fdinfo(
            "drm-client-id:\tabc\ndrm-memory-vram:\txx KiB\n:::\n\ndrm-engine-gfx\n\u{0}\ndrm-pdev:\tnope\n",
        );
        assert_eq!(u.client_id, None);
        assert!(u.memory.is_empty());
        assert_eq!(u.pdev, None);
        assert_eq!(u.missing_keys.len(), 3);
    }
}
