use serde::Serialize;

use crate::classify::bdf::Bdf;
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine, Target};

const DRM_DIR: &str = "/sys/class/drm";
const COUNTER_SUFFIX: &str = "_err_count";
const READ_CAP: usize = 4096;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct RasBlock {
    pub card: String,
    pub bdf: Option<Bdf>,
    pub block: String,
    pub ue: u64,
    pub ce: u64,
}

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct RasReading {
    pub blocks: Vec<RasBlock>,
    pub skipped: Vec<String>,
}

fn card_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("card")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn gpu_read<T>(
    q: &Quarantine,
    inflight: &InFlight,
    bdf: Option<&Bdf>,
    f: impl FnOnce() -> T,
) -> Option<T> {
    let Some(b) = bdf else {
        inflight.clear();
        return Some(f());
    };
    let target = Target::Gpu(b.clone());
    if q.contains(&target) {
        return None;
    }
    let _guard = inflight.enter(target);
    Some(f())
}

fn parse_counters(text: &str) -> Option<(u64, u64)> {
    let mut ue = None;
    let mut ce = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().parse::<u64>().ok();
        match key.trim() {
            "ue" => ue = value,
            "ce" => ce = value,
            _ => {}
        }
    }
    if ue.is_none() && ce.is_none() {
        return None;
    }
    Some((ue.unwrap_or(0), ce.unwrap_or(0)))
}

fn card_bdf(fs: &dyn RootFs, device: &str) -> Option<Bdf> {
    let target = fs.read_link(device).ok()?;
    Bdf::parse(target.trim_end_matches('/').rsplit('/').next()?)
}

pub fn read_ras(fs: &dyn RootFs, q: &Quarantine, inflight: &InFlight) -> RasReading {
    let mut reading = RasReading::default();
    let Ok(entries) = fs.read_dir(DRM_DIR) else {
        return reading;
    };
    let mut cards: Vec<(u32, String)> = entries
        .into_iter()
        .filter_map(|n| card_number(&n).map(|k| (k, n)))
        .collect();
    cards.sort();
    for (_, card) in cards {
        let device = format!("{DRM_DIR}/{card}/device");
        let bdf = card_bdf(fs, &device);
        let ras_dir = format!("{device}/ras");
        let Some(listing) = gpu_read(q, inflight, bdf.as_ref(), || fs.read_dir(&ras_dir)) else {
            reading.skipped.push(format!("{card}: quarantined"));
            continue;
        };
        let Ok(mut names) = listing else {
            continue;
        };
        if bdf.is_none() {
            reading.skipped.push(format!("{card}: bdf unresolved"));
        }
        names.sort();
        for file in names {
            let Some(block) = file.strip_suffix(COUNTER_SUFFIX) else {
                continue;
            };
            let path = format!("{ras_dir}/{file}");
            let Some(text) = gpu_read(q, inflight, bdf.as_ref(), || {
                fs.read_to_string(&path, READ_CAP)
            }) else {
                reading.skipped.push(format!("{card}: quarantined"));
                break;
            };
            match text.ok().and_then(|t| parse_counters(&t)) {
                Some((ue, ce)) => reading.blocks.push(RasBlock {
                    card: card.clone(),
                    bdf: bdf.clone(),
                    block: block.to_string(),
                    ue,
                    ce,
                }),
                None => reading.skipped.push(format!("{card}/{block}: unreadable")),
            }
        }
    }
    reading
}

pub fn ras_deltas(prev: &RasReading, cur: &RasReading) -> Vec<(RasBlock, u64, u64)> {
    cur.blocks
        .iter()
        .filter_map(|c| {
            let p = prev
                .blocks
                .iter()
                .find(|p| p.card == c.card && p.block == c.block)?;
            let ue = c.ue.saturating_sub(p.ue);
            let ce = c.ce.saturating_sub(p.ce);
            (ue > 0 || ce > 0).then(|| (c.clone(), ue, ce))
        })
        .collect()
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

    const LINK: &str = "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0";

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn card_root() -> TempDir {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/drm/card0/device.link", LINK);
        put(
            dir.path(),
            "sys/class/drm/card0/device/ras/umc_err_count",
            "ue: 0\nce: 2\n",
        );
        put(
            dir.path(),
            "sys/class/drm/card0/device/ras/gfx_err_count",
            "ue: 0\nce: 0\n",
        );
        put(
            dir.path(),
            "sys/class/drm/card0/device/ras/features",
            "feature mask: 0x1\n",
        );
        put(
            dir.path(),
            "sys/class/drm/card0-DP-1/device/ras/umc_err_count",
            "ue: 9\nce: 9\n",
        );
        put(dir.path(), "sys/class/drm/version", "drm\n");
        dir
    }

    fn quarantine_gpu(q: &Quarantine, b: &Bdf) {
        q.add(
            Target::Gpu(b.clone()),
            QEntry {
                reason: "ras".into(),
                scope: QuarantineScope::Incident,
                since: Stamp {
                    mono_us: 1,
                    wall_ms: 1,
                },
                incident: Some("inc-1".into()),
            },
        );
    }

    fn reading(ue: u64, ce: u64) -> RasReading {
        RasReading {
            blocks: vec![RasBlock {
                card: "card0".into(),
                bdf: Some(bdf("0000:03:00.0")),
                block: "umc".into(),
                ue,
                ce,
            }],
            skipped: vec![],
        }
    }

    #[test]
    fn ras_counts_and_delta() {
        let dir = card_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let first = read_ras(&fs, &Quarantine::new(), &InFlight::new());
        assert!(first.skipped.is_empty(), "{:?}", first.skipped);
        assert_eq!(
            first.blocks,
            vec![
                RasBlock {
                    card: "card0".into(),
                    bdf: Some(bdf("0000:03:00.0")),
                    block: "gfx".into(),
                    ue: 0,
                    ce: 0,
                },
                RasBlock {
                    card: "card0".into(),
                    bdf: Some(bdf("0000:03:00.0")),
                    block: "umc".into(),
                    ue: 0,
                    ce: 2,
                },
            ]
        );
        put(
            dir.path(),
            "sys/class/drm/card0/device/ras/umc_err_count",
            "ue: 1\nce: 5\n",
        );
        let second = read_ras(&fs, &Quarantine::new(), &InFlight::new());
        let deltas = ras_deltas(&first, &second);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].0.block, "umc");
        assert_eq!((deltas[0].1, deltas[0].2), (1, 3));
    }

    #[test]
    fn ras_delta_ignores_new_blocks_and_counter_resets() {
        let prev = reading(5, 5);
        let mut cur = reading(2, 9);
        cur.blocks.push(RasBlock {
            card: "card1".into(),
            bdf: None,
            block: "umc".into(),
            ue: 7,
            ce: 7,
        });
        let deltas = ras_deltas(&prev, &cur);
        assert_eq!(deltas.len(), 1);
        assert_eq!((deltas[0].1, deltas[0].2), (0, 4));
        assert!(ras_deltas(&reading(1, 1), &reading(1, 1)).is_empty());
    }

    #[test]
    fn ras_connector_entries_are_ignored() {
        let dir = card_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let reading = read_ras(&fs, &Quarantine::new(), &InFlight::new());
        assert!(reading.blocks.iter().all(|b| b.card == "card0"));
        assert!(reading.blocks.iter().all(|b| b.block != "features"));
    }

    #[test]
    fn ras_quarantined_card_is_skipped_unread() {
        let dir = card_root();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let q = Quarantine::new();
        quarantine_gpu(&q, &bdf("0000:03:00.0"));
        let mark = fs.access_mark();
        let reading = read_ras(&fs, &q, &InFlight::new());
        assert!(reading.blocks.is_empty());
        assert_eq!(reading.skipped, vec!["card0: quarantined".to_string()]);
        assert!(
            fs.accesses_since(mark)
                .iter()
                .all(|a| !a.contains("device/ras")),
            "{:?}",
            fs.accesses_since(mark)
        );
    }

    #[test]
    fn ras_inflight_is_gpu_during_reads_and_cleared_after() {
        let dir = card_root();
        let inflight = InFlight::new();
        let fs = ProbeFs::new(dir.path(), &inflight);
        read_ras(&fs, &Quarantine::new(), &inflight);
        let ras_reads: Vec<_> = fs
            .seen()
            .into_iter()
            .filter(|(p, _)| p.contains("/device/ras"))
            .collect();
        assert!(ras_reads.len() >= 2);
        for (path, target) in ras_reads {
            assert_eq!(target, Some(Target::Gpu(bdf("0000:03:00.0"))), "{path}");
        }
        assert_eq!(inflight.get(), None);
    }

    #[test]
    fn ras_unresolved_bdf_is_read_with_inflight_cleared_and_noted() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/drm/card1/device.link", "../../../x");
        put(
            dir.path(),
            "sys/class/drm/card1/device/ras/umc_err_count",
            "ue: 1\nce: 0\n",
        );
        let inflight = InFlight::new();
        inflight.set(Target::Pid { pid: 1, start: 1 });
        let fs = ProbeFs::new(dir.path(), &inflight);
        let reading = read_ras(&fs, &Quarantine::new(), &inflight);
        assert_eq!(reading.blocks.len(), 1);
        assert_eq!(reading.blocks[0].bdf, None);
        assert_eq!(reading.blocks[0].ue, 1);
        assert_eq!(reading.skipped, vec!["card1: bdf unresolved".to_string()]);
        for (path, target) in fs.seen().into_iter().filter(|(p, _)| p.contains("/ras")) {
            assert_eq!(target, None, "{path}");
        }
    }

    #[test]
    fn ras_quarantine_mid_card_stops_further_reads() {
        let dir = card_root();
        let inflight = InFlight::new();
        let q = Quarantine::new();
        let hook_q = q.clone();
        let fs = ProbeFs::new(dir.path(), &inflight).after_read(move |path| {
            if path.ends_with("gfx_err_count") {
                quarantine_gpu(&hook_q, &bdf("0000:03:00.0"));
            }
        });
        let reading = read_ras(&fs, &q, &inflight);
        let counter_reads: Vec<String> = fs
            .seen()
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| p.ends_with("_err_count"))
            .collect();
        assert_eq!(
            counter_reads,
            vec!["/sys/class/drm/card0/device/ras/gfx_err_count".to_string()]
        );
        assert_eq!(reading.blocks.len(), 1);
        assert_eq!(reading.blocks[0].block, "gfx");
        assert_eq!(reading.skipped, vec!["card0: quarantined".to_string()]);
        assert_eq!(inflight.get(), None);
    }

    #[test]
    fn ras_card_without_ras_dir_adds_nothing() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "sys/class/drm/card0/device.link", LINK);
        put(dir.path(), "sys/class/drm/card0/device/vendor", "0x1002\n");
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let reading = read_ras(&fs, &Quarantine::new(), &InFlight::new());
        assert_eq!(reading, RasReading::default());
    }

    #[test]
    fn ras_absent_drm_dir_is_empty() {
        let dir = TempDir::new().unwrap();
        let fs = FixtureFs::new(dir.path().to_path_buf());
        assert_eq!(
            read_ras(&fs, &Quarantine::new(), &InFlight::new()),
            RasReading::default()
        );
    }

    #[test]
    fn ras_cards_sorted_numerically() {
        let dir = TempDir::new().unwrap();
        put(
            dir.path(),
            "sys/class/drm/card10/device.link",
            "../../../devices/pci0000:00/0000:0a:00.0",
        );
        put(
            dir.path(),
            "sys/class/drm/card2/device.link",
            "../../../devices/pci0000:00/0000:02:00.0",
        );
        for card in ["card10", "card2"] {
            put(
                dir.path(),
                &format!("sys/class/drm/{card}/device/ras/umc_err_count"),
                "ue: 0\nce: 0\n",
            );
        }
        let fs = FixtureFs::new(dir.path().to_path_buf());
        let reading = read_ras(&fs, &Quarantine::new(), &InFlight::new());
        let cards: Vec<_> = reading.blocks.iter().map(|b| b.card.as_str()).collect();
        assert_eq!(cards, vec!["card2", "card10"]);
    }
}
