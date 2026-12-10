use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::{Line, Loaded};
use crate::report::utc;

const DAY_MS: i64 = 86_400_000;
const REPLACE_BOOTS: usize = 2;
const REPLACE_INCIDENTS: usize = 3;
const WATCH_INCIDENTS: usize = 3;
const NO_GPU: &str = "no-gpu";

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Replace,
    Watch,
    Ok,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Replace => "replace",
            Verdict::Watch => "watch",
            Verdict::Ok => "ok",
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct CodeCount {
    pub kind: String,
    pub code: Option<u32>,
    pub count: u64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct GpuSummary {
    pub id: String,
    pub uuid: Option<String>,
    pub bdfs: Vec<String>,
    pub model: Option<String>,
    pub incidents: usize,
    pub hardware_incidents: usize,
    pub boots: usize,
    pub hardware_boots: usize,
    pub first_at_ms: i64,
    pub last_at_ms: i64,
    pub first_at: String,
    pub last_at: String,
    pub codes: Vec<CodeCount>,
    pub verdict: Verdict,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Summary {
    pub window_days: u64,
    pub skipped: u64,
    pub gpus: Vec<GpuSummary>,
}

impl Summary {
    pub fn any_replace(&self) -> bool {
        self.gpus.iter().any(|g| g.verdict == Verdict::Replace)
    }
}

pub fn verdict_of(incidents: usize, hardware_incidents: usize, hardware_boots: usize) -> Verdict {
    if hardware_boots >= REPLACE_BOOTS || hardware_incidents >= REPLACE_INCIDENTS {
        Verdict::Replace
    } else if hardware_incidents >= 1 || incidents >= WATCH_INCIDENTS {
        Verdict::Watch
    } else {
        Verdict::Ok
    }
}

fn group_key(line: &Line) -> String {
    line.gpu_uuid
        .clone()
        .or_else(|| line.gpu_bdf.clone())
        .unwrap_or_else(|| NO_GPU.to_string())
}

fn summarize_group(id: String, lines: &[&Line]) -> GpuSummary {
    let incidents: BTreeSet<&str> = lines.iter().map(|l| l.incident_id.as_str()).collect();
    let boots: BTreeSet<&str> = lines.iter().map(|l| l.boot_id.as_str()).collect();
    let hardware: Vec<&&Line> = lines.iter().filter(|l| l.is_hardware()).collect();
    let hardware_incidents: BTreeSet<&str> =
        hardware.iter().map(|l| l.incident_id.as_str()).collect();
    let hardware_boots: BTreeSet<&str> = hardware.iter().map(|l| l.boot_id.as_str()).collect();
    let bdfs: BTreeSet<String> = lines.iter().filter_map(|l| l.gpu_bdf.clone()).collect();
    let mut codes: BTreeMap<(String, Option<u32>), u64> = BTreeMap::new();
    for line in lines {
        *codes.entry((line.kind.clone(), line.code)).or_insert(0) += 1;
    }
    let mut codes: Vec<CodeCount> = codes
        .into_iter()
        .map(|((kind, code), count)| CodeCount { kind, code, count })
        .collect();
    codes.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.code.cmp(&b.code))
    });
    let first = lines.iter().map(|l| l.at_ms).min().unwrap_or(0);
    let last = lines.iter().map(|l| l.at_ms).max().unwrap_or(0);
    GpuSummary {
        uuid: lines.iter().find_map(|l| l.gpu_uuid.clone()),
        model: lines.iter().rev().find_map(|l| l.model.clone()),
        bdfs: bdfs.into_iter().collect(),
        incidents: incidents.len(),
        hardware_incidents: hardware_incidents.len(),
        boots: boots.len(),
        hardware_boots: hardware_boots.len(),
        first_at_ms: first,
        last_at_ms: last,
        first_at: utc(first),
        last_at: utc(last),
        codes,
        verdict: verdict_of(
            incidents.len(),
            hardware_incidents.len(),
            hardware_boots.len(),
        ),
        id,
    }
}

pub fn summarize(loaded: &Loaded, days: u64, now_ms: i64) -> Summary {
    let window_ms = i64::try_from(days)
        .unwrap_or(i64::MAX)
        .saturating_mul(DAY_MS);
    let oldest = now_ms.saturating_sub(window_ms);
    let mut groups: BTreeMap<String, Vec<&Line>> = BTreeMap::new();
    for line in loaded.lines.iter().filter(|l| l.at_ms >= oldest) {
        groups.entry(group_key(line)).or_default().push(line);
    }
    let mut gpus: Vec<GpuSummary> = groups
        .into_iter()
        .map(|(id, lines)| summarize_group(id, &lines))
        .collect();
    gpus.sort_by(|a, b| {
        a.verdict
            .cmp(&b.verdict)
            .then_with(|| b.incidents.cmp(&a.incidents))
            .then_with(|| a.id.cmp(&b.id))
    });
    Summary {
        window_days: days,
        skipped: loaded.skipped,
        gpus,
    }
}

fn code_label(code: &CodeCount) -> String {
    let name = match (code.kind.as_str(), code.code) {
        ("nvidia_xid" | "nvml_xid", Some(c)) => format!("xid{c}"),
        (kind, Some(c)) => format!("{kind}:{c}"),
        (kind, None) => kind.to_string(),
    };
    format!("{name} x{}", code.count)
}

pub fn render_json(summary: &Summary) -> String {
    let mut text = serde_json::to_string_pretty(summary).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    text
}

pub fn render_text(summary: &Summary) -> String {
    let mut out = String::new();
    if summary.gpus.is_empty() {
        out.push_str(&format!(
            "No GPU incidents in the last {} days.\n",
            summary.window_days
        ));
    } else {
        let header = [
            "GPU",
            "BDF",
            "MODEL",
            "INCIDENTS",
            "BOOTS",
            "FIRST",
            "LAST",
            "CODES",
            "VERDICT",
        ]
        .map(str::to_string);
        let rows: Vec<[String; 9]> = std::iter::once(header)
            .chain(summary.gpus.iter().map(|g| {
                [
                    g.id.clone(),
                    if g.bdfs.is_empty() {
                        "-".to_string()
                    } else {
                        g.bdfs.join(",")
                    },
                    g.model.clone().unwrap_or_else(|| "-".to_string()),
                    g.incidents.to_string(),
                    g.boots.to_string(),
                    g.first_at.chars().take(10).collect(),
                    g.last_at.chars().take(10).collect(),
                    g.codes
                        .iter()
                        .map(code_label)
                        .collect::<Vec<_>>()
                        .join(", "),
                    g.verdict.as_str().to_string(),
                ]
            }))
            .collect();
        let widths: Vec<usize> = (0..9)
            .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
            .collect();
        for row in &rows {
            let mut line = String::new();
            for (cell, width) in row.iter().zip(&widths) {
                line.push_str(cell);
                line.push_str(&" ".repeat(width - cell.chars().count() + 2));
            }
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }
    if summary.skipped > 0 {
        out.push_str(&format!(
            "skipped: {} unreadable ledger lines or bundles\n",
            summary.skipped
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn line(id: &str, boot: &str, days_ago: i64, uuid: Option<&str>, bdf: &str, code: u32) -> Line {
        Line {
            at_ms: NOW - days_ago * DAY_MS,
            boot_id: boot.to_string(),
            incident_id: id.to_string(),
            gpu_bdf: Some(bdf.to_string()),
            gpu_uuid: uuid.map(str::to_string),
            model: Some("NVIDIA H100".to_string()),
            kind: "nvidia_xid".to_string(),
            code: Some(code),
            hardware: None,
        }
    }

    fn loaded(lines: Vec<Line>) -> Loaded {
        Loaded { lines, skipped: 0 }
    }

    #[test]
    fn verdict_rule() {
        assert_eq!(verdict_of(0, 0, 0), Verdict::Ok);
        assert_eq!(verdict_of(2, 0, 0), Verdict::Ok);
        assert_eq!(verdict_of(3, 0, 0), Verdict::Watch);
        assert_eq!(verdict_of(1, 1, 1), Verdict::Watch);
        assert_eq!(verdict_of(2, 2, 1), Verdict::Watch);
        assert_eq!(verdict_of(2, 2, 2), Verdict::Replace);
        assert_eq!(verdict_of(3, 3, 1), Verdict::Replace);
    }

    #[test]
    fn hardware_in_two_boots_is_replace() {
        let l = loaded(vec![
            line("a", "b1", 3, Some("GPU-1"), "0000:3b:00.0", 79),
            line("b", "b2", 1, Some("GPU-1"), "0000:3b:00.0", 79),
        ]);
        let s = summarize(&l, 30, NOW);
        assert_eq!(s.gpus.len(), 1);
        assert_eq!(s.gpus[0].verdict, Verdict::Replace);
        assert_eq!(s.gpus[0].boots, 2);
        assert_eq!(s.gpus[0].hardware_boots, 2);
        assert!(s.any_replace());
    }

    #[test]
    fn application_faults_never_reach_replace() {
        let lines = (0..5)
            .map(|i| {
                line(
                    &format!("i{i}"),
                    &format!("b{i}"),
                    i,
                    Some("GPU-1"),
                    "x:00",
                    13,
                )
            })
            .collect();
        let s = summarize(&loaded(lines), 30, NOW);
        assert_eq!(s.gpus[0].verdict, Verdict::Watch);
        assert_eq!(s.gpus[0].hardware_incidents, 0);
    }

    #[test]
    fn three_hardware_incidents_in_one_boot_is_replace() {
        let lines = (0..3)
            .map(|i| line(&format!("i{i}"), "b1", i, Some("GPU-1"), "x:00", 79))
            .collect();
        let s = summarize(&loaded(lines), 30, NOW);
        assert_eq!(s.gpus[0].verdict, Verdict::Replace);
    }

    #[test]
    fn one_hardware_incident_is_watch() {
        let s = summarize(
            &loaded(vec![line("a", "b1", 1, Some("GPU-1"), "x:00", 79)]),
            30,
            NOW,
        );
        assert_eq!(s.gpus[0].verdict, Verdict::Watch);
        assert!(!s.any_replace());
    }

    #[test]
    fn the_window_drops_old_lines() {
        let l = loaded(vec![
            line("old", "b0", 40, Some("GPU-1"), "x:00", 79),
            line("new", "b1", 2, Some("GPU-1"), "x:00", 79),
        ]);
        let s = summarize(&l, 30, NOW);
        assert_eq!(s.gpus[0].incidents, 1);
        assert_eq!(s.gpus[0].verdict, Verdict::Watch);
        let wide = summarize(&l, 60, NOW);
        assert_eq!(wide.gpus[0].incidents, 2);
        assert_eq!(wide.gpus[0].verdict, Verdict::Replace);
        assert!(summarize(&l, 1, NOW).gpus.is_empty());
    }

    #[test]
    fn groups_by_uuid_across_bdfs_and_by_bdf_without_a_uuid() {
        let l = loaded(vec![
            line("a", "b1", 3, Some("GPU-1"), "0000:3b:00.0", 79),
            line("b", "b2", 2, Some("GPU-1"), "0000:86:00.0", 79),
            line("c", "b2", 2, None, "0000:3b:00.0", 13),
            line("d", "b2", 2, None, "0000:3b:00.0", 13),
        ]);
        let s = summarize(&l, 30, NOW);
        assert_eq!(s.gpus.len(), 2);
        let by_uuid = s.gpus.iter().find(|g| g.id == "GPU-1").unwrap();
        assert_eq!(by_uuid.bdfs, ["0000:3b:00.0", "0000:86:00.0"]);
        assert_eq!(by_uuid.uuid.as_deref(), Some("GPU-1"));
        assert_eq!(by_uuid.incidents, 2);
        let by_bdf = s.gpus.iter().find(|g| g.id == "0000:3b:00.0").unwrap();
        assert_eq!(by_bdf.uuid, None);
        assert_eq!(by_bdf.incidents, 2);
        assert_eq!(
            by_bdf.codes,
            [CodeCount {
                kind: "nvidia_xid".to_string(),
                code: Some(13),
                count: 2
            }]
        );
    }

    #[test]
    fn sorted_by_verdict_then_incident_count() {
        let l = loaded(vec![
            line("a", "b1", 3, Some("GPU-w"), "x:01", 79),
            line("b", "b1", 3, Some("GPU-o1"), "x:02", 13),
            line("c", "b1", 3, Some("GPU-o2"), "x:03", 13),
            line("d", "b1", 2, Some("GPU-o2"), "x:03", 13),
            line("e", "b1", 3, Some("GPU-r"), "x:04", 79),
            line("f", "b2", 2, Some("GPU-r"), "x:04", 79),
        ]);
        let ids: Vec<String> = summarize(&l, 30, NOW)
            .gpus
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, ["GPU-r", "GPU-w", "GPU-o2", "GPU-o1"]);
    }

    #[test]
    fn json_has_stable_keys() {
        let mut l = loaded(vec![line("a", "b1", 1, Some("GPU-1"), "x:00", 79)]);
        l.skipped = 2;
        let value: serde_json::Value =
            serde_json::from_str(&render_json(&summarize(&l, 7, NOW))).unwrap();
        assert_eq!(value["window_days"], 7);
        assert_eq!(value["skipped"], 2);
        let gpu = &value["gpus"][0];
        for key in [
            "id",
            "uuid",
            "bdfs",
            "model",
            "incidents",
            "hardware_incidents",
            "boots",
            "hardware_boots",
            "first_at_ms",
            "last_at_ms",
            "first_at",
            "last_at",
            "codes",
            "verdict",
        ] {
            assert!(gpu.get(key).is_some(), "missing {key}");
        }
        assert_eq!(gpu["verdict"], "watch");
        assert_eq!(gpu["codes"][0]["code"], 79);
    }

    #[test]
    fn text_table_lists_the_gpu_and_the_skipped_count() {
        let mut l = loaded(vec![line("a", "b1", 1, Some("GPU-1"), "x:00", 79)]);
        l.skipped = 1;
        let text = render_text(&summarize(&l, 30, NOW));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("GPU"));
        assert!(lines[1].starts_with("GPU-1"));
        assert!(lines[1].contains("xid79 x1"));
        assert!(lines[1].ends_with("watch"));
        assert!(lines[2].starts_with("skipped: 1"));
        assert!(lines.iter().all(|l| !l.ends_with(' ')));
    }

    #[test]
    fn an_empty_window_says_so() {
        let text = render_text(&summarize(&loaded(vec![]), 30, NOW));
        assert_eq!(text, "No GPU incidents in the last 30 days.\n");
    }
}
