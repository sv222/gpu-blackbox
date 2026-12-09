use std::fs;
use std::path::Path;

use serde_json::Value;

use super::faults;
use crate::quarantine::Target;
use crate::schema::v1::{Incident, IncidentStatus};

pub const MAX_LINE_BYTES: usize = 80;
pub const DEFAULT_SINCE_SECONDS: u64 = 900;
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

const INCIDENTS_DIR: &str = "incidents";
const INCIDENT_FILE: &str = "incident.json";
const POD_CHARS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Problem(String),
    Unknown(String),
}

impl Verdict {
    pub fn exit_code(&self) -> u8 {
        match self {
            Verdict::Ok => 0,
            Verdict::Problem(_) => 1,
            Verdict::Unknown(_) => 2,
        }
    }

    pub fn line(&self) -> String {
        match self {
            Verdict::Ok => "GPU ok".to_string(),
            Verdict::Problem(line) => cut(line),
            Verdict::Unknown(why) => cut(&format!("GPU state unknown: {}", clean(why))),
        }
    }
}

struct Stored {
    incident: Incident,
    raw: Value,
}

fn cut(line: &str) -> String {
    let mut end = line.len().min(MAX_LINE_BYTES);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].to_string()
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn token(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .collect()
}

fn load_all(state_dir: &Path) -> Result<Vec<Stored>, String> {
    let dir = state_dir.join(INCIDENTS_DIR);
    let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path().join(INCIDENT_FILE)) else {
            continue;
        };
        let (Ok(incident), Ok(raw)) = (
            serde_json::from_slice::<Incident>(&bytes),
            serde_json::from_slice::<Value>(&bytes),
        ) else {
            continue;
        };
        found.push(Stored { incident, raw });
    }
    Ok(found)
}

fn holds_quarantine(incident: &Incident, current_boot: &str) -> Option<String> {
    if incident.node.boot_id != current_boot {
        return None;
    }
    incident
        .quarantine
        .iter()
        .find(|q| match q.until.as_str() {
            "boot" | "until_recovery" => true,
            "incident" => incident.status == IncidentStatus::Open,
            _ => false,
        })
        .map(|q| q.target.clone())
}

fn first_text(raw: &Value, key: &str) -> Option<String> {
    raw.pointer("/attribution/candidates")?
        .as_array()?
        .iter()
        .find_map(|c| match c.get(key)? {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
}

fn describe(stored: &Stored, quarantined: Option<&str>) -> String {
    let incident = &stored.incident;
    let first = incident.triggers.first();
    let kind = first.map_or("unknown", |t| faults::kind_name(&t.kind));
    let code = first.and_then(|t| faults::kind_code(&t.kind));
    let bdf = first
        .and_then(|t| t.gpu_bdf.as_ref().map(|b| b.as_str().to_string()))
        .or_else(|| match quarantined?.parse::<Target>() {
            Ok(Target::Gpu(bdf)) => Some(bdf.as_str().to_string()),
            _ => None,
        });
    let pod: Option<String> =
        first_text(&stored.raw, "pod_uid").map(|p| token(&p).chars().take(POD_CHARS).collect());
    let job = first_text(&stored.raw, "slurm_job_id").map(|j| token(&j));
    let id = token(&incident.incident_id);

    let build = |with_pod: bool, with_job: bool| {
        let mut line = format!("GPU fault: {kind}");
        if let Some(code) = code {
            line.push_str(&format!(" {code}"));
        }
        if let Some(bdf) = &bdf {
            line.push_str(&format!(" on {bdf}"));
        }
        if let (true, Some(pod)) = (with_pod, &pod) {
            line.push_str(&format!(" pod {pod}"));
        }
        if let (true, Some(job)) = (with_job, &job) {
            line.push_str(&format!(" job {job}"));
        }
        line.push_str(&format!(" bundle {id}"));
        line
    };
    [(true, true), (false, true), (false, false)]
        .into_iter()
        .map(|(p, j)| build(p, j))
        .find(|l| l.len() <= MAX_LINE_BYTES)
        .unwrap_or_else(|| cut(&build(false, false)))
}

pub fn check(state_dir: &Path, since_seconds: u64, now_ms: i64, boot_id: Option<&str>) -> Verdict {
    let stored = match load_all(state_dir) {
        Ok(stored) => stored,
        Err(why) => return Verdict::Unknown(why),
    };
    let current_boot = boot_id.map(str::to_string).or_else(|| {
        stored
            .iter()
            .max_by_key(|s| s.incident.opened_at.wall_ms)
            .map(|s| s.incident.node.boot_id.clone())
    });
    let window_ms = i64::try_from(since_seconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let oldest = now_ms.saturating_sub(window_ms);

    let mut worst: Option<(&Stored, Option<String>)> = None;
    for s in &stored {
        let fresh = s.incident.opened_at.wall_ms >= oldest;
        let quarantined = current_boot
            .as_deref()
            .and_then(|boot| holds_quarantine(&s.incident, boot));
        if !fresh && quarantined.is_none() {
            continue;
        }
        let newer = worst
            .as_ref()
            .is_none_or(|(w, _)| s.incident.opened_at.wall_ms > w.incident.opened_at.wall_ms);
        if newer {
            worst = Some((s, quarantined));
        }
    }
    match worst {
        Some((s, quarantined)) => Verdict::Problem(describe(s, quarantined.as_deref())),
        None => Verdict::Ok,
    }
}

pub fn current_boot_id() -> Option<String> {
    fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
