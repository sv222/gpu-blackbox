pub mod faults;
pub mod npd;
pub mod render;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::classify::TriggerKind;
use crate::schema::v1::{Incident, IncidentStatus, QuarantineRec, RedactionCount, TriggerRec};

pub use faults::XID_CATALOG_URL;

const INCIDENT_FILE: &str = "incident.json";
const ENVIRONMENT_FILE: &str = "environment.json";
const SUPPORTED_SCHEMA: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error(
        "cannot read {path}: {source}. Pass a bundle directory that holds incident.json, for example <state-dir>/incidents/<id>"
    )]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{path} is not a valid incident.json: {source}")]
    Parse {
        path: String,
        source: serde_json::Error,
    },
    #[error("schema_version {0} is newer than this tool supports ({SUPPORTED_SCHEMA})")]
    Schema(u32),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct GpuRef {
    pub bdf: String,
    pub model: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Summary {
    pub headline: String,
    pub status: String,
    pub opened_at: String,
    pub closed_at: Option<String>,
    pub duration_seconds: Option<u64>,
    pub hostname: String,
    pub kernel: String,
    pub boot_id: String,
    pub nvidia_driver: Option<String>,
    pub daemon_version: Option<String>,
    pub gpus: Vec<GpuRef>,
    pub trigger_count: usize,
    pub followup_count: u64,
    pub related_to: Option<String>,
    pub quarantine: Vec<QuarantineRec>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Holder {
    pub gpu: Option<String>,
    pub pid: u32,
    pub comm: String,
    pub cmdline: Vec<String>,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slurm_job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slurm_step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<Map<String, Value>>,
    pub vram_bytes: Option<u64>,
    pub confidence: String,
    pub via_mps: bool,
    pub exited_before_trigger: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Unheld {
    pub gpu: Option<String>,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Holders {
    pub candidates: Vec<Holder>,
    pub unattributed: Vec<Unheld>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Finding {
    pub kind: String,
    pub code: Option<u32>,
    pub gpus: Vec<String>,
    pub occurrences: usize,
    pub title: String,
    pub meaning: String,
    pub likely_cause: String,
    pub next_action: String,
    pub known: bool,
    pub reference: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TimelineEntry {
    pub at: String,
    pub wall_ms: i64,
    pub event: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct WarningLine {
    pub code: String,
    pub detail: String,
    pub at: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SourceLine {
    pub name: String,
    pub state: String,
    pub detail: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct DataQuality {
    pub environment_file: String,
    pub warnings: Vec<WarningLine>,
    pub sources_not_ok: Vec<SourceLine>,
    pub errors: Vec<String>,
    pub truncated: Vec<String>,
    pub redacted: Vec<RedactionCount>,
    pub triggers_dropped: u64,
    pub backfilled_triggers: usize,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct VendorTicket {
    pub files: Vec<String>,
    pub steps: Vec<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Report {
    pub incident_id: String,
    pub summary: Summary,
    pub holders: Holders,
    pub faults: Vec<Finding>,
    pub timeline: Vec<TimelineEntry>,
    pub data_quality: DataQuality,
    pub vendor_ticket: VendorTicket,
}

enum Env {
    Present(Value),
    Missing,
    Unreadable,
}

pub fn load(bundle_dir: &Path) -> Result<Report, ReportError> {
    let incident_path = bundle_dir.join(INCIDENT_FILE);
    let bytes = fs::read(&incident_path).map_err(|source| ReportError::Read {
        path: incident_path.display().to_string(),
        source,
    })?;
    let parse = |source| ReportError::Parse {
        path: incident_path.display().to_string(),
        source,
    };
    let incident: Incident = serde_json::from_slice(&bytes).map_err(parse)?;
    let raw: Value = serde_json::from_slice(&bytes).map_err(parse)?;
    if incident.schema_version > SUPPORTED_SCHEMA {
        return Err(ReportError::Schema(incident.schema_version));
    }
    let environment = match fs::read(bundle_dir.join(ENVIRONMENT_FILE)) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) => Env::Present(value),
            Err(_) => Env::Unreadable,
        },
        Err(_) => Env::Missing,
    };
    Ok(build(&incident, &raw, &environment))
}

pub fn utc(wall_ms: i64) -> String {
    let secs = wall_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

static DRIVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Kernel Module\s+(\S+)").expect("valid regex"));

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

fn gpus_of(environment: &Env) -> Vec<GpuRef> {
    let Env::Present(env) = environment else {
        return Vec::new();
    };
    env.get("gpus")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|g| {
                    Some(GpuRef {
                        bdf: text(g, "bdf")?,
                        model: text(g, "model"),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn driver_of(environment: &Env) -> Option<String> {
    let Env::Present(env) = environment else {
        return None;
    };
    let version = text(env, "nvidia_version")?;
    DRIVER
        .captures(&version)
        .map(|c| c[1].to_string())
        .or(Some(version.trim().to_string()))
}

fn status_text(status: IncidentStatus) -> &'static str {
    match status {
        IncidentStatus::Open => "open",
        IncidentStatus::Closed => "closed",
        IncidentStatus::Interrupted => {
            "interrupted (the daemon stopped before the incident closed)"
        }
    }
}

fn trigger_gpus(triggers: &[TriggerRec]) -> Vec<String> {
    let mut gpus: Vec<String> = Vec::new();
    for t in triggers {
        if let Some(bdf) = &t.gpu_bdf {
            let bdf = bdf.as_str().to_string();
            if !gpus.contains(&bdf) {
                gpus.push(bdf);
            }
        }
    }
    gpus
}

fn headline(incident: &Incident, known: &[GpuRef]) -> String {
    let Some(first) = incident.triggers.first() else {
        return "Incident without a recorded trigger".to_string();
    };
    let fault = faults::fault_for(&first.kind);
    let mut line = faults::label(&first.kind);
    if fault.known && faults::kind_code(&first.kind).is_some() {
        let title = fault.title.split_once(": ").map_or(&*fault.title, |t| t.1);
        let _ = write!(line, " ({title})");
    }
    if let Some(bdf) = &first.gpu_bdf {
        let _ = write!(line, " on GPU {}", bdf.as_str());
        let model = known
            .iter()
            .find(|g| g.bdf == bdf.as_str())
            .and_then(|g| g.model.as_deref());
        if let Some(model) = model {
            let _ = write!(line, " ({model})");
        }
    }
    line
}

fn holders_of(incident: &Incident, raw: &Value) -> Holders {
    let extras = raw
        .pointer("/attribution/candidates")
        .and_then(Value::as_array);
    let candidates = incident
        .attribution
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let extra = extras.and_then(|list| list.get(i));
            let slurm = |key: &str| {
                extra
                    .and_then(|e| e.get(key))
                    .and_then(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .filter(|s| !s.is_empty())
            };
            Holder {
                gpu: c.gpu_bdf.as_ref().map(|b| b.as_str().to_string()),
                pid: c.pid,
                comm: c.comm.clone(),
                cmdline: c.cmdline.clone(),
                pod_uid: c.pod_uid.clone(),
                container_id: c.container_id.clone(),
                slurm_job_id: slurm("slurm_job_id"),
                slurm_step: slurm("slurm_step"),
                env: extra
                    .and_then(|e| e.get("env"))
                    .and_then(Value::as_object)
                    .filter(|m| !m.is_empty())
                    .cloned(),
                vram_bytes: c.vram_bytes,
                confidence: serde_json::to_value(c.confidence)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default(),
                via_mps: c.via_mps,
                exited_before_trigger: c.exited_before_trigger,
            }
        })
        .collect();
    let unattributed = incident
        .attribution
        .unattributed
        .iter()
        .map(|u| Unheld {
            gpu: u.gpu.as_ref().map(|b| b.as_str().to_string()),
            reason: u.reason.clone(),
        })
        .collect();
    Holders {
        candidates,
        unattributed,
    }
}

fn findings_of(incident: &Incident) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for t in &incident.triggers {
        let family = faults::family(&t.kind);
        let code = faults::kind_code(&t.kind);
        let gpu = t.gpu_bdf.as_ref().map(|b| b.as_str().to_string());
        let existing = findings
            .iter_mut()
            .find(|f| f.kind == family && f.code == code);
        if let Some(f) = existing {
            f.occurrences += 1;
            if let Some(gpu) = gpu
                && !f.gpus.contains(&gpu)
            {
                f.gpus.push(gpu);
            }
            continue;
        }
        let fault = faults::fault_for(&t.kind);
        findings.push(Finding {
            kind: family.to_string(),
            code,
            gpus: gpu.into_iter().collect(),
            occurrences: 1,
            title: fault.title,
            meaning: fault.meaning,
            likely_cause: fault.likely_cause,
            next_action: fault.next_action,
            known: fault.known,
            reference: faults::is_nvidia(&t.kind).then(|| XID_CATALOG_URL.to_string()),
        });
    }
    findings
}

fn timeline_of(incident: &Incident) -> Vec<TimelineEntry> {
    let mut entries: Vec<TimelineEntry> = Vec::new();
    let mut push = |wall_ms: i64, event: String| {
        entries.push(TimelineEntry {
            at: utc(wall_ms),
            wall_ms,
            event,
        });
    };
    if let Some(at) = incident.windows.first_at {
        push(
            at.wall_ms,
            format!(
                "First ring sample ({} samples before the fault)",
                incident.windows.pre_count
            ),
        );
    }
    push(incident.opened_at.wall_ms, "Incident opened".to_string());
    for t in &incident.triggers {
        let mut event = format!("Trigger: {}", faults::label(&t.kind));
        if let Some(bdf) = &t.gpu_bdf {
            let _ = write!(event, " on {}", bdf.as_str());
        }
        if !t.source.is_empty() {
            let _ = write!(event, " (seen by {})", t.source.join(", "));
        }
        if t.backfilled {
            event.push_str(", read from the kernel log at startup");
        }
        push(t.received_at.wall_ms, event);
    }
    if incident.followup_count > 0
        && let Some(at) = incident.last_followup_at
    {
        push(
            at.wall_ms,
            format!(
                "Last of {} followup events (see followups.jsonl)",
                incident.followup_count
            ),
        );
    }
    if let Some(at) = incident.windows.last_at {
        push(
            at.wall_ms,
            format!(
                "Last ring sample ({} samples after the fault)",
                incident.windows.post_count
            ),
        );
    }
    if let Some(at) = incident.closed_at {
        push(at.wall_ms, "Incident closed".to_string());
    }
    entries.sort_by_key(|e| e.wall_ms);
    entries
}

fn data_quality_of(incident: &Incident, environment: &Env) -> DataQuality {
    let c = &incident.collection;
    DataQuality {
        environment_file: match environment {
            Env::Present(_) => "present",
            Env::Missing => "missing",
            Env::Unreadable => "unreadable",
        }
        .to_string(),
        warnings: c
            .warnings
            .iter()
            .map(|w| WarningLine {
                code: w.code.clone(),
                detail: w.detail.clone(),
                at: utc(w.at.wall_ms),
            })
            .collect(),
        sources_not_ok: c
            .sources
            .iter()
            .filter(|s| s.state != "ok")
            .map(|s| SourceLine {
                name: s.name.clone(),
                state: s.state.clone(),
                detail: s.detail.clone(),
            })
            .collect(),
        errors: c.errors.clone(),
        truncated: c.truncated.clone(),
        redacted: c.redacted.clone(),
        triggers_dropped: c.triggers_dropped,
        backfilled_triggers: incident.triggers.iter().filter(|t| t.backfilled).count(),
    }
}

fn vendor_ticket_of(incident: &Incident, environment: &Env) -> VendorTicket {
    let mut files = vec![INCIDENT_FILE.to_string()];
    let mut listed: Vec<String> = incident.files.iter().map(|f| f.name.clone()).collect();
    if matches!(environment, Env::Present(_) | Env::Unreadable)
        && !listed.iter().any(|n| n == ENVIRONMENT_FILE)
    {
        listed.push(ENVIRONMENT_FILE.to_string());
    }
    listed.sort();
    listed.dedup();
    files.extend(listed.into_iter().filter(|n| n != INCIDENT_FILE));

    let mut steps = vec![
        "Attach the files above from the bundle directory. The bundle is already redacted, but read it before you send it.".to_string(),
        "Say which GPU model, driver version and kernel the node runs. The summary above has them.".to_string(),
        "Say what the node did after the fault: reset, reboot, drain, or nothing.".to_string(),
    ];
    let kinds = incident.triggers.iter().map(|t| &t.kind);
    if kinds.clone().any(faults::is_nvidia) {
        steps.push(
            "NVIDIA: run `nvidia-bug-report.sh` as root on the node and attach the archive. Run it before a reset or reboot if you can.".to_string(),
        );
    }
    if kinds.clone().any(faults::is_amd) {
        steps.push(
            "AMD: attach the amdgpu RAS files from /sys/class/drm/card*/device/ras/ and the output of `dmesg`.".to_string(),
        );
    }
    if kinds.clone().any(faults::is_intel) {
        steps.push(
            "Intel: attach the GPU error state from /sys/class/drm/card*/error and the output of `dmesg`.".to_string(),
        );
    }
    if kinds
        .clone()
        .any(|k| matches!(k, TriggerKind::PcieAer { .. }))
    {
        steps.push(
            "PCIe: attach the output of `lspci -vv` for the GPU and the ports above it."
                .to_string(),
        );
    }
    VendorTicket { files, steps }
}

fn build(incident: &Incident, raw: &Value, environment: &Env) -> Report {
    let gpus = gpus_of(environment);
    let duration_seconds = incident.closed_at.map(|c| {
        let ms = c.wall_ms.saturating_sub(incident.opened_at.wall_ms);
        u64::try_from(ms).unwrap_or(0) / 1000
    });
    let daemon_version = match environment {
        Env::Present(env) => text(env, "daemon_version"),
        _ => None,
    };
    let summary = Summary {
        headline: headline(incident, &gpus),
        status: status_text(incident.status).to_string(),
        opened_at: utc(incident.opened_at.wall_ms),
        closed_at: incident.closed_at.map(|c| utc(c.wall_ms)),
        duration_seconds,
        hostname: incident.node.hostname.clone(),
        kernel: incident.node.kernel.clone(),
        boot_id: incident.node.boot_id.clone(),
        nvidia_driver: driver_of(environment),
        daemon_version,
        gpus: {
            let involved = trigger_gpus(&incident.triggers);
            gpus.iter()
                .filter(|g| involved.contains(&g.bdf))
                .cloned()
                .chain(
                    involved
                        .iter()
                        .filter(|b| !gpus.iter().any(|g| &g.bdf == *b))
                        .map(|b| GpuRef {
                            bdf: b.clone(),
                            model: None,
                        }),
                )
                .collect()
        },
        trigger_count: incident.triggers.len(),
        followup_count: incident.followup_count,
        related_to: incident.related_to.clone(),
        quarantine: incident.quarantine.clone(),
    };
    Report {
        incident_id: incident.incident_id.clone(),
        summary,
        holders: holders_of(incident, raw),
        faults: findings_of(incident),
        timeline: timeline_of(incident),
        data_quality: data_quality_of(incident, environment),
        vendor_ticket: vendor_ticket_of(incident, environment),
    }
}

pub fn render_json(report: &Report) -> String {
    let mut out = serde_json::to_string_pretty(report).expect("report serializes");
    out.push('\n');
    out
}

pub fn holder_env_line(env: &Map<String, Value>) -> String {
    let sorted: BTreeMap<&String, &Value> = env.iter().collect();
    sorted
        .into_iter()
        .map(|(k, v)| match v {
            Value::String(s) => format!("{k}={s}"),
            other => format!("{k}={other}"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formats_known_instants() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_765_180_812_000), "2025-12-08 08:00:12 UTC");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
    }
}
