use std::fmt::Write as _;

use super::{Holder, Report, holder_env_line};

const MAX_TIMELINE_TRIGGERS: usize = 30;
const MAX_LISTED: usize = 20;
const MAX_CMDLINE_CHARS: usize = 200;

fn cell(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    flat.replace('|', "\\|")
}

fn code(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("`{}`", flat.replace('`', "'"))
}

fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max).collect();
    format!("{cut}...")
}

fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn duration(seconds: u64) -> String {
    match seconds {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min {} s", s / 60, s % 60),
        s => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

fn slurm_cell(h: &Holder) -> String {
    match (&h.slurm_job_id, &h.slurm_step) {
        (Some(job), Some(step)) => format!("{job} (step {step})"),
        (Some(job), None) => job.clone(),
        _ => "-".to_string(),
    }
}

fn notes_cell(h: &Holder) -> String {
    let mut notes = Vec::new();
    if h.exited_before_trigger {
        notes.push("exited before the fault");
    }
    if h.via_mps {
        notes.push("through MPS");
    }
    if notes.is_empty() {
        "-".to_string()
    } else {
        notes.join(", ")
    }
}

pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    let s = &report.summary;
    let _ = writeln!(out, "# GPU incident {}\n", report.incident_id);

    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "- What: {}", s.headline);
    let _ = writeln!(out, "- Status: {}", s.status);
    let _ = writeln!(out, "- Opened: {}", s.opened_at);
    match (&s.closed_at, s.duration_seconds) {
        (Some(at), Some(d)) => {
            let _ = writeln!(out, "- Closed: {at} (after {})", duration(d));
        }
        _ => {
            let _ = writeln!(out, "- Closed: not closed");
        }
    }
    let _ = writeln!(
        out,
        "- Node: {}, kernel {}, boot {}",
        s.hostname, s.kernel, s.boot_id
    );
    for g in &s.gpus {
        let model = g.model.as_deref().unwrap_or("model unknown");
        let _ = writeln!(out, "- GPU: {} ({model})", g.bdf);
    }
    if let Some(driver) = &s.nvidia_driver {
        let _ = writeln!(out, "- NVIDIA driver: {driver}");
    }
    if let Some(version) = &s.daemon_version {
        let _ = writeln!(out, "- gpu-blackbox: {version}");
    }
    let _ = writeln!(
        out,
        "- Triggers: {}, followup events: {}",
        s.trigger_count, s.followup_count
    );
    if let Some(prev) = &s.related_to {
        let _ = writeln!(out, "- Related to the previous incident: {prev}");
    }
    if s.quarantine.is_empty() {
        let _ = writeln!(out, "- Quarantine: none");
    }
    for q in &s.quarantine {
        let _ = writeln!(
            out,
            "- Quarantine: {} ({}, until {})",
            q.target, q.reason, q.until
        );
    }

    let _ = writeln!(out, "\n## Who held the GPU\n");
    let holders = &report.holders;
    if holders.candidates.is_empty() {
        let _ = writeln!(out, "No process was found holding the GPU.");
    } else {
        let any_slurm = holders.candidates.iter().any(|h| h.slurm_job_id.is_some());
        let mut header = vec!["GPU", "PID", "Command", "Pod UID", "Container"];
        if any_slurm {
            header.push("Slurm job");
        }
        header.extend(["VRAM", "Confidence", "Notes"]);
        let _ = writeln!(out, "| {} |", header.join(" | "));
        let _ = writeln!(out, "|{}", "---|".repeat(header.len()));
        for h in &holders.candidates {
            let mut row = vec![
                cell(h.gpu.as_deref().unwrap_or("-")),
                h.pid.to_string(),
                cell(&h.comm),
                cell(h.pod_uid.as_deref().unwrap_or("-")),
                cell(
                    &h.container_id
                        .as_deref()
                        .map_or("-".to_string(), |c| c.chars().take(12).collect()),
                ),
            ];
            if any_slurm {
                row.push(cell(&slurm_cell(h)));
            }
            row.push(h.vram_bytes.map_or("-".to_string(), bytes));
            row.push(cell(&h.confidence));
            row.push(notes_cell(h));
            let _ = writeln!(out, "| {} |", row.join(" | "));
        }
        let with_cmdline: Vec<&Holder> = holders
            .candidates
            .iter()
            .filter(|h| !h.cmdline.is_empty())
            .collect();
        if !with_cmdline.is_empty() {
            let _ = writeln!(out, "\nCommand lines:\n");
            for h in with_cmdline {
                let line = short(&h.cmdline.join(" "), MAX_CMDLINE_CHARS);
                let _ = writeln!(out, "- pid {}: {}", h.pid, code(&line));
            }
        }
        let with_env: Vec<&Holder> = holders
            .candidates
            .iter()
            .filter(|h| h.env.is_some())
            .collect();
        if !with_env.is_empty() {
            let _ = writeln!(out, "\nEnvironment values kept by the allowlist:\n");
            for h in with_env {
                if let Some(env) = &h.env {
                    let _ = writeln!(out, "- pid {}: {}", h.pid, code(&holder_env_line(env)));
                }
            }
        }
    }
    if !holders.unattributed.is_empty() {
        let _ = writeln!(out, "\nGPUs without a candidate:\n");
        for u in &holders.unattributed {
            let _ = writeln!(
                out,
                "- {}: {}",
                u.gpu.as_deref().unwrap_or("unknown GPU"),
                u.reason
            );
        }
    }

    let _ = writeln!(out, "\n## What the fault means and the next action\n");
    if report.faults.is_empty() {
        let _ = writeln!(out, "The bundle has no triggers.");
    }
    for f in &report.faults {
        let _ = writeln!(out, "### {}\n", f.title);
        let mut seen = format!("Seen {} time", f.occurrences);
        if f.occurrences != 1 {
            seen.push('s');
        }
        if !f.gpus.is_empty() {
            let _ = write!(seen, " on {}", f.gpus.join(", "));
        }
        let _ = writeln!(out, "- {seen}.");
        let _ = writeln!(out, "- Meaning: {}", f.meaning);
        let _ = writeln!(out, "- Likely cause: {}", f.likely_cause);
        let _ = writeln!(out, "- Next action: {}", f.next_action);
        if let Some(url) = &f.reference {
            let _ = writeln!(out, "- Source: NVIDIA Xid catalog, {url}");
        }
        out.push('\n');
    }
    if report.faults.is_empty() {
        out.push('\n');
    }

    let _ = writeln!(out, "## Timeline\n");
    let mut triggers_shown = 0;
    let mut skipped = 0;
    for e in &report.timeline {
        if e.event.starts_with("Trigger: ") {
            triggers_shown += 1;
            if triggers_shown > MAX_TIMELINE_TRIGGERS {
                skipped += 1;
                continue;
            }
        }
        let _ = writeln!(out, "- {}: {}", e.at, e.event);
    }
    if skipped > 0 {
        let _ = writeln!(out, "- {skipped} more triggers are in incident.json");
    }
    if s.status != "closed" && s.closed_at.is_none() {
        let _ = writeln!(out, "- The incident has no closing time yet");
    }

    let q = &report.data_quality;
    let _ = writeln!(out, "\n## Data quality\n");
    let mut problems = 0;
    if q.environment_file != "present" {
        problems += 1;
        let _ = writeln!(
            out,
            "- environment.json is {}. GPU model and driver version are unknown.",
            q.environment_file
        );
    }
    for w in q.warnings.iter().take(MAX_LISTED) {
        problems += 1;
        let _ = writeln!(out, "- Warning {} at {}: {}", code(&w.code), w.at, w.detail);
    }
    if q.warnings.len() > MAX_LISTED {
        let _ = writeln!(
            out,
            "- {} more warnings are in incident.json",
            q.warnings.len() - MAX_LISTED
        );
    }
    for src in &q.sources_not_ok {
        problems += 1;
        let _ = writeln!(
            out,
            "- Source {} is {}{}",
            code(&src.name),
            src.state,
            src.detail
                .as_deref()
                .map(|d| format!(": {d}"))
                .unwrap_or_default()
        );
    }
    for e in q.errors.iter().take(MAX_LISTED) {
        problems += 1;
        let _ = writeln!(out, "- Error: {e}");
    }
    for t in &q.truncated {
        problems += 1;
        let _ = writeln!(out, "- File cut at a size cap: {t}");
    }
    if q.triggers_dropped > 0 {
        problems += 1;
        let _ = writeln!(
            out,
            "- {} triggers did not fit in incident.json. They are in followups.jsonl.",
            q.triggers_dropped
        );
    }
    if q.backfilled_triggers > 0 {
        problems += 1;
        let _ = writeln!(
            out,
            "- {} triggers were read from the kernel log at daemon start. Their times and process lists are less exact.",
            q.backfilled_triggers
        );
    }
    if problems == 0 {
        let _ = writeln!(out, "- No data quality problems were recorded.");
    }
    if !q.redacted.is_empty() {
        let list: Vec<String> = q
            .redacted
            .iter()
            .map(|r| format!("{} x{}", r.rule, r.count))
            .collect();
        let _ = writeln!(out, "- Redaction applied: {}", list.join(", "));
    }

    let v = &report.vendor_ticket;
    let _ = writeln!(out, "\n## For the vendor ticket\n");
    let _ = writeln!(out, "Files to attach:\n");
    for f in &v.files {
        let _ = writeln!(out, "- {f}");
    }
    let _ = writeln!(out, "\nSteps:\n");
    for (i, step) in v.steps.iter().enumerate() {
        let _ = writeln!(out, "{}. {step}", i + 1);
    }
    out
}
