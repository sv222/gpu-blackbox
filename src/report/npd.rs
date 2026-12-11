use std::fs;
use std::path::Path;

use serde_json::Value;

use super::faults;
use crate::classify::FaultClass;
use crate::export::incident_class;
use crate::quarantine::{STATE_FILE, StateFile, Target};
use crate::safe_read::{BUNDLE_FILE_CAP, DirState, FileRead, dir_state, read_regular_capped};
use crate::schema::v1::{Incident, IncidentStatus};

pub const MAX_LINE_BYTES: usize = 80;
pub const DEFAULT_SINCE_SECONDS: u64 = 900;
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

const INCIDENTS_DIR: &str = "incidents";
const INCIDENT_FILE: &str = "incident.json";
const SUPPRESSED_FILE: &str = "suppressed.jsonl";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NpdClass {
    Hardware,
    Application,
}

impl NpdClass {
    fn matches(self, class: FaultClass) -> bool {
        match self {
            NpdClass::Hardware => class == FaultClass::Hardware,
            NpdClass::Application => class == FaultClass::Application,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            NpdClass::Hardware => "GPU fault",
            NpdClass::Application => "GPU app fault",
        }
    }
}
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
    if dir_state(&dir) != DirState::Plain {
        return Err(format!("{}: not a plain directory", dir.display()));
    }
    let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let FileRead::Text(text) =
            read_regular_capped(&entry.path().join(INCIDENT_FILE), BUNDLE_FILE_CAP)
        else {
            continue;
        };
        let (Ok(incident), Ok(raw)) = (
            serde_json::from_str::<Incident>(&text),
            serde_json::from_str::<Value>(&text),
        ) else {
            continue;
        };
        found.push(Stored { incident, raw });
    }
    Ok(found)
}

fn load_state(state_dir: &Path) -> StateFile {
    match read_regular_capped(&state_dir.join(STATE_FILE), BUNDLE_FILE_CAP) {
        FileRead::Text(text) => serde_json::from_str(&text).unwrap_or_default(),
        _ => StateFile::default(),
    }
}

fn holds_quarantine(incident: &Incident, current_boot: &str, state: &StateFile) -> Option<String> {
    if incident.node.boot_id != current_boot {
        return None;
    }
    incident
        .quarantine
        .iter()
        .find(|q| match q.until.as_str() {
            "boot" => true,
            "incident" => incident.status == IncidentStatus::Open,
            "until_recovery" => state.lists(current_boot, &q.target, "until_recovery"),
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

fn describe(stored: &Stored, quarantined: Option<&str>, class: NpdClass) -> String {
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
        let mut line = format!("{}: {kind}", class.prefix());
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
    check_class(
        state_dir,
        since_seconds,
        now_ms,
        boot_id,
        NpdClass::Hardware,
    )
}

fn suppressed_hardware(state_dir: &Path, oldest_ms: i64) -> Option<String> {
    let FileRead::Text(text) =
        read_regular_capped(&state_dir.join(SUPPRESSED_FILE), BUNDLE_FILE_CAP)
    else {
        return None;
    };
    let mut newest: Option<(i64, String)> = None;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("class").and_then(Value::as_str) != Some("hardware") {
            continue;
        }
        let at = value
            .pointer("/last_at/wall_ms")
            .or_else(|| value.pointer("/at/wall_ms"))
            .and_then(Value::as_i64)
            .unwrap_or(i64::MIN);
        if at < oldest_ms {
            continue;
        }
        let Some(trigger) = value
            .get("trigger")
            .and_then(|t| serde_json::from_value::<crate::schema::v1::TriggerRec>(t.clone()).ok())
        else {
            continue;
        };
        let mut text = format!("GPU fault: {}", faults::kind_name(&trigger.kind));
        if let Some(code) = faults::kind_code(&trigger.kind) {
            text.push_str(&format!(" {code}"));
        }
        if let Some(bdf) = &trigger.gpu_bdf {
            text.push_str(&format!(" on {}", bdf.as_str()));
        }
        text.push_str(" suppressed");
        if newest.as_ref().is_none_or(|(t, _)| at > *t) {
            newest = Some((at, text));
        }
    }
    newest.map(|(_, line)| line)
}

pub fn check_class(
    state_dir: &Path,
    since_seconds: u64,
    now_ms: i64,
    boot_id: Option<&str>,
    class: NpdClass,
) -> Verdict {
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
    let state = load_state(state_dir);
    let window_ms = i64::try_from(since_seconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let oldest = now_ms.saturating_sub(window_ms);

    let mut worst: Option<(&Stored, Option<String>)> = None;
    for s in &stored {
        if !class.matches(incident_class(&s.incident)) {
            continue;
        }
        let fresh = s.incident.opened_at.wall_ms >= oldest;
        let quarantined = current_boot
            .as_deref()
            .and_then(|boot| holds_quarantine(&s.incident, boot, &state));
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
        Some((s, quarantined)) => Verdict::Problem(describe(s, quarantined.as_deref(), class)),
        None if class == NpdClass::Hardware => match suppressed_hardware(state_dir, oldest) {
            Some(line) => Verdict::Problem(line),
            None => Verdict::Ok,
        },
        None => Verdict::Ok,
    }
}

pub fn current_boot_id() -> Option<String> {
    fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::history::testutil::incident_json;

    const OPENED_MS: i64 = 1_800_000_000_000;

    fn write_bundle(state: &Path, id: &str) {
        let dir = state.join("incidents").join(id);
        fs::create_dir_all(&dir).unwrap();
        let triggers = [(
            json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
            Some("0000:3b:00.0"),
        )];
        let value = incident_json(id, "boot-a", OPENED_MS, &triggers);
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
    }

    fn check_now(state: &Path) -> Verdict {
        check(state, 900, OPENED_MS + 1000, Some("boot-b"))
    }

    #[test]
    fn a_plain_bundle_is_found() {
        let state = TempDir::new().unwrap();
        write_bundle(state.path(), "inc-1");
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn a_fifo_symlink_or_oversize_incident_json_is_ignored_without_blocking() {
        let state = TempDir::new().unwrap();
        let incidents = state.path().join("incidents");
        for name in ["fifo", "link", "big"] {
            fs::create_dir_all(incidents.join(name)).unwrap();
        }
        nix::unistd::mkfifo(
            &incidents.join("fifo/incident.json"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/zero", incidents.join("link/incident.json")).unwrap();
        let big = fs::File::create(incidents.join("big/incident.json")).unwrap();
        big.set_len(BUNDLE_FILE_CAP + 1).unwrap();
        assert_eq!(check_now(state.path()), Verdict::Ok);
    }

    fn write_recovery_bundle(state: &Path, id: &str) {
        let dir = state.join("incidents").join(id);
        fs::create_dir_all(&dir).unwrap();
        let triggers = [(
            json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
            Some("0000:3b:00.0"),
        )];
        let mut value = incident_json(id, "boot-a", OPENED_MS, &triggers);
        value["quarantine"] = json!([{
            "target": "gpu:0000:3b:00.0",
            "reason": "nvidia_xid",
            "until": "until_recovery"
        }]);
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
    }

    fn write_state_file(state: &Path, boot: &str, entries: serde_json::Value) {
        let value = json!({"boot_id": boot, "entries": entries});
        fs::write(state.join("quarantine.json"), value.to_string()).unwrap();
    }

    fn recovery_entry() -> serde_json::Value {
        json!([{
            "target": "gpu:0000:3b:00.0",
            "until": "until_recovery",
            "reason": "nvidia_xid"
        }])
    }

    fn check_late(state: &Path) -> Verdict {
        check(state, 900, OPENED_MS + 16 * 60 * 1000, Some("boot-a"))
    }

    #[test]
    fn an_until_recovery_quarantine_holds_the_check_past_the_window() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        write_state_file(state.path(), "boot-a", recovery_entry());
        assert!(matches!(check_late(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn the_check_is_released_when_the_recovery_is_lifted() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        write_state_file(state.path(), "boot-a", json!([]));
        assert_eq!(check_late(state.path()), Verdict::Ok);
    }

    #[test]
    fn a_state_file_of_another_boot_holds_nothing() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        write_state_file(state.path(), "boot-z", recovery_entry());
        assert_eq!(check_late(state.path()), Verdict::Ok);
    }

    #[test]
    fn without_a_state_file_an_until_recovery_bundle_holds_nothing_past_the_window() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        assert_eq!(check_late(state.path()), Verdict::Ok);
    }

    #[test]
    fn a_symlinked_incidents_dir_is_unknown() {
        let state = TempDir::new().unwrap();
        let elsewhere = TempDir::new().unwrap();
        write_bundle(elsewhere.path(), "inc-1");
        std::os::unix::fs::symlink(
            elsewhere.path().join("incidents"),
            state.path().join("incidents"),
        )
        .unwrap();
        assert!(matches!(check_now(state.path()), Verdict::Unknown(_)));
    }
}
