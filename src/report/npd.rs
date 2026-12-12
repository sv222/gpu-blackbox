use std::fs;
use std::path::Path;

use serde_json::Value;

use super::faults;
use crate::classify::FaultClass;
use crate::export::incident_class;
use crate::quarantine::{HEARTBEAT_FILE, STATE_FILE, StateFile, Target};
use crate::safe_read::{BUNDLE_FILE_CAP, DirState, FileRead, dir_state, read_regular_capped};
use crate::schema::v1::{Incident, IncidentStatus};

pub const MAX_LINE_BYTES: usize = 80;
pub const DEFAULT_SINCE_SECONDS: u64 = 900;
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
pub const HEARTBEAT_STALE_MS: i64 = 300_000;
pub const MIN_FREE_BYTES: u64 = 1 << 20;
pub const STARTING_GRACE_MS: i64 = 600_000;
pub const UPTIME_PATH: &str = "/proc/uptime";
const UNKNOWN_BOOT: &str = "unknown";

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
    Starting,
}

impl Verdict {
    pub fn exit_code(&self) -> u8 {
        match self {
            Verdict::Ok | Verdict::Starting => 0,
            Verdict::Problem(_) => 1,
            Verdict::Unknown(_) => 2,
        }
    }

    pub fn line(&self) -> String {
        match self {
            Verdict::Ok => "GPU ok".to_string(),
            Verdict::Starting => "GPU ok, daemon starting".to_string(),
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

fn same_boot(a: &str, b: &str) -> bool {
    a == b || a == UNKNOWN_BOOT || b == UNKNOWN_BOOT
}

fn in_boot(incident: &Incident, boot: &str, boot_started_ms: Option<i64>) -> bool {
    if incident.node.boot_id == UNKNOWN_BOOT && boot != UNKNOWN_BOOT {
        return boot_started_ms.is_none_or(|started| incident.opened_at.wall_ms >= started);
    }
    same_boot(&incident.node.boot_id, boot)
}

fn state_lists(state: &StateFile, boot: &str, target: &str, until: &str) -> bool {
    same_boot(&state.boot_id, boot)
        && state
            .entries
            .iter()
            .any(|e| e.target == target && e.until == until)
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

fn load_state(state_dir: &Path) -> Result<StateFile, String> {
    match read_regular_capped(&state_dir.join(STATE_FILE), BUNDLE_FILE_CAP) {
        FileRead::Text(text) => {
            serde_json::from_str(&text).map_err(|e| format!("{STATE_FILE} is corrupt: {e}"))
        }
        FileRead::Missing => Ok(StateFile::default()),
        FileRead::Skipped => Err(format!("{STATE_FILE} is not a readable regular file")),
    }
}

fn is_own_target(incident: &Incident, target: &str) -> bool {
    let Ok(Target::Gpu(gpu)) = target.parse::<Target>() else {
        return false;
    };
    incident
        .triggers
        .iter()
        .any(|t| t.gpu_bdf.as_ref().is_none_or(|b| *b == gpu))
}

fn held_targets(
    incident: &Incident,
    current_boot: &str,
    boot_started_ms: Option<i64>,
    state: &StateFile,
) -> Vec<String> {
    if !in_boot(incident, current_boot, boot_started_ms) {
        return Vec::new();
    }
    incident
        .quarantine
        .iter()
        .filter(|q| is_own_target(incident, &q.target))
        .filter(|q| match q.until.as_str() {
            "boot" => true,
            "incident" => incident.status == IncidentStatus::Open,
            "until_recovery" => state_lists(state, current_boot, &q.target, "until_recovery"),
            _ => false,
        })
        .map(|q| q.target.clone())
        .collect()
}

fn recovered(incident: &Incident, current_boot: &str, state: &StateFile) -> bool {
    if !same_boot(&state.boot_id, current_boot) || incident.triggers.is_empty() {
        return false;
    }
    incident.triggers.iter().all(|t| {
        let Some(gpu) = &t.gpu_bdf else {
            return false;
        };
        let target = Target::Gpu(gpu.clone()).to_string();
        incident
            .quarantine
            .iter()
            .any(|q| q.target == target && q.until == "until_recovery")
            && !state.entries.iter().any(|e| e.target == target)
    })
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

fn describe(stored: &Stored, held: &[String], others: &[String], class: NpdClass) -> String {
    let incident = &stored.incident;
    let held_gpus: Vec<String> = held
        .iter()
        .filter_map(|t| match t.parse::<Target>() {
            Ok(Target::Gpu(bdf)) => Some(bdf.as_str().to_string()),
            _ => None,
        })
        .collect();
    let lead = held_gpus
        .first()
        .and_then(|gpu| {
            incident.triggers.iter().find(|t| {
                t.gpu_bdf
                    .as_ref()
                    .is_some_and(|b| b.as_str() == gpu.as_str())
            })
        })
        .or_else(|| incident.triggers.first());
    let kind = lead.map_or("unknown", |t| faults::kind_name(&t.kind));
    let code = lead.and_then(|t| faults::kind_code(&t.kind));
    let gpus: Vec<String> = if held_gpus.is_empty() {
        let mut seen: Vec<String> = Vec::new();
        for bdf in lead
            .into_iter()
            .chain(incident.triggers.iter())
            .filter_map(|t| t.gpu_bdf.as_ref())
        {
            if !seen.iter().any(|s| s == bdf.as_str()) {
                seen.push(bdf.as_str().to_string());
            }
        }
        seen
    } else {
        held_gpus
    };
    let mut gpus = gpus;
    for gpu in others {
        if !gpus.iter().any(|g| g == gpu) {
            gpus.push(gpu.clone());
        }
    }
    let pod: Option<String> =
        first_text(&stored.raw, "pod_uid").map(|p| token(&p).chars().take(POD_CHARS).collect());
    let job = first_text(&stored.raw, "slurm_job_id").map(|j| token(&j));
    let id = token(&incident.incident_id);

    let build = |shown: usize, with_pod: bool, with_job: bool| {
        let mut line = format!("{}: {kind}", class.prefix());
        if let Some(code) = code {
            line.push_str(&format!(" {code}"));
        }
        if shown > 0 {
            line.push_str(&format!(" on {}", gpus[..shown].join(",")));
            if shown < gpus.len() {
                line.push_str(&format!(" +{}", gpus.len() - shown));
            }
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
    (1..=gpus.len().max(1))
        .rev()
        .flat_map(|n| {
            [(true, true), (false, true), (false, false)]
                .into_iter()
                .map(move |(p, j)| (n, p, j))
        })
        .map(|(n, p, j)| build(n.min(gpus.len()), p, j))
        .find(|l| l.len() <= MAX_LINE_BYTES)
        .unwrap_or_else(|| cut(&build(gpus.len().min(1), false, false)))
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

fn suppressed_hardware(
    state_dir: &Path,
    oldest_ms: i64,
    current_boot: Option<&str>,
) -> Option<String> {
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
        if let (Some(line_boot), Some(boot)) =
            (value.get("boot_id").and_then(Value::as_str), current_boot)
            && !same_boot(line_boot, boot)
        {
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
    check_class_at(state_dir, since_seconds, now_ms, boot_id, class, None)
}

pub fn check_class_at(
    state_dir: &Path,
    since_seconds: u64,
    now_ms: i64,
    boot_id: Option<&str>,
    class: NpdClass,
    boot_started_ms: Option<i64>,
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
    let (state, state_error) = match load_state(state_dir) {
        Ok(state) => (state, None),
        Err(why) => (StateFile::default(), Some(why)),
    };
    let window_ms = i64::try_from(since_seconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let oldest = now_ms.saturating_sub(window_ms);

    let mut flagged: Vec<(&Stored, Vec<String>)> = Vec::new();
    for s in &stored {
        if !class.matches(incident_class(&s.incident)) {
            continue;
        }
        if current_boot
            .as_deref()
            .is_some_and(|boot| !in_boot(&s.incident, boot, boot_started_ms))
        {
            continue;
        }
        if current_boot
            .as_deref()
            .is_some_and(|boot| recovered(&s.incident, boot, &state))
        {
            continue;
        }
        let fresh = s.incident.opened_at.wall_ms >= oldest;
        let held = current_boot
            .as_deref()
            .map(|boot| held_targets(&s.incident, boot, boot_started_ms, &state))
            .unwrap_or_default();
        if !fresh && held.is_empty() {
            continue;
        }
        flagged.push((s, held));
    }
    flagged.sort_by(|(a, a_held), (b, b_held)| {
        a_held
            .is_empty()
            .cmp(&b_held.is_empty())
            .then_with(|| {
                b.incident
                    .opened_at
                    .wall_ms
                    .cmp(&a.incident.opened_at.wall_ms)
            })
            .then_with(|| a.incident.incident_id.cmp(&b.incident.incident_id))
    });
    if let Some(((lead, held), rest)) = flagged.split_first() {
        let others: Vec<String> = rest
            .iter()
            .flat_map(|(_, held)| held.iter())
            .filter_map(|t| match t.parse::<Target>() {
                Ok(Target::Gpu(bdf)) => Some(bdf.as_str().to_string()),
                _ => None,
            })
            .collect();
        return Verdict::Problem(describe(lead, held, &others, class));
    }
    if class == NpdClass::Hardware {
        let boot = current_boot
            .as_deref()
            .or(Some(state.boot_id.as_str()).filter(|b| !b.is_empty()));
        if let Some(line) = state_quarantine_line(&state, boot) {
            return Verdict::Problem(line);
        }
        if let Some(line) = suppressed_hardware(state_dir, oldest, boot) {
            return Verdict::Problem(line);
        }
    }
    if let Some(why) = state_error {
        return Verdict::Unknown(why);
    }
    match state_dir_health(state_dir, now_ms, boot_started_ms) {
        Health::Fine => Verdict::Ok,
        Health::Starting => Verdict::Starting,
        Health::Unknown(why) => Verdict::Unknown(why),
    }
}

fn state_quarantine_line(state: &StateFile, boot: Option<&str>) -> Option<String> {
    if !boot.is_some_and(|b| same_boot(&state.boot_id, b)) {
        return None;
    }
    state.entries.iter().find_map(|e| {
        if !matches!(e.until.as_str(), "boot" | "until_recovery") {
            return None;
        }
        let Ok(Target::Gpu(bdf)) = e.target.parse::<Target>() else {
            return None;
        };
        Some(cut(&format!(
            "GPU fault: quarantined {} {}",
            bdf.as_str(),
            token(&e.reason)
        )))
    })
}

enum Health {
    Fine,
    Starting,
    Unknown(String),
}

fn state_dir_health(state_dir: &Path, now_ms: i64, boot_started_ms: Option<i64>) -> Health {
    let mut starting = false;
    if let Ok(meta) = fs::symlink_metadata(state_dir.join(HEARTBEAT_FILE))
        && let Ok(modified) = meta.modified()
        && let Ok(since_epoch) = modified.duration_since(std::time::UNIX_EPOCH)
    {
        let modified_ms = i64::try_from(since_epoch.as_millis()).unwrap_or(i64::MAX);
        if now_ms.saturating_sub(modified_ms) > HEARTBEAT_STALE_MS {
            let before_boot = boot_started_ms.is_some_and(|boot| {
                modified_ms < boot && now_ms.saturating_sub(boot) <= STARTING_GRACE_MS
            });
            if !before_boot {
                return Health::Unknown(
                    "daemon heartbeat stale, state dir unwritable or daemon down".to_string(),
                );
            }
            starting = true;
        }
    }
    if let Ok(stat) = nix::sys::statvfs::statvfs(state_dir)
        && let Some(why) =
            free_space_problem(stat.blocks_available().saturating_mul(stat.fragment_size()))
    {
        return Health::Unknown(why);
    }
    if starting {
        Health::Starting
    } else {
        Health::Fine
    }
}

fn free_space_problem(free_bytes: u64) -> Option<String> {
    (free_bytes < MIN_FREE_BYTES).then(|| "state dir is full".to_string())
}

pub fn unknown_detail(state_dir: &Path, why: &str) -> String {
    if dir_state(&state_dir.join(INCIDENTS_DIR)) == DirState::Plain {
        why.to_string()
    } else {
        "pass the daemon state dir with --state-dir".to_string()
    }
}

pub fn parse_uptime_ms(text: &str) -> Option<i64> {
    let seconds: f64 = text.split_whitespace().next()?.parse().ok()?;
    (seconds.is_finite() && seconds >= 0.0).then_some((seconds * 1000.0) as i64)
}

pub fn boot_started_ms(now_ms: i64) -> Option<i64> {
    let text = fs::read_to_string(UPTIME_PATH).ok()?;
    parse_uptime_ms(&text).map(|up| now_ms.saturating_sub(up))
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
        check(state, 900, OPENED_MS + 1000, Some("boot-a"))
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

    fn write_app_bundle(state: &Path, id: &str, gpu: &str, quarantine: serde_json::Value) {
        let dir = state.join("incidents").join(id);
        fs::create_dir_all(&dir).unwrap();
        let triggers = [(
            json!({"kind": "nvidia_xid", "code": 31, "pid": null, "name": null}),
            Some(gpu),
        )];
        let mut value = incident_json(id, "boot-a", OPENED_MS, &triggers);
        value["quarantine"] = quarantine;
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
    }

    fn check_app_late(state: &Path) -> Verdict {
        check_class(
            state,
            900,
            OPENED_MS + 16 * 60 * 1000,
            Some("boot-a"),
            NpdClass::Application,
        )
    }

    #[test]
    fn an_application_incident_is_not_held_by_the_hardware_quarantine_of_another_gpu() {
        let state = TempDir::new().unwrap();
        write_app_bundle(
            state.path(),
            "inc-app",
            "0000:af:00.0",
            json!([{"target": "gpu:0000:3b:00.0", "reason": "nvidia_xid:79", "until": "boot"}]),
        );
        write_state_file(
            state.path(),
            "boot-a",
            json!([{"target": "gpu:0000:3b:00.0", "until": "boot", "reason": "nvidia_xid:79"}]),
        );
        assert_eq!(check_app_late(state.path()), Verdict::Ok);
    }

    #[test]
    fn an_incident_is_held_by_the_quarantine_of_its_own_gpu() {
        let state = TempDir::new().unwrap();
        write_app_bundle(
            state.path(),
            "inc-app",
            "0000:af:00.0",
            json!([{"target": "gpu:0000:af:00.0", "reason": "nvidia_xid:31", "until": "boot"}]),
        );
        assert!(matches!(check_app_late(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn an_incident_of_another_boot_holds_nothing_inside_the_window() {
        let state = TempDir::new().unwrap();
        write_bundle(state.path(), "inc-1");
        let verdict = check(state.path(), 900, OPENED_MS + 1000, Some("boot-b"));
        assert_eq!(verdict, Verdict::Ok);
    }

    #[test]
    fn a_suppressed_trigger_of_another_boot_holds_nothing() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        let line = json!({
            "at": {"mono_us": 1, "wall_ms": OPENED_MS},
            "last_at": {"mono_us": 1, "wall_ms": OPENED_MS},
            "count": 2,
            "class": "hardware",
            "incident": null,
            "boot_id": "boot-a",
            "trigger": {
                "kind": {"kind": "nvidia_xid", "code": 79, "pid": null, "name": null},
                "code": 79,
                "gpu_bdf": "0000:3b:00.0",
                "source": ["kmsg"],
                "kmsg_seq": null,
                "kmsg_ts_usec": null,
                "received_at": {"mono_us": 1, "wall_ms": OPENED_MS},
                "event_time_us": 0,
                "backfilled": false,
                "raw": []
            }
        });
        fs::write(state.path().join("suppressed.jsonl"), format!("{line}\n")).unwrap();
        let now = OPENED_MS + 1000;
        assert!(matches!(
            check(state.path(), 900, now, Some("boot-a")),
            Verdict::Problem(_)
        ));
        assert_eq!(check(state.path(), 900, now, Some("boot-b")), Verdict::Ok);
    }

    #[test]
    fn a_stalled_read_quarantine_without_an_incident_is_a_problem() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        write_state_file(
            state.path(),
            "boot-a",
            json!([{"target": "gpu:0000:3b:00.0", "until": "boot", "reason": "stalled_read"}]),
        );
        let verdict = check_late(state.path());
        assert_eq!(
            verdict,
            Verdict::Problem("GPU fault: quarantined 0000:3b:00.0 stalled_read".to_string())
        );
        let other_boot = check(state.path(), 900, OPENED_MS, Some("boot-z"));
        assert_eq!(other_boot, Verdict::Ok);
        let application = check_class(
            state.path(),
            900,
            OPENED_MS,
            Some("boot-a"),
            NpdClass::Application,
        );
        assert_eq!(application, Verdict::Ok);
    }

    #[test]
    fn a_corrupt_state_file_is_unknown() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        fs::write(state.path().join("quarantine.json"), "{not json").unwrap();
        let verdict = check_late(state.path());
        assert!(matches!(verdict, Verdict::Unknown(ref why) if why.contains("quarantine.json")));
        assert_eq!(verdict.exit_code(), 2);
    }

    fn set_heartbeat(state: &Path, wall_ms: i64) {
        let file = fs::File::create(state.join(HEARTBEAT_FILE)).unwrap();
        let at = std::time::UNIX_EPOCH
            + std::time::Duration::from_millis(u64::try_from(wall_ms).unwrap());
        file.set_modified(at).unwrap();
    }

    #[test]
    fn a_stale_daemon_heartbeat_is_unknown() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        set_heartbeat(state.path(), OPENED_MS);
        let fresh = check(state.path(), 900, OPENED_MS + 60_000, Some("boot-a"));
        assert_eq!(fresh, Verdict::Ok);
        let stale = check(
            state.path(),
            900,
            OPENED_MS + HEARTBEAT_STALE_MS + 1000,
            Some("boot-a"),
        );
        assert!(matches!(stale, Verdict::Unknown(ref why) if why.contains("heartbeat")));
    }

    #[test]
    fn a_state_dir_without_free_space_is_a_problem() {
        assert_eq!(free_space_problem(0), Some("state dir is full".to_string()));
        assert_eq!(free_space_problem(MIN_FREE_BYTES), None);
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

    const BDF_3B: &str = "0000:3b:00.0";
    const BDF_4C: &str = "0000:4c:00.0";

    fn write_two_gpu_bundle(state: &Path, boot: &str, until_3b: &str, until_4c: &str) {
        let dir = state.join("incidents").join("inc-2");
        fs::create_dir_all(&dir).unwrap();
        let triggers = [
            (
                json!({"kind": "nvidia_xid", "code": 119, "pid": null, "name": null}),
                Some(BDF_3B),
            ),
            (
                json!({"kind": "nvidia_xid", "code": 120, "pid": null, "name": null}),
                Some(BDF_4C),
            ),
        ];
        let mut value = incident_json("inc-2", boot, OPENED_MS, &triggers);
        value["quarantine"] = json!([
            {"target": format!("gpu:{BDF_3B}"), "reason": "nvidia_xid", "until": until_3b},
            {"target": format!("gpu:{BDF_4C}"), "reason": "nvidia_xid", "until": until_4c},
        ]);
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
    }

    fn state_entry(gpu: &str) -> serde_json::Value {
        json!({"target": format!("gpu:{gpu}"), "until": "until_recovery", "reason": "nvidia_xid"})
    }

    #[test]
    fn the_line_names_the_gpu_that_is_still_held_not_the_first_trigger() {
        let state = TempDir::new().unwrap();
        write_two_gpu_bundle(state.path(), "boot-a", "until_recovery", "until_recovery");
        write_state_file(state.path(), "boot-a", json!([state_entry(BDF_4C)]));
        let line = check_now(state.path()).line();
        assert!(line.contains(BDF_4C), "{line}");
        assert!(!line.contains(BDF_3B), "{line}");
        assert!(line.contains("nvidia_xid 120"), "{line}");
    }

    #[test]
    fn the_line_names_every_gpu_that_is_still_held() {
        let state = TempDir::new().unwrap();
        write_two_gpu_bundle(state.path(), "boot-a", "until_recovery", "until_recovery");
        write_state_file(
            state.path(),
            "boot-a",
            json!([state_entry(BDF_3B), state_entry(BDF_4C)]),
        );
        let verdict = check_now(state.path());
        let line = verdict.line();
        assert!(line.contains(BDF_3B) && line.contains(BDF_4C), "{line}");
        assert!(line.len() <= MAX_LINE_BYTES, "{line}");
    }

    #[test]
    fn many_held_gpus_are_counted_when_they_do_not_fit() {
        let state = TempDir::new().unwrap();
        let dir = state.path().join("incidents").join("inc-8");
        fs::create_dir_all(&dir).unwrap();
        let gpus: Vec<String> = (0..8)
            .map(|i| format!("0000:{:02x}:00.0", 0x10 + i))
            .collect();
        let triggers: Vec<(serde_json::Value, Option<&str>)> = gpus
            .iter()
            .map(|g| {
                (
                    json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
                    Some(g.as_str()),
                )
            })
            .collect();
        let mut value = incident_json("inc-8", "boot-a", OPENED_MS, &triggers);
        value["quarantine"] = json!(
            gpus.iter()
                .map(|g| json!({"target": format!("gpu:{g}"), "reason": "nvidia_xid", "until": "boot"}))
                .collect::<Vec<_>>()
        );
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
        let line = check_now(state.path()).line();
        assert!(line.len() <= MAX_LINE_BYTES, "{line}");
        assert!(line.contains(&gpus[0]), "{line}");
        assert!(line.contains(" +"), "{line}");
    }

    fn write_boot_held_bundle(state: &Path, id: &str, gpus: &[&str], opened_ms: i64) {
        write_held_bundle_of(state, id, "boot-a", gpus, opened_ms);
    }

    fn write_held_bundle_of(state: &Path, id: &str, boot: &str, gpus: &[&str], opened_ms: i64) {
        let dir = state.join("incidents").join(id);
        fs::create_dir_all(&dir).unwrap();
        let triggers: Vec<(serde_json::Value, Option<&str>)> = gpus
            .iter()
            .map(|g| {
                (
                    json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
                    Some(*g),
                )
            })
            .collect();
        let mut value = incident_json(id, boot, opened_ms, &triggers);
        value["quarantine"] = json!(
            gpus.iter()
                .map(|g| json!({"target": format!("gpu:{g}"), "reason": "nvidia_xid", "until": "boot"}))
                .collect::<Vec<_>>()
        );
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
    }

    #[test]
    fn the_line_names_the_held_gpus_of_every_held_incident() {
        let state = TempDir::new().unwrap();
        write_boot_held_bundle(
            state.path(),
            "inc-a",
            &["0000:03:00.0", "0000:05:00.0"],
            OPENED_MS,
        );
        write_boot_held_bundle(state.path(), "inc-b", &["0000:07:00.0"], OPENED_MS + 60_000);
        let line = check_now(state.path()).line();
        assert!(
            line.starts_with("GPU fault: nvidia_xid 79 on 0000:07:00.0,"),
            "{line}"
        );
        assert!(line.contains("0000:03:00.0"), "{line}");
        assert!(line.contains("0000:05:00.0"), "{line}");
        assert!(line.ends_with("bundle inc-b"), "{line}");
        assert!(line.len() <= MAX_LINE_BYTES, "{line}");
    }

    #[test]
    fn a_gpu_held_by_two_incidents_is_named_once() {
        let state = TempDir::new().unwrap();
        write_boot_held_bundle(state.path(), "inc-a", &["0000:03:00.0"], OPENED_MS);
        write_boot_held_bundle(
            state.path(),
            "inc-b",
            &["0000:03:00.0", "0000:07:00.0"],
            OPENED_MS + 60_000,
        );
        let line = check_now(state.path()).line();
        assert_eq!(line.matches("0000:03:00.0").count(), 1, "{line}");
        assert!(line.contains("0000:07:00.0"), "{line}");
    }

    #[test]
    fn the_order_of_the_named_gpus_does_not_depend_on_the_directory_order() {
        let lines: Vec<String> = [
            [
                ("inc-a", "0000:03:00.0"),
                ("inc-b", "0000:05:00.0"),
                ("inc-c", "0000:07:00.0"),
            ],
            [
                ("inc-c", "0000:07:00.0"),
                ("inc-b", "0000:05:00.0"),
                ("inc-a", "0000:03:00.0"),
            ],
        ]
        .iter()
        .map(|order| {
            let state = TempDir::new().unwrap();
            for (id, gpu) in order {
                write_boot_held_bundle(state.path(), id, &[gpu], OPENED_MS);
            }
            check_now(state.path()).line()
        })
        .collect();
        assert_eq!(lines[0], lines[1]);
        for gpu in ["0000:03:00.0", "0000:05:00.0", "0000:07:00.0"] {
            assert!(lines[0].contains(gpu), "{}", lines[0]);
        }
    }

    #[test]
    fn the_newest_held_incident_leads_when_a_newer_one_holds_nothing() {
        let state = TempDir::new().unwrap();
        write_boot_held_bundle(
            state.path(),
            "inc-a",
            &["0000:03:00.0"],
            OPENED_MS - 3_600_000,
        );
        let dir = state.path().join("incidents").join("inc-b");
        fs::create_dir_all(&dir).unwrap();
        let triggers = [(
            json!({"kind": "nvidia_xid", "code": 48, "pid": null, "name": null}),
            Some("0000:07:00.0"),
        )];
        let value = incident_json("inc-b", "boot-a", OPENED_MS, &triggers);
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
        let line = check_now(state.path()).line();
        assert_eq!(
            line, "GPU fault: nvidia_xid 79 on 0000:03:00.0 bundle inc-a",
            "{line}"
        );
    }

    #[test]
    fn an_unknown_boot_incident_from_before_this_boot_holds_nothing() {
        let state = TempDir::new().unwrap();
        write_held_bundle_of(
            state.path(),
            "inc-u",
            "unknown",
            &["0000:03:00.0"],
            OPENED_MS - 3_600_000,
        );
        let verdict = check_class_at(
            state.path(),
            900,
            OPENED_MS,
            Some("boot-b"),
            NpdClass::Hardware,
            Some(OPENED_MS - 1_800_000),
        );
        assert_eq!(verdict, Verdict::Ok);
    }

    #[test]
    fn an_unknown_boot_incident_from_this_boot_still_holds() {
        let state = TempDir::new().unwrap();
        write_held_bundle_of(
            state.path(),
            "inc-u",
            "unknown",
            &["0000:03:00.0"],
            OPENED_MS - 1_200_000,
        );
        let verdict = check_class_at(
            state.path(),
            900,
            OPENED_MS,
            Some("boot-b"),
            NpdClass::Hardware,
            Some(OPENED_MS - 1_800_000),
        );
        assert!(matches!(verdict, Verdict::Problem(_)), "{verdict:?}");
    }

    #[test]
    fn an_unknown_daemon_boot_id_does_not_hide_a_fresh_incident() {
        let state = TempDir::new().unwrap();
        let dir = state.path().join("incidents").join("inc-u");
        fs::create_dir_all(&dir).unwrap();
        let triggers = [(
            json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
            Some(BDF_3B),
        )];
        let value = incident_json("inc-u", "unknown", OPENED_MS, &triggers);
        fs::write(dir.join("incident.json"), value.to_string()).unwrap();
        let verdict = check(state.path(), 900, OPENED_MS + 1000, Some("boot-a"));
        assert!(matches!(verdict, Verdict::Problem(_)), "{verdict:?}");
    }

    #[test]
    fn an_unknown_boot_id_in_the_suppressed_ledger_still_counts() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        let line = json!({
            "at": {"mono_us": 1, "wall_ms": OPENED_MS},
            "last_at": {"mono_us": 1, "wall_ms": OPENED_MS},
            "count": 1,
            "class": "hardware",
            "incident": null,
            "boot_id": "unknown",
            "trigger": {
                "kind": {"kind": "nvidia_xid", "code": 79, "pid": null, "name": null},
                "code": 79,
                "gpu_bdf": BDF_3B,
                "source": ["kmsg"],
                "kmsg_seq": null,
                "kmsg_ts_usec": null,
                "received_at": {"mono_us": 1, "wall_ms": OPENED_MS},
                "event_time_us": 0,
                "backfilled": false,
                "raw": []
            }
        });
        fs::write(state.path().join("suppressed.jsonl"), format!("{line}\n")).unwrap();
        let verdict = check(state.path(), 900, OPENED_MS + 1000, Some("boot-a"));
        assert!(matches!(verdict, Verdict::Problem(_)), "{verdict:?}");
    }

    #[test]
    fn the_check_clears_at_once_when_every_recovery_was_lifted() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        write_state_file(state.path(), "boot-a", json!([]));
        assert_eq!(check_now(state.path()), Verdict::Ok);
    }

    #[test]
    fn the_check_stays_while_the_recovery_is_still_listed() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        write_state_file(state.path(), "boot-a", recovery_entry());
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn a_lift_with_no_state_file_for_this_boot_does_not_clear_early() {
        let state = TempDir::new().unwrap();
        write_recovery_bundle(state.path(), "inc-1");
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
        write_state_file(state.path(), "boot-z", json!([]));
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn a_lift_does_not_clear_an_incident_with_a_trigger_that_had_no_recovery() {
        let state = TempDir::new().unwrap();
        write_two_gpu_bundle(state.path(), "boot-a", "until_recovery", "incident");
        write_state_file(state.path(), "boot-a", json!([]));
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
    }

    #[test]
    fn one_lifted_gpu_clears_only_its_own_part_of_the_incident() {
        let state = TempDir::new().unwrap();
        write_two_gpu_bundle(state.path(), "boot-a", "until_recovery", "until_recovery");
        write_state_file(state.path(), "boot-a", json!([state_entry(BDF_4C)]));
        assert!(matches!(check_now(state.path()), Verdict::Problem(_)));
        write_state_file(state.path(), "boot-a", json!([]));
        assert_eq!(check_now(state.path()), Verdict::Ok);
    }

    const BOOT_MS: i64 = OPENED_MS + 3_600_000;

    fn check_after_boot(state: &Path, since_boot_ms: i64) -> Verdict {
        check_class_at(
            state,
            900,
            BOOT_MS + since_boot_ms,
            Some("boot-b"),
            NpdClass::Hardware,
            Some(BOOT_MS),
        )
    }

    #[test]
    fn a_heartbeat_from_before_the_boot_means_the_daemon_is_starting() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        set_heartbeat(state.path(), OPENED_MS);
        let verdict = check_after_boot(state.path(), 120_000);
        assert_eq!(verdict, Verdict::Starting);
        assert_eq!(verdict.exit_code(), 0);
        assert!(verdict.line().contains("daemon starting"));
    }

    #[test]
    fn a_heartbeat_from_before_the_boot_is_unknown_once_the_grace_is_over() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        set_heartbeat(state.path(), OPENED_MS);
        let verdict = check_after_boot(state.path(), STARTING_GRACE_MS + 1000);
        assert!(matches!(verdict, Verdict::Unknown(ref why) if why.contains("heartbeat")));
    }

    #[test]
    fn a_stale_heartbeat_from_after_the_boot_is_unknown() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        set_heartbeat(state.path(), BOOT_MS + 1000);
        let verdict = check_after_boot(state.path(), HEARTBEAT_STALE_MS + 60_000);
        assert!(matches!(verdict, Verdict::Unknown(ref why) if why.contains("heartbeat")));
    }

    #[test]
    fn a_starting_daemon_does_not_hide_an_incident() {
        let state = TempDir::new().unwrap();
        write_bundle(state.path(), "inc-1");
        set_heartbeat(state.path(), OPENED_MS);
        let verdict = check_class_at(
            state.path(),
            900,
            OPENED_MS + 2000,
            Some("boot-a"),
            NpdClass::Hardware,
            Some(OPENED_MS + 1000),
        );
        assert!(matches!(verdict, Verdict::Problem(_)), "{verdict:?}");
    }

    #[test]
    fn the_detail_of_an_unknown_verdict_gives_the_real_reason() {
        let state = TempDir::new().unwrap();
        fs::create_dir_all(state.path().join("incidents")).unwrap();
        let detail = unknown_detail(state.path(), "daemon heartbeat stale");
        assert_eq!(detail, "daemon heartbeat stale");
        let missing = unknown_detail(&state.path().join("none"), "none: not a plain directory");
        assert_eq!(missing, "pass the daemon state dir with --state-dir");
    }

    #[test]
    fn uptime_text_is_parsed() {
        assert_eq!(parse_uptime_ms("12345.67 54321.00\n"), Some(12_345_670));
        assert_eq!(parse_uptime_ms("junk"), None);
        assert_eq!(parse_uptime_ms(""), None);
    }
}
