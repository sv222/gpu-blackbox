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

fn holds_quarantine(incident: &Incident, current_boot: &str, state: &StateFile) -> Option<String> {
    if incident.node.boot_id != current_boot {
        return None;
    }
    incident
        .quarantine
        .iter()
        .filter(|q| is_own_target(incident, &q.target))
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
            && line_boot != boot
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

    let mut worst: Option<(&Stored, Option<String>)> = None;
    for s in &stored {
        if !class.matches(incident_class(&s.incident)) {
            continue;
        }
        if current_boot
            .as_deref()
            .is_some_and(|boot| s.incident.node.boot_id != boot)
        {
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
    if let Some((s, quarantined)) = worst {
        return Verdict::Problem(describe(s, quarantined.as_deref(), class));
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
    match state_dir_health(state_dir, now_ms) {
        Some(why) => Verdict::Unknown(why),
        None => Verdict::Ok,
    }
}

fn state_quarantine_line(state: &StateFile, boot: Option<&str>) -> Option<String> {
    if boot != Some(state.boot_id.as_str()) {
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

fn state_dir_health(state_dir: &Path, now_ms: i64) -> Option<String> {
    if let Ok(meta) = fs::symlink_metadata(state_dir.join(HEARTBEAT_FILE))
        && let Ok(modified) = meta.modified()
        && let Ok(since_epoch) = modified.duration_since(std::time::UNIX_EPOCH)
    {
        let modified_ms = i64::try_from(since_epoch.as_millis()).unwrap_or(i64::MAX);
        if now_ms.saturating_sub(modified_ms) > HEARTBEAT_STALE_MS {
            return Some("daemon heartbeat stale, state dir unwritable or daemon down".to_string());
        }
    }
    let stat = nix::sys::statvfs::statvfs(state_dir).ok()?;
    free_space_problem(stat.blocks_available().saturating_mul(stat.fragment_size()))
}

fn free_space_problem(free_bytes: u64) -> Option<String> {
    (free_bytes < MIN_FREE_BYTES).then(|| "state dir is full".to_string())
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
}
