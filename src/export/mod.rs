pub mod history;
pub mod hook;
pub mod metrics;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::classify::policy::NVML_UNKNOWN_XID;
use crate::classify::{FaultClass, TriggerKind};
use crate::clock::Stamp;
use crate::config::Config;
use crate::core::engine::{Engine, PmsgState};
use crate::history::TriggerBrief;
use crate::quarantine::{Quarantine, Target};
use crate::report::faults::{is_hardware, kind_code, trigger_class};
use crate::schema::v1::Incident;
use history::HistoryLedger;
use hook::HookRunner;
use metrics::{GpuKey, IncidentKey, Sample, TextfileWriter};

const ALL_CLASSES: [FaultClass; 3] = [
    FaultClass::Hardware,
    FaultClass::Application,
    FaultClass::Informational,
];
const KNOWN_SOURCES: [&str; 3] = ["kmsg", "nvml", "pmsg"];
const SOURCE_DOWN: &str = "unavailable";
const UNKNOWN_KIND: &str = "unknown";
const TEXTFILE_FLUSH_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Opened,
    Closed,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Opened => "opened",
            EventKind::Closed => "closed",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IncidentEvent {
    pub event: EventKind,
    pub incident_id: String,
    pub bundle_dir: PathBuf,
    pub kind: String,
    pub code: Option<u32>,
    pub class: FaultClass,
    pub gpu: Option<String>,
    pub triggers: Vec<TriggerBrief>,
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
    pub slurm_job_id: Option<String>,
    pub at: Stamp,
}

impl IncidentEvent {
    pub fn from_incident(event: EventKind, incident: &Incident, bundle_dir: PathBuf) -> Self {
        let first = incident.triggers.first();
        let candidate = incident.attribution.candidates.first();
        let at = match event {
            EventKind::Opened => incident.opened_at,
            EventKind::Closed => incident.closed_at.unwrap_or(incident.opened_at),
        };
        IncidentEvent {
            event,
            incident_id: incident.incident_id.clone(),
            bundle_dir,
            kind: first.map_or_else(|| UNKNOWN_KIND.to_string(), |t| kind_tag(&t.kind)),
            code: first.and_then(|t| t.code),
            class: incident_class(incident),
            gpu: first
                .and_then(|t| t.gpu_bdf.as_ref())
                .map(|bdf| bdf.as_str().to_string()),
            triggers: incident
                .triggers
                .iter()
                .map(|t| TriggerBrief {
                    gpu: t.gpu_bdf.as_ref().map(|b| b.as_str().to_string()),
                    kind: kind_tag(&t.kind),
                    code: kind_code(&t.kind),
                    hardware: is_hardware(&t.kind),
                })
                .collect(),
            container_id: candidate.and_then(|c| c.container_id.clone()),
            pod_uid: candidate.and_then(|c| c.pod_uid.clone()),
            slurm_job_id: candidate.and_then(|c| c.slurm_job_id.clone()),
            at,
        }
    }
}

pub fn incident_class(incident: &Incident) -> FaultClass {
    let mut worst = FaultClass::Informational;
    for trigger in &incident.triggers {
        match trigger_class(trigger) {
            FaultClass::Hardware => return FaultClass::Hardware,
            FaultClass::Application => worst = FaultClass::Application,
            FaultClass::Informational => {}
        }
    }
    worst
}

fn log_incident(event: &IncidentEvent) {
    let gpu = event.gpu.as_deref().unwrap_or("unknown");
    match event.event {
        EventKind::Opened => tracing::info!(
            incident = %event.incident_id,
            kind = %event.kind,
            code = ?event.code,
            class = event.class.as_str(),
            gpu = %gpu,
            bundle = %event.bundle_dir.display(),
            "incident opened"
        ),
        EventKind::Closed => tracing::info!(
            incident = %event.incident_id,
            kind = %event.kind,
            gpu = %gpu,
            bundle = %event.bundle_dir.display(),
            "incident closed"
        ),
    }
}

pub(crate) fn kind_tag(kind: &TriggerKind) -> String {
    if matches!(kind, TriggerKind::NvmlXid { .. }) {
        return "nvidia_xid".to_string();
    }
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.get("kind")?.as_str().map(str::to_string))
        .unwrap_or_else(|| UNKNOWN_KIND.to_string())
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

const PREREGISTERED_KINDS: [&str; 8] = [
    "amd_ring_timeout",
    "amd_reset_begin",
    "amd_ras_counter",
    "i915_hang",
    "xe_hang",
    "pcie_aer",
    "nvml_dbe",
    "devcoredump",
];

#[derive(Default)]
struct Tally {
    incidents: BTreeMap<IncidentKey, u64>,
    gpu_incidents: BTreeMap<GpuKey, u64>,
    last_opened_unix_s: BTreeMap<String, i64>,
}

impl Tally {
    fn preregistered(cfg: &Config) -> Tally {
        let mut tally = Tally::default();
        let policy = &cfg.policy;
        for code in policy.trigger_xids.union(&policy.trigger_xids_extra) {
            let class = policy.xid_class(*code).as_str().to_string();
            tally
                .incidents
                .insert(("nvidia_xid".to_string(), Some(*code), class), 0);
        }
        tally.incidents.insert(
            (
                "nvidia_xid".to_string(),
                Some(NVML_UNKNOWN_XID),
                FaultClass::Hardware.as_str().to_string(),
            ),
            0,
        );
        for kind in PREREGISTERED_KINDS {
            tally.incidents.insert(
                (
                    kind.to_string(),
                    None,
                    FaultClass::Hardware.as_str().to_string(),
                ),
                0,
            );
        }
        tally
    }

    fn record(&mut self, event: &IncidentEvent) {
        if event.event != EventKind::Opened {
            return;
        }
        let class = event.class.as_str().to_string();
        *self
            .incidents
            .entry((event.kind.clone(), event.code, class.clone()))
            .or_insert(0) += 1;
        let gpus: BTreeSet<&str> = event
            .triggers
            .iter()
            .filter_map(|t| t.gpu.as_deref())
            .collect();
        for gpu in gpus {
            *self
                .gpu_incidents
                .entry((gpu.to_string(), class.clone()))
                .or_insert(0) += 1;
        }
        self.note_opened(&class, event.at.wall_ms.div_euclid(1000));
    }

    fn note_opened(&mut self, class: &str, unix_s: i64) {
        let slot = self
            .last_opened_unix_s
            .entry(class.to_string())
            .or_insert(unix_s);
        *slot = (*slot).max(unix_s);
    }
}

pub struct Exports {
    quarantine: Quarantine,
    hostname: String,
    hooks: Option<HookRunner>,
    textfile: Option<TextfileWriter>,
    history: Option<HistoryLedger>,
    tally: Mutex<Tally>,
    reported_down: Mutex<BTreeSet<String>>,
}

impl Exports {
    pub fn new(cfg: &Config, quarantine: Quarantine, hostname: &str) -> io::Result<Exports> {
        let textfile = match &cfg.metrics_textfile {
            Some(path) => {
                if path.extension().is_none_or(|ext| ext != "prom") {
                    tracing::warn!(
                        path = %path.display(),
                        "metrics_textfile does not end in .prom, so the node_exporter textfile collector ignores it: rename it to end in .prom"
                    );
                }
                Some(TextfileWriter::spawn(path.clone())?)
            }
            None => None,
        };
        let hooks = HookRunner::new(
            cfg.on_incident.clone(),
            Duration::from_secs(cfg.on_incident_timeout_seconds),
        );
        Ok(Exports {
            quarantine,
            hostname: hostname.to_string(),
            hooks,
            textfile,
            history: None,
            tally: Mutex::new(Tally::preregistered(cfg)),
            reported_down: Mutex::new(BTreeSet::new()),
        })
    }

    pub fn with_history(mut self, ledger: HistoryLedger) -> Exports {
        self.history = Some(ledger);
        self
    }

    pub fn seed_last_incidents(&self, incidents: &[Incident]) {
        let mut tally = locked(&self.tally);
        for incident in incidents {
            let class = incident_class(incident);
            tally.note_opened(class.as_str(), incident.opened_at.wall_ms.div_euclid(1000));
        }
    }

    pub fn drain(&self, engine: &mut Engine) {
        for event in engine.take_events() {
            log_incident(&event);
            locked(&self.tally).record(&event);
            if let Some(history) = &self.history {
                history.record(&event);
            }
            if let Some(hooks) = &self.hooks {
                hooks.dispatch(&event, &self.hostname);
            }
        }
    }

    pub fn publish(&self, engine: &Engine, state: &PmsgState) {
        self.report_sources(engine);
        if let Some(textfile) = &self.textfile {
            textfile.submit(self.render(engine, state));
        }
    }

    pub fn finish(&self, engine: &Engine, state: &PmsgState, hook_grace: Duration) {
        if let Some(textfile) = &self.textfile {
            textfile.finish(
                self.render(engine, state),
                Duration::from_millis(TEXTFILE_FLUSH_MS),
            );
        }
        if let Some(hooks) = &self.hooks {
            hooks.finish(hook_grace);
        }
    }

    fn report_sources(&self, engine: &Engine) {
        let mut reported = locked(&self.reported_down);
        for source in engine.sources() {
            if source.state != SOURCE_DOWN {
                reported.remove(&source.name);
            } else if reported.insert(source.name.clone()) {
                let detail = source.detail.as_deref().unwrap_or("no detail");
                match source.name.as_str() {
                    "kmsg" => tracing::warn!(
                        source = "kmsg",
                        detail = %detail,
                        "kernel log is not readable, so no fault is detected: run as root or with CAP_SYSLOG, or set kmsg_path in the config, then check gpu-blackbox doctor"
                    ),
                    "nvml" => tracing::warn!(
                        source = "nvml",
                        detail = %detail,
                        "NVML is not available, so NVIDIA event triggers are off and the kernel log still works: set nvml_lib in the config if libnvidia-ml.so is in a non-standard path, then check gpu-blackbox doctor"
                    ),
                    name => tracing::info!(source = %name, detail = %detail, "source unavailable"),
                }
            }
        }
    }

    fn render(&self, engine: &Engine, state: &PmsgState) -> String {
        let quarantined_gpus = self
            .quarantine
            .snapshot()
            .into_iter()
            .filter(|(target, _)| matches!(target, Target::Gpu(_)))
            .count();
        let mut sources: BTreeMap<String, bool> = KNOWN_SOURCES
            .iter()
            .map(|name| ((*name).to_string(), true))
            .collect();
        for source in engine.sources() {
            sources.insert(source.name, source.state != SOURCE_DOWN);
        }
        let sources: Vec<(String, bool)> = sources.into_iter().collect();
        let tally = locked(&self.tally);
        let counters = engine.counters();
        let mut gpu_incidents = tally.gpu_incidents.clone();
        for gpu in engine.known_gpus() {
            for class in ALL_CLASSES {
                gpu_incidents
                    .entry((gpu.clone(), class.as_str().to_string()))
                    .or_insert(0);
            }
        }
        let suppressed: BTreeMap<String, u64> = ALL_CLASSES
            .iter()
            .map(|class| {
                (
                    class.as_str().to_string(),
                    counters.suppressed.get(class).copied().unwrap_or(0),
                )
            })
            .collect();
        metrics::render(&Sample {
            version: crate::VERSION,
            incidents: &tally.incidents,
            gpu_incidents: &gpu_incidents,
            suppressed: &suppressed,
            followups: counters.followups,
            incident_open: !state.open_incident.is_empty(),
            last_incident_unix_s: &tally.last_opened_unix_s,
            quarantined_gpus,
            sources: &sources,
            warnings: u64::from(state.warnings),
            bundle_write_failures: engine.bundle_write_failures(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(kind: &str, code: Option<u32>, wall_ms: i64) -> IncidentEvent {
        IncidentEvent {
            event: EventKind::Opened,
            incident_id: "id".to_string(),
            bundle_dir: PathBuf::from("/x"),
            kind: kind.to_string(),
            code,
            class: FaultClass::Hardware,
            gpu: None,
            triggers: Vec::new(),
            container_id: None,
            pod_uid: None,
            slurm_job_id: None,
            at: Stamp {
                mono_us: 0,
                wall_ms,
            },
        }
    }

    #[test]
    fn nothing_is_enabled_by_default() {
        let exports = Exports::new(&Config::default(), Quarantine::new(), "h").unwrap();
        assert!(exports.hooks.is_none());
        assert!(exports.textfile.is_none());
    }

    #[test]
    fn a_textfile_without_the_prom_suffix_is_warned_about() {
        let dir = tempfile::tempdir().unwrap();
        let build = |name: &str| {
            let cfg = Config {
                metrics_textfile: Some(dir.path().join(name)),
                ..Config::default()
            };
            crate::testlog::capture(|| Exports::new(&cfg, Quarantine::new(), "h").unwrap()).1
        };
        let log = build("metrics.txt");
        assert!(log.contains("WARN"), "{log}");
        assert!(log.contains("metrics_textfile"), "{log}");
        assert!(log.contains(".prom"), "{log}");
        assert!(!build("gpu.prom").contains("WARN"));
    }

    #[test]
    fn a_hook_and_a_textfile_are_enabled_only_by_their_keys() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            metrics_textfile: Some(dir.path().join("m.prom")),
            on_incident: vec!["/bin/true".to_string()],
            ..Config::default()
        };
        let exports = Exports::new(&cfg, Quarantine::new(), "h").unwrap();
        assert!(exports.hooks.is_some());
        assert!(exports.textfile.is_some());
    }

    #[test]
    fn the_tally_counts_opened_events_by_kind_code_and_class() {
        let mut tally = Tally::default();
        tally.record(&opened("nvidia_xid", Some(79), 1_700_000_000_999));
        tally.record(&opened("nvidia_xid", Some(79), 1_700_000_005_000));
        let mut app = opened("nvidia_xid", Some(45), 1_700_000_003_000);
        app.class = FaultClass::Application;
        tally.record(&app);
        tally.record(&opened("amd_ring_timeout", None, 1_700_000_004_000));
        let mut closed = opened("nvidia_xid", Some(79), 1_800_000_000_000);
        closed.event = EventKind::Closed;
        tally.record(&closed);
        let hw = || "hardware".to_string();
        assert_eq!(tally.incidents.len(), 3);
        assert_eq!(
            tally.incidents[&("nvidia_xid".to_string(), Some(79), hw())],
            2
        );
        assert_eq!(
            tally.incidents[&(
                "nvidia_xid".to_string(),
                Some(45),
                "application".to_string()
            )],
            1
        );
        assert_eq!(
            tally.incidents[&("amd_ring_timeout".to_string(), None, hw())],
            1
        );
        assert_eq!(tally.last_opened_unix_s[&hw()], 1_700_000_005);
        assert_eq!(tally.last_opened_unix_s["application"], 1_700_000_003);
    }

    #[test]
    fn default_trigger_series_start_at_zero() {
        let tally = Tally::preregistered(&Config::default());
        assert_eq!(
            tally.incidents[&("nvidia_xid".to_string(), Some(79), "hardware".to_string())],
            0
        );
        assert_eq!(
            tally.incidents[&(
                "nvidia_xid".to_string(),
                Some(13),
                "application".to_string()
            )],
            0
        );
        assert_eq!(
            tally.incidents[&("pcie_aer".to_string(), None, "hardware".to_string())],
            0
        );
        assert!(tally.last_opened_unix_s.is_empty());
    }

    #[test]
    fn an_incident_counts_once_per_gpu_it_touched() {
        let mut tally = Tally::default();
        let mut event = opened("nvidia_xid", Some(79), 1_700_000_000_000);
        event.triggers = ["0000:3b:00.0", "0000:3b:00.0", "0000:af:00.0"]
            .iter()
            .map(|gpu| TriggerBrief {
                gpu: Some((*gpu).to_string()),
                kind: "nvidia_xid".to_string(),
                code: Some(79),
                hardware: true,
            })
            .collect();
        tally.record(&event);
        let key = |gpu: &str| (gpu.to_string(), "hardware".to_string());
        assert_eq!(tally.gpu_incidents[&key("0000:3b:00.0")], 1);
        assert_eq!(tally.gpu_incidents[&key("0000:af:00.0")], 1);
    }

    #[test]
    fn the_last_incident_time_is_seeded_from_stored_bundles() {
        use crate::history::testutil::incident_json;
        use serde_json::json;
        let exports = Exports::new(&Config::default(), Quarantine::new(), "h").unwrap();
        let hardware = incident_json(
            "id-1",
            "boot",
            1_700_000_000_000,
            &[(
                json!({"kind": "nvidia_xid", "code": 79, "pid": null, "name": null}),
                Some("0000:3b:00.0"),
            )],
        );
        let app = incident_json(
            "id-2",
            "boot",
            1_700_000_900_000,
            &[(
                json!({"kind": "nvidia_xid", "code": 13, "pid": null, "name": null}),
                Some("0000:3b:00.0"),
            )],
        );
        let incidents: Vec<Incident> = [hardware, app]
            .into_iter()
            .map(|v| serde_json::from_value(v).unwrap())
            .collect();
        exports.seed_last_incidents(&incidents);
        let tally = locked(&exports.tally);
        assert_eq!(tally.last_opened_unix_s["hardware"], 1_700_000_000);
        assert_eq!(tally.last_opened_unix_s["application"], 1_700_000_900);
    }

    #[test]
    fn the_kind_label_is_the_trigger_tag_used_in_the_bundle() {
        let tag = |kind: TriggerKind| kind_tag(&kind);
        assert_eq!(
            tag(TriggerKind::NvidiaXid {
                code: 79,
                pid: None,
                name: None
            }),
            "nvidia_xid"
        );
        assert_eq!(tag(TriggerKind::NvmlXid { code: 79 }), "nvidia_xid");
        assert_eq!(
            tag(TriggerKind::AmdRingTimeout {
                ring: "sdma0".to_string()
            }),
            "amd_ring_timeout"
        );
        assert_eq!(tag(TriggerKind::PcieAer { fatal: true }), "pcie_aer");
        assert_eq!(tag(TriggerKind::Devcoredump), "devcoredump");
        assert_eq!(tag(TriggerKind::XeHang), "xe_hang");
    }

    #[test]
    fn the_event_lists_every_trigger_with_gpu_kind_code_and_hardware() {
        use crate::history::testutil::incident_json;
        use serde_json::json;
        let value = incident_json(
            "id-1",
            "boot",
            1_700_000_000_000,
            &[
                (
                    json!({"kind": "nvidia_xid", "code": 45, "pid": null, "name": null}),
                    Some("0000:3b:00.0"),
                ),
                (json!({"kind": "nvml_dbe"}), Some("0000:86:00.0")),
                (json!({"kind": "pcie_aer", "fatal": true}), None),
            ],
        );
        let incident: Incident = serde_json::from_value(value).unwrap();
        let event = IncidentEvent::from_incident(EventKind::Opened, &incident, PathBuf::from("/b"));
        let got: Vec<(Option<&str>, &str, Option<u32>, bool)> = event
            .triggers
            .iter()
            .map(|t| (t.gpu.as_deref(), t.kind.as_str(), t.code, t.hardware))
            .collect();
        assert_eq!(
            got,
            [
                (Some("0000:3b:00.0"), "nvidia_xid", Some(45), false),
                (Some("0000:86:00.0"), "nvml_dbe", None, true),
                (None, "pcie_aer", None, true),
            ]
        );
    }

    #[test]
    fn event_kinds_have_stable_names() {
        assert_eq!(EventKind::Opened.as_str(), "opened");
        assert_eq!(EventKind::Closed.as_str(), "closed");
    }
}
