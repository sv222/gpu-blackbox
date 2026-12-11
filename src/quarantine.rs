use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::classify::bdf::Bdf;
use crate::classify::policy::QuarantineScope;
use crate::clock::Stamp;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    Gpu(Bdf),
    Pid { pid: u32, start: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid quarantine target: {0}")]
pub struct TargetParseError(pub String);

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Gpu(bdf) => write!(f, "gpu:{}", bdf.as_str()),
            Target::Pid { pid, start } => write!(f, "pid:{pid}:{start}"),
        }
    }
}

impl FromStr for Target {
    type Err = TargetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || TargetParseError(s.to_string());
        if let Some(rest) = s.strip_prefix("gpu:") {
            return Bdf::parse(rest).map(Target::Gpu).ok_or_else(bad);
        }
        if let Some(rest) = s.strip_prefix("pid:") {
            let (pid, start) = rest.split_once(':').ok_or_else(bad)?;
            return Ok(Target::Pid {
                pid: pid.parse().map_err(|_| bad())?,
                start: start.parse().map_err(|_| bad())?,
            });
        }
        Err(bad())
    }
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct QEntry {
    pub reason: String,
    pub scope: QuarantineScope,
    pub since: Stamp,
    pub incident: Option<String>,
}

pub const STATE_FILE: &str = "quarantine.json";
pub const HEARTBEAT_FILE: &str = ".heartbeat";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEntry {
    pub target: String,
    pub until: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub boot_id: String,
    pub entries: Vec<StateEntry>,
}

impl StateFile {
    pub fn lists(&self, boot_id: &str, target: &str, until: &str) -> bool {
        self.boot_id == boot_id
            && self
                .entries
                .iter()
                .any(|e| e.target == target && e.until == until)
    }
}

#[derive(Clone, Default)]
pub struct Quarantine {
    map: Arc<RwLock<BTreeMap<Target, QEntry>>>,
    generation: Arc<AtomicU64>,
}

impl Quarantine {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<Target, QEntry>> {
        self.map.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, BTreeMap<Target, QEntry>> {
        self.map.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, t: Target, e: QEntry) {
        if e.scope == QuarantineScope::None {
            return;
        }
        let mut map = self.write();
        match map.get(&t) {
            Some(existing) if existing.scope >= e.scope => {}
            _ => {
                map.insert(t, e);
                self.generation.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn contains(&self, t: &Target) -> bool {
        self.read().contains_key(t)
    }

    pub fn scope_of(&self, t: &Target) -> Option<QuarantineScope> {
        self.read().get(t).map(|e| e.scope)
    }

    pub fn lift_recovery(&self, gpu: &Bdf) {
        let target = Target::Gpu(gpu.clone());
        let mut map = self.write();
        if map
            .get(&target)
            .is_some_and(|e| e.scope == QuarantineScope::UntilRecovery)
        {
            map.remove(&target);
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn lift_incident(&self, id: &str) {
        let mut map = self.write();
        let before = map.len();
        map.retain(|_, e| {
            !(e.scope == QuarantineScope::Incident && e.incident.as_deref() == Some(id))
        });
        if map.len() != before {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    pub fn durable(&self, boot_id: &str) -> StateFile {
        let entries = self
            .read()
            .iter()
            .filter_map(|(target, entry)| {
                let until = match entry.scope {
                    QuarantineScope::Boot => "boot",
                    QuarantineScope::UntilRecovery => "until_recovery",
                    QuarantineScope::None | QuarantineScope::Incident => return None,
                };
                matches!(target, Target::Gpu(_)).then(|| StateEntry {
                    target: target.to_string(),
                    until: until.to_string(),
                    reason: entry.reason.clone(),
                })
            })
            .collect();
        StateFile {
            boot_id: boot_id.to_string(),
            entries,
        }
    }

    pub fn snapshot(&self) -> Vec<(Target, QEntry)> {
        self.read()
            .iter()
            .map(|(t, e)| (t.clone(), e.clone()))
            .collect()
    }
}

#[derive(Clone, Default)]
pub struct InFlight(Arc<Mutex<Option<Target>>>);

impl InFlight {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self) -> MutexGuard<'_, Option<Target>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, t: Target) {
        *self.slot() = Some(t);
    }

    pub fn clear(&self) {
        *self.slot() = None;
    }

    pub fn get(&self) -> Option<Target> {
        self.slot().clone()
    }

    pub fn enter(&self, t: Target) -> InFlightGuard {
        self.set(t);
        InFlightGuard(self.clone())
    }
}

pub struct InFlightGuard(InFlight);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn stamp(n: u64) -> Stamp {
        Stamp {
            mono_us: n,
            wall_ms: n as i64,
        }
    }

    fn entry(scope: QuarantineScope, incident: Option<&str>) -> QEntry {
        QEntry {
            reason: "test".into(),
            scope,
            since: stamp(1),
            incident: incident.map(str::to_string),
        }
    }

    #[test]
    fn target_display_forms() {
        assert_eq!(
            Target::Gpu(bdf("0000:03:00.0")).to_string(),
            "gpu:0000:03:00.0"
        );
        assert_eq!(
            Target::Pid {
                pid: 100,
                start: 123456
            }
            .to_string(),
            "pid:100:123456"
        );
    }

    #[test]
    fn target_round_trips_through_text_and_json() {
        for t in [
            Target::Gpu(bdf("0000:3b:00.0")),
            Target::Pid {
                pid: 7,
                start: 18446744073709551615,
            },
        ] {
            assert_eq!(t.to_string().parse::<Target>().unwrap(), t);
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(json, format!("\"{t}\""));
            assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), t);
        }
    }

    #[test]
    fn target_rejects_garbage() {
        for bad in [
            "",
            "gpu:",
            "gpu:zz",
            "pid:1",
            "pid:x:2",
            "pid:1:y",
            "pid:1:2:3",
            "dri:renderD128",
        ] {
            assert!(bad.parse::<Target>().is_err(), "{bad}");
        }
    }

    #[test]
    fn quarantine_add_contains_snapshot() {
        let q = Quarantine::new();
        let gpu = Target::Gpu(bdf("0000:03:00.0"));
        assert!(!q.contains(&gpu));
        q.add(gpu.clone(), entry(QuarantineScope::Boot, None));
        assert!(q.contains(&gpu));
        let shared = q.clone();
        assert!(shared.contains(&gpu));
        let snap = q.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].0, gpu);
        assert_eq!(snap[0].1.scope, QuarantineScope::Boot);
    }

    #[test]
    fn quarantine_lift_rules() {
        let q = Quarantine::new();
        let a = bdf("0000:03:00.0");
        let b = bdf("0000:04:00.0");
        let c = bdf("0000:05:00.0");
        q.add(
            Target::Gpu(a.clone()),
            entry(QuarantineScope::UntilRecovery, None),
        );
        q.add(Target::Gpu(b.clone()), entry(QuarantineScope::Boot, None));
        q.add(
            Target::Gpu(c.clone()),
            entry(QuarantineScope::Incident, Some("inc-1")),
        );
        q.lift_recovery(&a);
        q.lift_recovery(&b);
        q.lift_recovery(&c);
        assert!(!q.contains(&Target::Gpu(a)));
        assert!(q.contains(&Target::Gpu(b)));
        assert!(q.contains(&Target::Gpu(c)));
    }

    #[test]
    fn lift_recovery_leaves_other_gpus() {
        let q = Quarantine::new();
        let a = bdf("0000:03:00.0");
        let b = bdf("0000:04:00.0");
        q.add(
            Target::Gpu(a.clone()),
            entry(QuarantineScope::UntilRecovery, None),
        );
        q.add(
            Target::Gpu(b.clone()),
            entry(QuarantineScope::UntilRecovery, None),
        );
        q.lift_recovery(&a);
        assert!(!q.contains(&Target::Gpu(a)));
        assert!(q.contains(&Target::Gpu(b)));
    }

    #[test]
    fn lift_incident_removes_only_that_incident() {
        let q = Quarantine::new();
        let a = bdf("0000:03:00.0");
        let b = bdf("0000:04:00.0");
        let c = bdf("0000:05:00.0");
        let d = bdf("0000:06:00.0");
        q.add(
            Target::Gpu(a.clone()),
            entry(QuarantineScope::Incident, Some("inc-1")),
        );
        q.add(
            Target::Gpu(b.clone()),
            entry(QuarantineScope::Incident, Some("inc-2")),
        );
        q.add(
            Target::Gpu(c.clone()),
            entry(QuarantineScope::Boot, Some("inc-1")),
        );
        q.add(
            Target::Pid { pid: 9, start: 9 },
            entry(QuarantineScope::Incident, None),
        );
        q.lift_incident("inc-1");
        assert!(!q.contains(&Target::Gpu(a)));
        assert!(q.contains(&Target::Gpu(b)));
        assert!(q.contains(&Target::Gpu(c)));
        assert!(q.contains(&Target::Pid { pid: 9, start: 9 }));
        assert!(!q.contains(&Target::Gpu(d)));
    }

    #[test]
    fn stronger_scope_is_never_downgraded() {
        let q = Quarantine::new();
        let a = bdf("0000:03:00.0");
        let t = Target::Gpu(a.clone());
        q.add(t.clone(), entry(QuarantineScope::UntilRecovery, None));
        q.add(t.clone(), entry(QuarantineScope::Boot, None));
        q.add(t.clone(), entry(QuarantineScope::Incident, Some("inc-1")));
        q.lift_recovery(&a);
        q.lift_incident("inc-1");
        assert_eq!(q.snapshot()[0].1.scope, QuarantineScope::Boot);
    }

    #[test]
    fn none_scope_is_not_stored() {
        let q = Quarantine::new();
        let t = Target::Gpu(bdf("0000:03:00.0"));
        q.add(t.clone(), entry(QuarantineScope::None, None));
        assert!(!q.contains(&t));
        assert!(q.snapshot().is_empty());
    }

    #[test]
    fn scope_of_reports_strongest_scope() {
        let q = Quarantine::new();
        let t = Target::Gpu(bdf("0000:03:00.0"));
        assert_eq!(q.scope_of(&t), None);
        q.add(t.clone(), entry(QuarantineScope::UntilRecovery, None));
        assert_eq!(q.scope_of(&t), Some(QuarantineScope::UntilRecovery));
        q.add(t.clone(), entry(QuarantineScope::Boot, None));
        q.add(t.clone(), entry(QuarantineScope::Incident, Some("inc-1")));
        assert_eq!(q.scope_of(&t), Some(QuarantineScope::Boot));
        assert_eq!(q.scope_of(&Target::Gpu(bdf("0000:04:00.0"))), None);
    }

    #[test]
    fn inflight_guard_clears_on_drop() {
        let f = InFlight::new();
        let t = Target::Pid { pid: 1, start: 2 };
        {
            let _guard = f.enter(t.clone());
            assert_eq!(f.get(), Some(t));
        }
        assert_eq!(f.get(), None);
    }

    #[test]
    fn inflight_guard_clears_on_panic() {
        let f = InFlight::new();
        let t = Target::Pid { pid: 1, start: 2 };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = f.enter(t.clone());
            assert_eq!(f.get(), Some(t));
            panic!("read blew up");
        }));
        assert!(result.is_err());
        assert_eq!(f.get(), None);
    }

    #[test]
    fn inflight_set_get_clear() {
        let f = InFlight::new();
        assert_eq!(f.get(), None);
        let t = Target::Pid { pid: 1, start: 2 };
        f.set(t.clone());
        assert_eq!(f.clone().get(), Some(t));
        f.clear();
        assert_eq!(f.get(), None);
    }
}
