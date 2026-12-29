use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::classify::FaultClass;
use crate::classify::bdf::Bdf;
use crate::config::Config;

const HOUR_US: u64 = 3_600_000_000;
const US: u64 = 1_000_000;
const DEVCOREDUMP_KEPT_US: u64 = 300 * US;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoalesceCfg {
    pub quiet_seconds: u64,
    pub max_incident_seconds: u64,
    pub chronic_seconds: u64,
    pub max_new_incidents_per_hour: u32,
    pub max_backfill_incidents: u32,
}

impl Default for CoalesceCfg {
    fn default() -> Self {
        CoalesceCfg {
            quiet_seconds: 10,
            max_incident_seconds: 60,
            chronic_seconds: 3600,
            max_new_incidents_per_hour: 10,
            max_backfill_incidents: 5,
        }
    }
}

impl From<&Config> for CoalesceCfg {
    fn from(c: &Config) -> Self {
        CoalesceCfg {
            quiet_seconds: c.quiet_seconds,
            max_incident_seconds: c.max_incident_seconds,
            chronic_seconds: c.chronic_seconds,
            max_new_incidents_per_hour: u32::try_from(c.max_new_incidents_per_hour)
                .unwrap_or(u32::MAX),
            max_backfill_incidents: u32::try_from(c.max_backfill_incidents).unwrap_or(u32::MAX),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct TriggerKey {
    pub gpu: Option<Bdf>,
    pub kind_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub event_time_us: u64,
    pub key: TriggerKey,
    pub backfilled: bool,
    pub seq_hint: String,
    pub class: FaultClass,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Open {
        id: String,
        related_to: Option<String>,
        pinned: bool,
        suppressed_before: u64,
    },
    Append {
        id: String,
    },
    Followup {
        id: String,
    },
    Suppress,
    Close {
        id: String,
    },
}

struct OpenIncident {
    id: String,
    keys: HashSet<TriggerKey>,
    opened_us: u64,
    last_us: u64,
    lines_from: HashMap<Bdf, u64>,
    backfilled: bool,
}

impl OpenIncident {
    fn join(&mut self, t: &Incoming, lines_from_us: u64) {
        self.last_us = self.last_us.max(t.event_time_us);
        if let Some(gpu) = &t.key.gpu {
            let from = self.lines_from.entry(gpu.clone()).or_insert(lines_from_us);
            *from = (*from).min(lines_from_us);
        }
        self.keys.insert(t.key.clone());
    }

    fn has_line(&self, t: &Incoming, quiet_us: u64) -> bool {
        !self.backfilled
            && t.key
                .gpu
                .as_ref()
                .and_then(|gpu| self.lines_from.get(gpu))
                .is_some_and(|&from| t.event_time_us >= from)
            && t.event_time_us <= self.last_us.saturating_add(quiet_us)
    }
}

struct ClosedIncident {
    id: String,
    keys: HashSet<TriggerKey>,
    last_event_us: u64,
    closed_us: u64,
    backfilled: bool,
}

pub struct Coalescer {
    cfg: CoalesceCfg,
    boot8: String,
    open: Option<OpenIncident>,
    behind: Option<OpenIncident>,
    closed: Vec<ClosedIncident>,
    recent_opens: BTreeMap<FaultClass, VecDeque<u64>>,
    suppressed: u64,
    opened_any: bool,
    backfill_opens: u32,
    last_backfill_id: Option<String>,
}

impl Coalescer {
    pub fn new(cfg: &CoalesceCfg, boot8: String) -> Self {
        Coalescer {
            cfg: cfg.clone(),
            boot8,
            open: None,
            behind: None,
            closed: Vec::new(),
            recent_opens: BTreeMap::new(),
            suppressed: 0,
            opened_any: false,
            backfill_opens: 0,
            last_backfill_id: None,
        }
    }

    pub fn on_trigger(&mut self, t: &Incoming) -> Vec<Action> {
        self.on_trigger_checked(t, &|_| true)
    }

    pub fn on_trigger_checked(
        &mut self,
        t: &Incoming,
        exists: &dyn Fn(&str) -> bool,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire(t.event_time_us, t.backfilled, &mut actions);
        self.prune(t.event_time_us);

        let quiet_us = self.cfg.quiet_seconds * US;
        let lines_from_us = t
            .event_time_us
            .saturating_sub(if t.key.kind_name == "devcoredump" {
                DEVCOREDUMP_KEPT_US
            } else {
                quiet_us
            });
        if t.backfilled
            && let Some(live) = self.open.as_mut().filter(|o| o.has_line(t, quiet_us))
        {
            live.join(t, lines_from_us);
            actions.push(Action::Append {
                id: live.id.clone(),
            });
            return actions;
        }

        if let Some(id) = self.chronic_match(t, exists) {
            actions.push(Action::Followup { id });
            return actions;
        }

        if t.backfilled
            && let Some(behind) = &mut self.behind
        {
            behind.join(t, lines_from_us);
            actions.push(Action::Append {
                id: behind.id.clone(),
            });
            return actions;
        }

        let mut behind_live = false;
        if let Some(open) = &mut self.open {
            if open.backfilled == t.backfilled {
                open.join(t, lines_from_us);
                actions.push(Action::Append {
                    id: open.id.clone(),
                });
                return actions;
            }
            behind_live = t.backfilled;
            if !behind_live {
                let last = open.last_us;
                self.close_open(last, &mut actions);
            }
        }
        if !t.backfilled {
            self.close_behind(&mut actions);
        }

        if t.backfilled && self.backfill_opens >= self.cfg.max_backfill_incidents {
            self.overflow_backfilled(&mut actions);
            return actions;
        }

        if t.class.is_budgeted() {
            let recent = self.recent_opens.entry(t.class).or_default();
            recent.retain(|&opened| t.event_time_us.saturating_sub(opened) < HOUR_US);
            if recent.len() as u64 >= u64::from(self.cfg.max_new_incidents_per_hour) {
                self.suppressed += 1;
                actions.push(Action::Suppress);
                return actions;
            }
        }

        let max_us = self.cfg.max_incident_seconds * US;
        let recent = |c: &&ClosedIncident| t.event_time_us.saturating_sub(c.closed_us) <= max_us;
        let related_to = self
            .closed
            .iter()
            .rev()
            .find(|c| !t.backfilled && !c.backfilled)
            .filter(recent)
            .or_else(|| self.closed.last().filter(recent))
            .map(|c| c.id.clone())
            .or_else(|| self.backfilled_match(t, exists));
        let id = format!("{}-{}", self.boot8, t.seq_hint);
        let pinned = !self.opened_any;
        self.opened_any = true;
        if t.class.is_budgeted() {
            self.recent_opens
                .entry(t.class)
                .or_default()
                .push_back(t.event_time_us);
        }
        if t.backfilled {
            self.backfill_opens += 1;
            self.last_backfill_id = Some(id.clone());
        }
        let mut incident = OpenIncident {
            id: id.clone(),
            keys: HashSet::new(),
            opened_us: t.event_time_us,
            last_us: t.event_time_us,
            lines_from: HashMap::new(),
            backfilled: t.backfilled,
        };
        incident.join(t, lines_from_us);
        if behind_live {
            self.behind = Some(incident);
        } else {
            self.open = Some(incident);
        }
        actions.push(Action::Open {
            id,
            related_to,
            pinned,
            suppressed_before: std::mem::take(&mut self.suppressed),
        });
        actions
    }

    fn overflow_backfilled(&mut self, actions: &mut Vec<Action>) {
        match self.last_backfill_id.clone() {
            Some(id) => actions.push(Action::Append { id }),
            None => {
                self.suppressed += 1;
                actions.push(Action::Suppress);
            }
        }
    }

    pub fn on_time(&mut self, now_us: u64, backfill: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire(now_us, backfill, &mut actions);
        self.prune(now_us);
        actions
    }

    pub fn on_drain_complete(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        self.close_behind(&mut actions);
        if let Some(open) = &self.open
            && open.backfilled
        {
            let last = open.last_us;
            self.close_open(last, &mut actions);
        }
        actions
    }

    pub fn pin_taken(&mut self) {
        self.opened_any = true;
    }

    pub fn open_id(&self) -> Option<&str> {
        self.open.as_ref().map(|o| o.id.as_str())
    }

    pub fn behind_id(&self) -> Option<&str> {
        self.behind.as_ref().map(|o| o.id.as_str())
    }

    fn expire(&mut self, now_us: u64, backfill: bool, actions: &mut Vec<Action>) {
        if let Some(due) = self.due(self.open.as_ref(), now_us, backfill) {
            self.close_open(due, actions);
        }
        if let Some(due) = self.due(self.behind.as_ref(), now_us, backfill) {
            let behind = self.behind.take();
            self.retire(behind, due, actions);
        }
    }

    fn due(&self, slot: Option<&OpenIncident>, now_us: u64, backfill: bool) -> Option<u64> {
        let incident = slot.filter(|i| i.backfilled == backfill)?;
        let quiet_at = incident.last_us.saturating_add(self.cfg.quiet_seconds * US);
        let max_at = incident
            .opened_us
            .saturating_add(self.cfg.max_incident_seconds * US);
        let due = quiet_at.min(max_at);
        (now_us >= due).then_some(due)
    }

    fn close_open(&mut self, closed_us: u64, actions: &mut Vec<Action>) {
        let open = self.open.take();
        self.retire(open, closed_us, actions);
    }

    fn close_behind(&mut self, actions: &mut Vec<Action>) {
        let behind = self.behind.take();
        if let Some(last) = behind.as_ref().map(|b| b.last_us) {
            self.retire(behind, last, actions);
        }
    }

    fn retire(
        &mut self,
        incident: Option<OpenIncident>,
        closed_us: u64,
        actions: &mut Vec<Action>,
    ) {
        let Some(incident) = incident else {
            return;
        };
        actions.push(Action::Close {
            id: incident.id.clone(),
        });
        self.closed.push(ClosedIncident {
            id: incident.id,
            keys: incident.keys,
            last_event_us: incident.last_us,
            closed_us,
            backfilled: incident.backfilled,
        });
        self.prune(closed_us);
    }

    fn prune(&mut self, now_us: u64) {
        let window = self.cfg.chronic_seconds * US;
        let last = self.closed.len().saturating_sub(1);
        let keep_id = self.last_backfill_id.as_deref();
        let mut index = 0;
        self.closed.retain(|c| {
            let keep = index == last
                || now_us.saturating_sub(c.last_event_us) <= window
                || Some(c.id.as_str()) == keep_id;
            index += 1;
            keep
        });
    }

    #[cfg(test)]
    fn closed_len(&self) -> usize {
        self.closed.len()
    }

    fn backfilled_match(&self, t: &Incoming, exists: &dyn Fn(&str) -> bool) -> Option<String> {
        if t.backfilled {
            return None;
        }
        let window = self.cfg.chronic_seconds * US;
        self.closed
            .iter()
            .filter(|c| {
                c.backfilled
                    && c.keys.contains(&t.key)
                    && t.event_time_us.saturating_sub(c.last_event_us) <= window
                    && exists(&c.id)
            })
            .max_by_key(|c| c.last_event_us)
            .map(|c| c.id.clone())
    }

    fn chronic_match(&mut self, t: &Incoming, exists: &dyn Fn(&str) -> bool) -> Option<String> {
        let window = self.cfg.chronic_seconds * US;
        loop {
            let index = self
                .closed
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    c.keys.contains(&t.key)
                        && (!c.backfilled || t.backfilled)
                        && t.event_time_us.saturating_sub(c.last_event_us) <= window
                })
                .max_by_key(|(_, c)| c.last_event_us)
                .map(|(i, _)| i)?;
            if !exists(&self.closed[index].id) {
                let gone = self.closed.remove(index);
                if self.last_backfill_id.as_deref() == Some(gone.id.as_str()) {
                    self.last_backfill_id = None;
                }
                continue;
            }
            let found = &mut self.closed[index];
            found.last_event_us = found.last_event_us.max(t.event_time_us);
            return Some(found.id.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> u64 {
        n * US
    }

    fn key(bdf: &str, kind: &str) -> TriggerKey {
        TriggerKey {
            gpu: Bdf::parse(bdf),
            kind_name: kind.to_string(),
        }
    }

    fn inc(t: u64, k: &TriggerKey, backfilled: bool, seq: &str) -> Incoming {
        Incoming {
            event_time_us: t,
            key: k.clone(),
            backfilled,
            seq_hint: seq.to_string(),
            class: FaultClass::Application,
        }
    }

    fn inc_hw(t: u64, k: &TriggerKey, seq: &str) -> Incoming {
        Incoming {
            class: FaultClass::Hardware,
            ..inc(t, k, false, seq)
        }
    }

    fn co() -> Coalescer {
        Coalescer::new(&CoalesceCfg::default(), "abcd1234".to_string())
    }

    fn opens(a: &[Action]) -> usize {
        a.iter()
            .filter(|x| matches!(x, Action::Open { .. }))
            .count()
    }

    fn closes(a: &[Action]) -> usize {
        a.iter()
            .filter(|x| matches!(x, Action::Close { .. }))
            .count()
    }

    const G0: &str = "0000:03:00.0";
    const G1: &str = "0000:04:00.0";

    #[test]
    fn storm_is_one_incident() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        let mut all = Vec::new();
        for i in 0..40u64 {
            all.extend(c.on_trigger(&inc(i * 200_000, &k, false, &i.to_string())));
        }
        assert_eq!(opens(&all), 1);
        let appends = all
            .iter()
            .filter(|x| matches!(x, Action::Append { .. }))
            .count();
        assert_eq!(appends, 39);
        assert_eq!(all.len(), 40);
        let t_last = 39 * 200_000;
        assert!(c.on_time(t_last + s(9), false).is_empty());
        assert_eq!(
            c.on_time(t_last + s(10), false),
            vec![Action::Close {
                id: "abcd1234-0".to_string()
            }]
        );
        assert_eq!(c.open_id(), None);
    }

    #[test]
    fn max_incident_caps() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        let mut all = Vec::new();
        let mut t = 0;
        while t < s(60) {
            all.extend(c.on_trigger(&inc(t, &k, false, &t.to_string())));
            all.extend(c.on_time(t, false));
            t += s(5);
        }
        assert_eq!(opens(&all), 1);
        assert_eq!(closes(&all), 0);
        assert_eq!(
            c.on_time(s(60), false),
            vec![Action::Close {
                id: "abcd1234-0".to_string()
            }]
        );
        assert_eq!(
            c.on_trigger(&inc(s(65), &k, false, "65")),
            vec![Action::Followup {
                id: "abcd1234-0".to_string()
            }]
        );
    }

    #[test]
    fn trigger_arrival_closes_expired_incident_first() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k, false, "0"));
        let a = c.on_trigger(&inc(s(60), &k, false, "60"));
        assert_eq!(
            a,
            vec![
                Action::Close {
                    id: "abcd1234-0".to_string()
                },
                Action::Followup {
                    id: "abcd1234-0".to_string()
                }
            ]
        );
    }

    #[test]
    fn different_gpu_after_close_is_new() {
        let mut c = co();
        let k0 = key(G0, "nvidia_xid:79");
        let k1 = key(G1, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k0, false, "0"));
        assert_eq!(c.on_time(s(10), false).len(), 1);
        let a = c.on_trigger(&inc(s(30), &k1, false, "30"));
        assert_eq!(
            a,
            vec![Action::Open {
                id: "abcd1234-30".to_string(),
                related_to: Some("abcd1234-0".to_string()),
                pinned: false,
                suppressed_before: 0
            }]
        );
    }

    #[test]
    fn unrelated_when_previous_closed_long_ago() {
        let mut c = co();
        let k0 = key(G0, "nvidia_xid:79");
        let k1 = key(G1, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k0, false, "0"));
        c.on_time(s(10), false);
        let a = c.on_trigger(&inc(s(100), &k1, false, "100"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: None,
                ..
            }
        ));
    }

    #[test]
    fn chronic_is_followup() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k, false, "0"));
        c.on_time(s(10), false);
        let a = c.on_trigger(&inc(s(10 + 1200), &k, false, "1210"));
        assert_eq!(
            a,
            vec![Action::Followup {
                id: "abcd1234-0".to_string()
            }]
        );
        assert_eq!(c.open_id(), None);
    }

    #[test]
    fn chronic_expires() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k, false, "0"));
        c.on_time(s(10), false);
        let a = c.on_trigger(&inc(s(10 + 3660), &k, false, "3670"));
        assert_eq!(opens(&a), 1);
    }

    #[test]
    fn followup_while_other_open_keeps_it_open() {
        let mut c = co();
        let k0 = key(G0, "nvidia_xid:79");
        let k1 = key(G1, "nvidia_xid:79");
        c.on_trigger(&inc(0, &k0, false, "0"));
        c.on_time(s(10), false);
        c.on_trigger(&inc(s(20), &k1, false, "20"));
        let a = c.on_trigger(&inc(s(22), &k0, false, "22"));
        assert_eq!(
            a,
            vec![Action::Followup {
                id: "abcd1234-0".to_string()
            }]
        );
        assert_eq!(c.open_id(), Some("abcd1234-20"));
    }

    #[test]
    fn rate_limit_suppresses() {
        let mut c = co();
        let mut results = Vec::new();
        for i in 0..11u64 {
            let k = key(G0, &format!("kind{i}"));
            let t = i * s(60);
            results.push(c.on_trigger(&inc(t, &k, false, &i.to_string())));
            c.on_time(t + s(10), false);
        }
        for r in &results[..10] {
            assert_eq!(opens(r), 1);
        }
        assert_eq!(results[10], vec![Action::Suppress]);
        let k = key(G1, "fresh");
        let a = c.on_trigger(&inc(s(3800), &k, false, "3800"));
        assert!(matches!(
            &a[0],
            Action::Open {
                suppressed_before: 1,
                ..
            }
        ));
    }

    #[test]
    fn a_hardware_trigger_opens_after_the_application_budget_is_spent() {
        let mut c = co();
        for i in 0..10u64 {
            let k = key(G0, &format!("nvidia_xid:{i}"));
            let t = i * s(60);
            assert_eq!(opens(&c.on_trigger(&inc(t, &k, false, &i.to_string()))), 1);
            c.on_time(t + s(10), false);
        }
        let blocked = key(G0, "nvidia_xid:31");
        assert_eq!(
            c.on_trigger(&inc(s(700), &blocked, false, "700")),
            vec![Action::Suppress]
        );
        c.on_time(s(720), false);
        let hardware = key(G1, "nvidia_xid:79");
        let a = c.on_trigger(&inc_hw(s(730), &hardware, "730"));
        assert_eq!(opens(&a), 1);
    }

    #[test]
    fn hardware_opens_are_not_counted_against_the_application_budget() {
        let mut c = co();
        for i in 0..20u64 {
            let k = key(G0, &format!("hw{i}"));
            let t = i * s(60);
            assert_eq!(opens(&c.on_trigger(&inc_hw(t, &k, &i.to_string()))), 1);
            c.on_time(t + s(10), false);
        }
        let k = key(G1, "nvidia_xid:13");
        let a = c.on_trigger(&inc(s(1300), &k, false, "1300"));
        assert_eq!(opens(&a), 1);
    }

    #[test]
    fn informational_and_application_budgets_are_separate() {
        let mut c = co();
        for i in 0..10u64 {
            let k = key(G0, &format!("app{i}"));
            let t = i * s(60);
            c.on_trigger(&inc(t, &k, false, &i.to_string()));
            c.on_time(t + s(10), false);
        }
        let k = key(G1, "nvidia_xid:154");
        let incoming = Incoming {
            class: FaultClass::Informational,
            ..inc(s(700), &k, false, "700")
        };
        assert_eq!(opens(&c.on_trigger(&incoming)), 1);
    }

    #[test]
    fn first_open_is_pinned() {
        let mut c = co();
        let k0 = key(G0, "a");
        let k1 = key(G1, "b");
        let a = c.on_trigger(&inc(0, &k0, false, "0"));
        assert!(matches!(&a[0], Action::Open { pinned: true, .. }));
        c.on_time(s(10), false);
        let b = c.on_trigger(&inc(s(100), &k1, false, "100"));
        assert!(matches!(&b[0], Action::Open { pinned: false, .. }));
    }

    #[test]
    fn backfill_cap() {
        let mut c = co();
        let mut all = Vec::new();
        for i in 0..7u64 {
            let k = key(G0, &format!("kind{i}"));
            all.extend(c.on_trigger(&inc(i * s(600), &k, true, &i.to_string())));
        }
        assert_eq!(opens(&all), 5);
        let appended: Vec<_> = all
            .iter()
            .filter_map(|x| match x {
                Action::Append { id } => Some(id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(appended, vec!["abcd1234-4", "abcd1234-4"]);
    }

    #[test]
    fn drain_closes_backfill() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        assert_eq!(
            c.on_drain_complete(),
            vec![Action::Close {
                id: "abcd1234-5".to_string()
            }]
        );
        assert_eq!(c.open_id(), None);
        let k1 = key(G1, "b");
        let a = c.on_trigger(&inc(s(500), &k1, false, "x500000"));
        assert_eq!(opens(&a), 1);
    }

    #[test]
    fn live_trigger_after_a_backfilled_incident_opens_its_own_and_links_to_it() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        let a = c.on_trigger(&inc(s(1200), &k, false, "x1200"));
        assert_eq!(
            a,
            vec![Action::Open {
                id: "abcd1234-x1200".to_string(),
                related_to: Some("abcd1234-5".to_string()),
                pinned: false,
                suppressed_before: 0,
            }]
        );
        c.on_time(s(1230), false);
        assert_eq!(
            c.on_trigger(&inc(s(1300), &k, false, "x1300")),
            vec![Action::Followup {
                id: "abcd1234-x1200".to_string()
            }]
        );
    }

    #[test]
    fn live_trigger_does_not_link_to_a_backfilled_incident_without_a_bundle() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        let a = c.on_trigger_checked(&inc(s(1200), &k, false, "x1200"), &|_| false);
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: None,
                ..
            }
        ));
    }

    #[test]
    fn live_trigger_of_another_gpu_does_not_link_to_a_backfilled_incident() {
        let mut c = co();
        c.on_trigger(&inc(0, &key(G0, "a"), true, "5"));
        c.on_drain_complete();
        let a = c.on_trigger(&inc(s(1200), &key(G1, "a"), false, "x1200"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: None,
                ..
            }
        ));
    }

    #[test]
    fn backfilled_trigger_still_follows_a_backfilled_incident() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        assert_eq!(
            c.on_trigger(&inc(s(1200), &k, true, "6")),
            vec![Action::Followup {
                id: "abcd1234-5".to_string()
            }]
        );
    }

    #[test]
    fn live_application_trigger_after_a_backfilled_incident_uses_the_hourly_budget() {
        let cfg = CoalesceCfg {
            max_new_incidents_per_hour: 1,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        assert_eq!(
            c.on_trigger(&inc(s(1200), &k, false, "x1200")),
            vec![Action::Suppress]
        );
        assert_eq!(c.open_id(), None);
    }

    #[test]
    fn live_hardware_trigger_after_a_backfilled_incident_has_no_budget() {
        let cfg = CoalesceCfg {
            max_new_incidents_per_hour: 0,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        let k = key(G0, "a");
        c.on_trigger(&Incoming {
            backfilled: true,
            ..inc_hw(0, &k, "5")
        });
        c.on_drain_complete();
        let a = c.on_trigger(&inc_hw(s(1200), &k, "x1200"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: Some(id),
                ..
            } if id == "abcd1234-5"
        ));
    }

    #[test]
    fn live_trigger_does_not_link_to_a_bundle_that_only_logged_its_key_over_the_backfill_cap() {
        let cfg = CoalesceCfg {
            max_backfill_incidents: 1,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        c.on_trigger(&inc(0, &key(G0, "a"), true, "5"));
        c.on_drain_complete();
        let k1 = key(G1, "b");
        assert_eq!(
            c.on_trigger(&inc(s(10), &k1, true, "6")),
            vec![Action::Append {
                id: "abcd1234-5".to_string()
            }]
        );
        let a = c.on_trigger(&inc(s(1200), &k1, false, "x1200"));
        assert!(
            matches!(
                &a[0],
                Action::Open {
                    related_to: None,
                    ..
                }
            ),
            "{a:?}"
        );
    }

    #[test]
    fn live_trigger_links_to_the_previous_incident_before_an_older_backfilled_one() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        let k1 = key(G1, "b");
        c.on_trigger(&inc(s(1000), &k1, false, "x1000"));
        c.on_time(s(1020), false);
        let a = c.on_trigger(&inc(s(1030), &k, false, "x1030"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: Some(id),
                ..
            } if id == "abcd1234-x1000"
        ));
    }

    #[test]
    fn live_trigger_after_the_chronic_window_of_a_backfilled_incident_has_no_link() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        c.on_drain_complete();
        let a = c.on_trigger(&inc(s(3601), &k, false, "x3601"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: None,
                ..
            }
        ));
    }

    #[test]
    fn live_trigger_closes_open_backfill() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        let k1 = key(G1, "b");
        let a = c.on_trigger(&inc(s(2), &k1, false, "x2000"));
        assert_eq!(
            a[0],
            Action::Close {
                id: "abcd1234-5".to_string()
            }
        );
        assert!(matches!(&a[1], Action::Open { .. }));
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn a_backfilled_trigger_never_closes_a_live_open_incident() {
        let mut c = co();
        c.on_trigger(&inc(s(100), &key(G0, "a"), false, "x100000"));
        let a = c.on_trigger(&inc(s(90), &key(G1, "b"), true, "5"));
        assert_eq!(closes(&a), 0, "{a:?}");
        assert_eq!(opens(&a), 1, "{a:?}");
        assert_eq!(c.open_id(), Some("abcd1234-x100000"));
        assert_eq!(
            c.on_drain_complete(),
            vec![Action::Close {
                id: "abcd1234-5".to_string()
            }]
        );
        assert_eq!(c.open_id(), Some("abcd1234-x100000"));
    }

    #[test]
    fn a_new_live_incident_closes_the_one_behind_and_links_to_it() {
        let mut c = co();
        c.on_trigger(&inc(s(100), &key(G0, "a"), false, "x100000"));
        c.on_trigger(&inc(s(90), &key(G1, "b"), true, "5"));
        c.on_time(s(200), false);
        let a = c.on_trigger(&inc(s(300), &key(G1, "b"), false, "x300000"));
        assert_eq!(
            a[0],
            Action::Close {
                id: "abcd1234-5".to_string()
            }
        );
        assert!(
            matches!(
                &a[1],
                Action::Open {
                    related_to: Some(id),
                    ..
                } if id == "abcd1234-5"
            ),
            "{a:?}"
        );
    }

    #[test]
    fn the_line_of_the_open_live_incident_beats_a_closed_bundle_of_the_same_key() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(s(1100), &key(G0, "devcoredump"), false, "x1100000"));
        c.on_trigger(&inc(s(100), &k, true, "5"));
        let a = c.on_trigger(&inc(s(1000), &k, true, "6"));
        assert_eq!(
            a,
            vec![
                Action::Close {
                    id: "abcd1234-5".to_string()
                },
                Action::Append {
                    id: "abcd1234-x1100000".to_string()
                }
            ]
        );
    }

    #[test]
    fn a_devcoredump_of_one_gpu_does_not_widen_the_line_window_of_another() {
        let mut c = co();
        c.on_trigger(&inc(s(1000), &key(G0, "a"), false, "x1000000"));
        c.on_trigger(&inc(s(1001), &key(G1, "devcoredump"), false, "x1001000"));
        let a = c.on_trigger(&inc(s(800), &key(G0, "a"), true, "5"));
        assert_eq!(opens(&a), 1, "{a:?}");
        assert_eq!(
            c.on_trigger(&inc(s(800), &key(G1, "b"), true, "6")),
            vec![Action::Append {
                id: "abcd1234-x1000000".to_string()
            }]
        );
    }

    #[test]
    fn a_live_fault_links_to_the_last_live_incident_not_to_the_bundle_behind_it() {
        for behind_at in [100, 995] {
            let mut c = co();
            c.on_trigger(&inc(s(1000), &key(G0, "a"), false, "x1000000"));
            c.on_trigger(&inc(s(behind_at), &key(G1, "b"), true, "5"));
            c.on_time(s(1010), false);
            c.on_drain_complete();
            let a = c.on_trigger(&inc(s(1020), &key(G1, "c"), false, "x1020000"));
            assert!(
                matches!(
                    &a[0],
                    Action::Open {
                        related_to: Some(id),
                        ..
                    } if id == "abcd1234-x1000000"
                ),
                "{behind_at}: {a:?}"
            );
        }
    }

    #[test]
    fn a_backfilled_trigger_past_the_cap_during_a_live_incident_is_only_logged_with_the_closed_one()
    {
        let cfg = CoalesceCfg {
            max_backfill_incidents: 1,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        c.on_trigger(&inc(0, &key(G0, "a"), true, "5"));
        c.on_trigger(&inc(s(100), &key(G0, "live"), false, "x100000"));
        let a = c.on_trigger(&inc(s(50), &key(G1, "b"), true, "6"));
        assert_eq!(
            a,
            vec![Action::Append {
                id: "abcd1234-5".to_string()
            }]
        );
        assert_eq!(c.open_id(), Some("abcd1234-x100000"));
        assert_eq!(
            c.on_trigger(&inc(s(60), &key(G1, "b"), true, "7")),
            vec![Action::Append {
                id: "abcd1234-5".to_string()
            }]
        );
        assert_eq!(c.open_id(), Some("abcd1234-x100000"));
    }

    #[test]
    fn the_hourly_budget_expires_entries_whatever_the_insertion_order() {
        let cfg = CoalesceCfg {
            max_new_incidents_per_hour: 2,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        c.on_trigger(&inc(s(10_000), &key(G0, "live"), false, "x1"));
        c.on_time(s(10_010), false);
        c.on_trigger(&inc(s(100), &key(G1, "old"), true, "2"));
        c.on_drain_complete();
        let a = c.on_trigger(&inc(s(10_500), &key(G0, "fresh"), false, "x3"));
        assert_eq!(opens(&a), 1, "{a:?}");
    }

    #[test]
    fn wall_clock_jump_does_not_close_incident() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(s(100), &k, false, "x100000"));
        for _ in 0..5 {
            assert!(c.on_time(s(105), false).is_empty());
        }
        assert_eq!(c.open_id(), Some("abcd1234-x100000"));
    }

    #[test]
    fn on_time_ignores_other_timeline() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, true, "5"));
        assert!(c.on_time(s(500), false).is_empty());
        assert_eq!(c.on_time(s(500), true).len(), 1);
    }

    #[test]
    fn closed_list_stays_small() {
        let mut c = co();
        for i in 0..60u64 {
            let k = key(G0, &format!("kind{i}"));
            let t = i * s(4000);
            c.on_trigger(&inc(t, &k, false, &i.to_string()));
            c.on_time(t + s(10), false);
        }
        assert!(c.closed_len() <= 2);
    }

    #[test]
    fn related_across_drain_close() {
        let mut c = co();
        let k0 = key(G0, "a");
        let k1 = key(G1, "b");
        c.on_trigger(&inc(s(100), &k0, true, "5"));
        c.on_drain_complete();
        let a = c.on_trigger(&inc(s(130), &k1, false, "x130000"));
        assert!(matches!(
            &a[0],
            Action::Open {
                related_to: Some(id),
                ..
            } if id == "abcd1234-5"
        ));
    }

    #[test]
    fn zero_backfill_cap_suppresses_backfilled() {
        let cfg = CoalesceCfg {
            max_backfill_incidents: 0,
            ..CoalesceCfg::default()
        };
        let mut c = Coalescer::new(&cfg, "abcd1234".to_string());
        let k = key(G0, "a");
        assert_eq!(c.on_trigger(&inc(0, &k, true, "1")), vec![Action::Suppress]);
        assert_eq!(c.open_id(), None);
        let k1 = key(G1, "b");
        let a = c.on_trigger(&inc(s(5), &k1, false, "x5000"));
        assert!(matches!(
            &a[0],
            Action::Open {
                suppressed_before: 1,
                ..
            }
        ));
    }

    #[test]
    fn followup_extends_chronic_window() {
        let mut c = co();
        let k = key(G0, "a");
        c.on_trigger(&inc(0, &k, false, "0"));
        c.on_time(s(10), false);
        let first = Action::Followup {
            id: "abcd1234-0".to_string(),
        };
        assert_eq!(
            c.on_trigger(&inc(s(50 * 60), &k, false, "a")),
            vec![first.clone()]
        );
        assert_eq!(c.on_trigger(&inc(s(100 * 60), &k, false, "b")), vec![first]);
    }

    #[test]
    fn pin_taken_leaves_first_open_unpinned() {
        let mut c = co();
        c.pin_taken();
        let a = c.on_trigger(&inc(0, &key(G0, "a"), false, "0"));
        assert!(matches!(&a[0], Action::Open { pinned: false, .. }));
    }

    #[test]
    fn cfg_from_config_copies_and_saturates() {
        let cfg = Config {
            quiet_seconds: 7,
            max_incident_seconds: 70,
            chronic_seconds: 700,
            max_new_incidents_per_hour: u64::MAX,
            max_backfill_incidents: 3,
            ..Config::default()
        };
        assert_eq!(
            CoalesceCfg::from(&cfg),
            CoalesceCfg {
                quiet_seconds: 7,
                max_incident_seconds: 70,
                chronic_seconds: 700,
                max_new_incidents_per_hour: u32::MAX,
                max_backfill_incidents: 3,
            }
        );
        assert_eq!(
            CoalesceCfg::from(&Config::default()),
            CoalesceCfg::default()
        );
    }

    #[test]
    fn chronic_target_without_bundle_is_dropped_and_a_new_incident_opens() {
        let mut c = co();
        let k = key(G0, "nvidia_xid:79");
        c.on_trigger(&inc(s(0), &k, false, "1"));
        c.on_time(s(30), false);
        let a = c.on_trigger_checked(&inc(s(40), &k, false, "2"), &|id| id != "abcd1234-1");
        assert_eq!(opens(&a), 1, "{a:?}");
        assert!(!a.iter().any(|x| matches!(x, Action::Followup { .. })));
        c.on_time(s(80), false);
        let again = c.on_trigger_checked(&inc(s(90), &k, false, "3"), &|_| true);
        assert_eq!(
            again,
            vec![Action::Followup {
                id: "abcd1234-2".into()
            }]
        );
    }
}
