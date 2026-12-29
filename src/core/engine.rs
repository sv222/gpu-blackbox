use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use crate::actors::supervisor::ACTOR_EXITED_DETAIL;
use crate::bundle::{BundleUpdate, BundleWriter};
use crate::classify::policy::NVML_UNKNOWN_XID;
use crate::classify::{
    Bdf, Classified, FaultClass, Policy, QuarantineScope, RecoveryAction, Role, Severity,
    TriggerKind, Vendor, classify, parse_recovery_action, policy_for, refine_recovery_action,
};
use crate::clock::Stamp;
use crate::config::Config;
use crate::core::attrib::attribute;
use crate::core::coalesce::{Action, CoalesceCfg, Coalescer, Incoming, TriggerKey};
use crate::core::redact::Redactor;
use crate::core::ring::{Phase, Ring, RingEntry};
use crate::event::{Envelope, Event, NvmlEvent, PARSE_ERROR_CODE, Part, StallRecord};
use crate::export::{EventKind, IncidentEvent};
use crate::kmsg::KmsgRecord;
use crate::quarantine::{QEntry, Quarantine, Target};
use crate::scan::devcd::DevcdDump;
use crate::scan::devices::DevClass;
use crate::scan::nvidia::NvidiaTable;
use crate::scan::proc::{GpuRef, ProcSnapshot};
use crate::scan::ras::{RasReading, ras_deltas};
use crate::scan::telemetry::GpuTelemetry;
use crate::schema::SCHEMA_VERSION;
use crate::schema::v1::{
    Attribution, Collection, Incident, IncidentStatus, NodeInfo, QuarantineRec, RedactionCount,
    SourceState, TriggerRec, Warning, Windows,
};

const MAX_WARNINGS: usize = 1000;
const MAX_KEPT_WARNINGS: usize = 256;
const MAX_TRIGGERS_PER_INCIDENT: usize = 1000;
const MAX_UNWRITTEN_CLOSED: usize = 8;
const DEVCD_WAIT_TICKS: u64 = 2;
const PARSE_ERROR_DETAIL_MAX: usize = 256;
const KMSG_TAIL_LINE_MAX: usize = 4096;
const MAX_RECENT_TRIGGERS: usize = 256;
const ENRICH_WINDOW_RECORDS: u64 = 3;
const US: u64 = 1_000_000;
const BACKFILL_QUARANTINE_MAX_AGE_US: u64 = 900 * US;
const QUARANTINE_WARN_EVERY_US: u64 = 60 * US;
const HEARTBEAT_EVERY_MS: i64 = 30_000;
const SOURCE_KMSG: &str = "kmsg";
pub const SOURCE_OK: &str = "ok";
const KMSG_POST_TRUNCATED: &str = "kmsg-tail-after-open";
const SOURCE_NVML: &str = "nvml";

#[derive(Clone, Debug)]
enum Placement {
    Incident(String, usize),
    Followup(String),
    Suppressed(Option<String>),
    Dropped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmsgState {
    pub boot8: String,
    pub seq: u64,
    pub unix_s: i64,
    pub gpus: Vec<(String, u8)>,
    pub open_incident: String,
    pub warnings: u32,
}

#[derive(Clone, Copy, Debug)]
struct Handling {
    scope: QuarantineScope,
    class: FaultClass,
    time_us: u64,
}

struct Submission {
    rec: TriggerRec,
    vendor: Vendor,
    handling: Handling,
    attachment: Option<DevcdDump>,
    redactions: Vec<RedactionCount>,
}

struct TailLine {
    text: String,
    redactions: Vec<RedactionCount>,
}

fn add_counts(totals: &mut BTreeMap<String, u64>, counts: &[RedactionCount]) {
    for r in counts {
        *totals.entry(r.rule.clone()).or_insert(0) += r.count;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineCounters {
    pub suppressed: BTreeMap<FaultClass, u64>,
    pub followups: u64,
}

struct SuppressedBatch {
    first_at: Stamp,
    last_at: Stamp,
    count: u64,
    class: FaultClass,
    trigger: serde_json::Value,
}

struct RecentTrigger {
    gpu: Bdf,
    code: u32,
    sources: Vec<String>,
    at_us: u64,
    placement: Placement,
}

struct PendingTimeout {
    counter: u64,
    gpu: Option<Bdf>,
    id: String,
    index: usize,
}

struct Noted {
    seq: u64,
    warning: Warning,
    sticky: bool,
}

struct WaitingDump {
    at: Stamp,
    tick: u64,
    dump: DevcdDump,
}

struct PendingFollowups {
    lines: Vec<serde_json::Value>,
    count: u64,
    last_at: Stamp,
}

struct OpenState {
    incident: Incident,
    pre: Vec<RingEntry>,
    ring: Vec<RingEntry>,
    ring_redactions: BTreeMap<String, u64>,
    attachments: Vec<DevcdDump>,
    backfilled: bool,
    dirty: bool,
    write_failed: bool,
    tail_pre: Vec<String>,
    tail_post: Vec<String>,
}

impl OpenState {
    fn absorb(&mut self, dump: DevcdDump, cap: u64) {
        let collection = &mut self.incident.collection;
        if dump.truncated {
            push_unique(
                &mut collection.truncated,
                format!("attachment:{}", dump.name),
            );
        }
        if let Some(error) = &dump.error {
            push_unique(
                &mut collection.errors,
                format!("devcd {}: {error}", dump.name),
            );
            return;
        }
        let held: u64 = self
            .attachments
            .iter()
            .filter(|a| a.name != dump.name)
            .map(|a| a.data.len() as u64)
            .sum();
        if held.saturating_add(dump.data.len() as u64) > cap {
            push_unique(
                &mut collection.truncated,
                format!("attachment:{}", dump.name),
            );
            push_unique(
                &mut collection.errors,
                format!(
                    "devcd {}: dropped, attachments would pass {cap} bytes",
                    dump.name
                ),
            );
            return;
        }
        self.attachments.retain(|a| a.name != dump.name);
        self.attachments.push(dump);
    }
}

pub struct Engine {
    cfg: Config,
    node: NodeInfo,
    boot8: String,
    environment: serde_json::Value,
    writer: BundleWriter,
    quarantine: Quarantine,
    redactor: Redactor,
    coalescer: Coalescer,
    ring: Ring,
    post_cap: usize,
    tick_seq: u64,
    kmsg_tail: VecDeque<TailLine>,
    kmsg_counter: u64,
    last_kmsg_seq: Option<u64>,
    procs: Option<(Stamp, ProcSnapshot)>,
    nvidia: Option<(Stamp, NvidiaTable)>,
    ras: Option<(Stamp, RasReading)>,
    telemetry: Option<(Stamp, Vec<GpuTelemetry>)>,
    ras_baseline: RasReading,
    known: BTreeMap<Bdf, Vendor>,
    upstream: BTreeMap<Bdf, Vec<Bdf>>,
    warned: BTreeSet<Bdf>,
    sources: BTreeMap<String, SourceState>,
    warnings: VecDeque<Noted>,
    kept_warnings: VecDeque<Noted>,
    warning_seq: u64,
    warnings_mark: u64,
    deferred_mark: Option<u64>,
    dropped_since_mark: u64,
    dropped_total: u64,
    last_dropped_at: Option<Stamp>,
    pending_followups: BTreeMap<String, PendingFollowups>,
    pending_suppressed: BTreeMap<(Option<String>, String, Option<String>), SuppressedBatch>,
    counters: EngineCounters,
    followup_lines: BTreeMap<String, u64>,
    waiting_dumps: Vec<WaitingDump>,
    recent: Vec<RecentTrigger>,
    pending_timeout: Option<PendingTimeout>,
    open: Option<OpenState>,
    behind: Option<OpenState>,
    unwritten_closed: VecDeque<OpenState>,
    skipped_open: BTreeSet<String>,
    last_stamp: Stamp,
    outbox: Vec<IncidentEvent>,
    bundle_write_failures: u64,
    quarantine_synced: Option<u64>,
    quarantine_failed: Option<u64>,
    quarantine_warned_us: Option<u64>,
    heartbeat_at_ms: Option<i64>,
    own_quarantine: BTreeMap<String, BTreeSet<Target>>,
    #[cfg(test)]
    bundle_writes: u64,
    #[cfg(test)]
    fail_next_persist: bool,
}

impl Engine {
    pub fn new(
        cfg: Config,
        node: NodeInfo,
        environment: serde_json::Value,
        writer: BundleWriter,
        quarantine: Quarantine,
        redactor: Redactor,
    ) -> Engine {
        let boot8 = boot8_of(&node.boot_id);
        let mut coalescer = Coalescer::new(&CoalesceCfg::from(&cfg), boot8.clone());
        if writer.pinned_for_boot(&node.boot_id) {
            coalescer.pin_taken();
        }
        let post_cap = Ring::capacity_for(cfg.ring_seconds, cfg.period_ms);
        let ring = Ring::new(post_cap);
        let upstream = upstream_from_environment(&environment);
        let mut known = gpus_from_environment(&environment);
        for gpu in upstream.keys() {
            known.entry(gpu.clone()).or_insert(Vendor::Unknown);
        }
        let mut engine = Engine {
            cfg,
            node,
            boot8,
            environment,
            writer,
            quarantine,
            redactor,
            coalescer,
            ring,
            post_cap,
            tick_seq: 0,
            kmsg_tail: VecDeque::new(),
            kmsg_counter: 0,
            last_kmsg_seq: None,
            procs: None,
            nvidia: None,
            ras: None,
            telemetry: None,
            ras_baseline: RasReading::default(),
            known,
            upstream,
            warned: BTreeSet::new(),
            sources: BTreeMap::new(),
            warnings: VecDeque::new(),
            kept_warnings: VecDeque::new(),
            warning_seq: 0,
            warnings_mark: 0,
            deferred_mark: None,
            dropped_since_mark: 0,
            dropped_total: 0,
            last_dropped_at: None,
            pending_followups: BTreeMap::new(),
            pending_suppressed: BTreeMap::new(),
            counters: EngineCounters::default(),
            followup_lines: BTreeMap::new(),
            waiting_dumps: Vec::new(),
            recent: Vec::new(),
            pending_timeout: None,
            open: None,
            behind: None,
            unwritten_closed: VecDeque::new(),
            skipped_open: BTreeSet::new(),
            last_stamp: Stamp {
                mono_us: 0,
                wall_ms: 0,
            },
            outbox: Vec::new(),
            bundle_write_failures: 0,
            quarantine_synced: None,
            quarantine_failed: None,
            quarantine_warned_us: None,
            heartbeat_at_ms: None,
            own_quarantine: BTreeMap::new(),
            #[cfg(test)]
            bundle_writes: 0,
            #[cfg(test)]
            fail_next_persist: false,
        };
        engine.sync_quarantine_state(
            Stamp {
                mono_us: 0,
                wall_ms: 0,
            },
            true,
        );
        engine
    }

    pub fn handle(&mut self, env: Envelope) {
        let at = env.at;
        let is_tick = matches!(env.event, Event::Tick);
        let outcome = catch_unwind(AssertUnwindSafe(|| self.dispatch(env)));
        if outcome.is_err() {
            self.warn(
                "engine_panic",
                "event handler panicked, event dropped".to_string(),
                at,
            );
        }
        self.sync_quarantine_state(at, is_tick);
    }

    fn sync_quarantine_state(&mut self, at: Stamp, is_tick: bool) {
        let generation = self.quarantine.generation();
        if self.quarantine_synced == Some(generation) {
            return;
        }
        if self.quarantine_failed == Some(generation) && !is_tick {
            return;
        }
        let state = self.quarantine.durable(&self.node.boot_id);
        if state.entries.is_empty() && !self.writer.has_quarantine_state() {
            self.quarantine_synced = Some(generation);
            return;
        }
        match self.writer.write_quarantine_state(&state) {
            Ok(()) => self.quarantine_synced = Some(generation),
            Err(e) => {
                let due = self.quarantine_failed != Some(generation)
                    || self
                        .quarantine_warned_us
                        .is_none_or(|w| at.mono_us.saturating_sub(w) >= QUARANTINE_WARN_EVERY_US);
                self.quarantine_failed = Some(generation);
                if due {
                    self.quarantine_warned_us = Some(at.mono_us);
                    self.warn("quarantine_state_write_failed", e.to_string(), at);
                }
            }
        }
    }

    pub fn open_incident(&self) -> Option<&Incident> {
        self.open.as_ref().map(|s| &s.incident)
    }

    pub fn take_events(&mut self) -> Vec<IncidentEvent> {
        std::mem::take(&mut self.outbox)
    }

    pub fn sources(&self) -> Vec<SourceState> {
        self.sources.values().cloned().collect()
    }

    pub fn bundle_write_failures(&self) -> u64 {
        self.bundle_write_failures
    }

    pub fn counters(&self) -> EngineCounters {
        self.counters.clone()
    }

    pub fn known_gpus(&self) -> Vec<String> {
        self.known.keys().map(|b| b.as_str().to_string()).collect()
    }

    pub fn warnings(&self) -> Vec<Warning> {
        let mut all: Vec<&Noted> = self
            .kept_warnings
            .iter()
            .chain(self.warnings.iter())
            .collect();
        all.sort_by_key(|n| n.seq);
        let mut out = Vec::new();
        if self.dropped_total > 0 {
            out.push(self.truncation_warning(self.dropped_total));
        }
        out.extend(all.into_iter().map(|n| n.warning.clone()));
        out
    }

    pub fn shutdown(&mut self, at: Stamp) {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.last_stamp = at;
            self.flush_pending(at);
            self.retry_unwritten(at);
            let ids: Vec<String> = [&self.behind, &self.open]
                .into_iter()
                .flatten()
                .map(|s| s.incident.incident_id.clone())
                .collect();
            for id in &ids {
                self.close_incident(id, at);
            }
            if !ids.is_empty() {
                self.rotate(at);
            }
            for lost in std::mem::take(&mut self.unwritten_closed) {
                let id = &lost.incident.incident_id;
                tracing::error!(
                    incident = %id,
                    path = %self.writer.bundle_path(id).display(),
                    "closed incident was never written and is lost at shutdown"
                );
            }
            for waiting in std::mem::take(&mut self.waiting_dumps) {
                self.ignore_dump(&waiting.dump, at);
            }
        }));
        if outcome.is_err() {
            self.warn("engine_panic", "shutdown handler panicked".to_string(), at);
        }
    }

    pub fn pmsg_state(&self, now: Stamp) -> PmsgState {
        let mut triggered: BTreeSet<&Bdf> = BTreeSet::new();
        if let Some(state) = &self.open {
            triggered.extend(
                state
                    .incident
                    .triggers
                    .iter()
                    .filter_map(|t| t.gpu_bdf.as_ref()),
            );
        }
        let quarantined: BTreeSet<Bdf> = self
            .quarantine
            .snapshot()
            .into_iter()
            .filter_map(|(target, _)| match target {
                Target::Gpu(bdf) => Some(bdf),
                Target::Pid { .. } => None,
            })
            .collect();
        let gpus = self
            .known
            .keys()
            .map(|bdf| {
                let state = if triggered.contains(bdf) || quarantined.contains(bdf) {
                    2
                } else if self.warned.contains(bdf) {
                    1
                } else {
                    0
                };
                (short_bdf(bdf), state)
            })
            .collect();
        PmsgState {
            boot8: self.boot8.clone(),
            seq: self.tick_seq,
            unix_s: now.wall_ms.div_euclid(1000),
            gpus,
            open_incident: self
                .open
                .as_ref()
                .map(|s| s.incident.incident_id.clone())
                .unwrap_or_default(),
            warnings: u32::try_from(self.warnings.len() + self.kept_warnings.len())
                .unwrap_or(u32::MAX),
        }
    }

    fn dispatch(&mut self, env: Envelope) {
        let at = env.at;
        self.last_stamp = at;
        match env.event {
            Event::Kmsg(rec) => self.on_kmsg(at, rec),
            Event::KmsgDrainComplete => {
                let actions = self.coalescer.on_drain_complete();
                self.apply(at, actions, None);
            }
            Event::KmsgIssue { code, detail } => {
                let detail = if code == PARSE_ERROR_CODE {
                    self.push_tail(&detail);
                    cut_at_char_boundary(&detail, PARSE_ERROR_DETAIL_MAX).to_string()
                } else {
                    detail
                };
                self.warn(&code, detail, at);
            }
            Event::Proc(snapshot) => {
                self.learn_procs(&snapshot);
                self.procs = Some((at, snapshot));
                self.recheck_dumps(at);
            }
            Event::Nvidia(table) => {
                for gpu in &table.gpus {
                    self.learn_gpu(&gpu.bdf, Vendor::Nvidia);
                }
                self.nvidia = Some((at, table));
                self.recheck_dumps(at);
            }
            Event::Telemetry(samples) => {
                self.telemetry = Some((at, samples));
            }
            Event::Ras(reading) => {
                self.on_ras(at, reading);
                self.recheck_dumps(at);
            }
            Event::Devcd(dump) => self.on_devcd(at, dump),
            Event::Nvml(event) => self.on_nvml(at, event),
            Event::Stall(stall) => self.on_stall(at, stall),
            Event::SourceState(state) if state.state == SOURCE_OK => {
                self.sources.remove(&state.name);
            }
            Event::SourceState(state)
                if state
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.starts_with(ACTOR_EXITED_DETAIL))
                    && self.sources.contains_key(&state.name) => {}
            Event::SourceState(state) => {
                self.sources.insert(state.name.clone(), state);
            }
            Event::Tick => self.on_tick(at),
        }
    }

    fn on_kmsg(&mut self, at: Stamp, rec: KmsgRecord) {
        if self.last_kmsg_seq.is_some_and(|last| rec.seq <= last) {
            return;
        }
        self.last_kmsg_seq = Some(rec.seq);
        self.kmsg_counter += 1;
        self.push_tail(&rec.raw);
        let Some(classified) = classify(&rec) else {
            return;
        };
        if classified.vendor != Vendor::Unknown
            && let Some(gpu) = &classified.gpu
        {
            self.learn_gpu(gpu, classified.vendor);
        }
        let policy = self.kmsg_policy(&rec, &classified);
        match policy.role {
            Role::Trigger if policy.severity == Severity::Trigger => {
                self.kmsg_trigger(at, &rec, classified, policy);
            }
            Role::Trigger | Role::Ignore => self.note_warned(classified.gpu.as_ref()),
            Role::Enrichment => self.enrich(at, &rec, &classified),
            Role::Recovery => {
                if let Some(gpu) = &classified.gpu {
                    self.quarantine.lift_recovery(gpu);
                }
            }
        }
    }

    fn kmsg_policy(&mut self, rec: &KmsgRecord, classified: &Classified) -> Policy {
        let mut policy = policy_for(&classified.kind, &self.cfg.policy);
        let TriggerKind::NvidiaXid { code, .. } = &classified.kind else {
            return policy;
        };
        if *code != crate::classify::policy::RECOVERY_ACTION_XID {
            return policy;
        }
        policy = refine_recovery_action(policy, &rec.message, &self.cfg.policy);
        if parse_recovery_action(&rec.message) == Some(RecoveryAction::None)
            && let Some(gpu) = &classified.gpu
        {
            self.quarantine.lift_recovery(gpu);
        }
        policy
    }

    fn kmsg_trigger(
        &mut self,
        at: Stamp,
        rec: &KmsgRecord,
        classified: Classified,
        policy: Policy,
    ) {
        let mut scope = policy.quarantine;
        let clock_us = if rec.backfilled {
            rec.ts_usec
        } else {
            at.mono_us
        };
        if rec.backfilled
            && scope != QuarantineScope::Boot
            && at.mono_us.saturating_sub(rec.ts_usec) > BACKFILL_QUARANTINE_MAX_AGE_US
        {
            scope = QuarantineScope::None;
        }
        let handling = Handling {
            scope,
            class: policy.class,
            time_us: clock_us,
        };
        let mut gpus = vec![classified.gpu.clone()];
        if matches!(classified.kind, TriggerKind::PcieAer { .. }) {
            let source = aer_source(&rec.message);
            let reporter = aer_reporter(rec);
            let found = source
                .as_ref()
                .or(reporter.as_ref())
                .map(|device| self.aer_gpus_of(device))
                .unwrap_or_default();
            if found.is_empty() {
                let name = |b: &Option<Bdf>| b.as_ref().map_or("unknown", Bdf::as_str).to_string();
                let other_device = source.is_some() && source != reporter;
                if other_device && !self.upstream.is_empty() {
                    self.warn(
                        "pcie_aer_non_gpu",
                        format!(
                            "fatal AER from {} via {}: not a GPU or a port above one",
                            name(&source),
                            name(&reporter)
                        ),
                        at,
                    );
                } else {
                    self.warn(
                        "pcie_aer_unmapped",
                        format!(
                            "fatal AER from {} on {} names no known GPU",
                            name(&source),
                            name(&reporter)
                        ),
                        at,
                    );
                }
                return;
            }
            gpus = found.into_iter().map(Some).collect();
        }
        let code = match &classified.kind {
            TriggerKind::NvidiaXid { code, .. } => Some(*code),
            _ => None,
        };
        for gpu in gpus {
            let (raw_line, redactions) = self.redactor.redact_line(rec.raw.trim_end());
            let trigger = TriggerRec {
                kind: classified.kind.clone(),
                code,
                gpu_bdf: gpu,
                source: vec![SOURCE_KMSG.to_string()],
                kmsg_seq: Some(rec.seq),
                kmsg_ts_usec: Some(rec.ts_usec),
                received_at: at,
                event_time_us: rec.ts_usec,
                backfilled: rec.backfilled,
                raw: vec![raw_line],
                class: Some(handling.class),
            };
            self.dispatch_trigger(at, trigger, classified.vendor, handling, None, redactions);
        }
    }

    fn enrich(&mut self, at: Stamp, rec: &KmsgRecord, classified: &Classified) {
        let TriggerKind::AmdProcessInfo { pid, .. } = &classified.kind else {
            return;
        };
        let Some(pending) = &self.pending_timeout else {
            return;
        };
        if self.kmsg_counter.saturating_sub(pending.counter) > ENRICH_WINDOW_RECORDS {
            return;
        }
        if let (Some(a), Some(b)) = (&classified.gpu, &pending.gpu)
            && a != b
        {
            return;
        }
        let Some(pending) = self.pending_timeout.take() else {
            return;
        };
        let (line, counts) = self.redactor.redact_line(rec.raw.trim_end());
        let Some(state) = slot_of(&mut self.open, &mut self.behind, &pending.id) else {
            return;
        };
        state.dirty = true;
        add_counts(&mut state.ring_redactions, &counts);
        if pid.is_none() {
            if let Some(timeout) = state.incident.triggers.get_mut(pending.index) {
                timeout.raw.push(line);
            }
            return;
        }
        let info = TriggerRec {
            kind: classified.kind.clone(),
            code: None,
            gpu_bdf: pending.gpu.clone().or_else(|| classified.gpu.clone()),
            source: vec![SOURCE_KMSG.to_string()],
            kmsg_seq: Some(rec.seq),
            kmsg_ts_usec: Some(rec.ts_usec),
            received_at: at,
            event_time_us: rec.ts_usec,
            backfilled: rec.backfilled,
            raw: vec![line],
            class: None,
        };
        if state.incident.triggers.len() < MAX_TRIGGERS_PER_INCIDENT {
            state.incident.triggers.push(info);
            return;
        }
        state.incident.collection.triggers_dropped += 1;
        self.followup(at, &pending.id, &info, None);
    }

    fn on_nvml(&mut self, at: Stamp, event: NvmlEvent) {
        if let Some(bdf) = &event.bdf {
            self.learn_gpu(bdf, Vendor::Nvidia);
        }
        let policy = policy_for(&event.kind, &self.cfg.policy);
        if policy.role != Role::Trigger || policy.severity != Severity::Trigger {
            self.note_warned(event.bdf.as_ref());
            return;
        }
        let code = match &event.kind {
            TriggerKind::NvmlXid { code } => Some(*code),
            _ => None,
        };
        if code == Some(NVML_UNKNOWN_XID) {
            self.warn(
                "nvml_xid_unknown",
                "NVML reported a critical Xid event without a numeric code".to_string(),
                at,
            );
        }
        let trigger = TriggerRec {
            raw: vec![format!("nvml {}", kind_name(&event.kind))],
            kind: event.kind,
            code,
            gpu_bdf: event.bdf,
            source: vec![SOURCE_NVML.to_string()],
            kmsg_seq: None,
            kmsg_ts_usec: None,
            received_at: at,
            event_time_us: at.mono_us,
            backfilled: false,
            class: Some(policy.class),
        };
        let handling = Handling {
            scope: policy.quarantine,
            class: policy.class,
            time_us: at.mono_us,
        };
        self.dispatch_trigger(at, trigger, Vendor::Nvidia, handling, None, Vec::new());
    }

    fn on_ras(&mut self, at: Stamp, reading: RasReading) {
        for block in &reading.blocks {
            if let Some(bdf) = &block.bdf {
                self.learn_gpu(bdf, Vendor::Amd);
            }
        }
        let deltas = ras_deltas(&self.ras_baseline, &reading);
        for block in &reading.blocks {
            match self
                .ras_baseline
                .blocks
                .iter_mut()
                .find(|b| b.card == block.card && b.block == block.block)
            {
                Some(slot) => *slot = block.clone(),
                None => self.ras_baseline.blocks.push(block.clone()),
            }
        }
        self.ras = Some((at, reading));
        for (block, ue_delta, _) in deltas {
            if ue_delta == 0 {
                continue;
            }
            let kind = TriggerKind::AmdRasCounter {
                block: block.block.clone(),
                ue_delta,
            };
            let policy = policy_for(&kind, &self.cfg.policy);
            let trigger = TriggerRec {
                kind,
                code: None,
                gpu_bdf: block.bdf.clone(),
                source: vec!["ras".to_string()],
                kmsg_seq: None,
                kmsg_ts_usec: None,
                received_at: at,
                event_time_us: at.mono_us,
                backfilled: false,
                raw: vec![format!("{}/{} ue +{ue_delta}", block.card, block.block)],
                class: Some(policy.class),
            };
            let handling = Handling {
                scope: policy.quarantine,
                class: policy.class,
                time_us: at.mono_us,
            };
            self.dispatch_trigger(at, trigger, Vendor::Amd, handling, None, Vec::new());
        }
    }

    fn dump_is_from_gpu(&self, dump: &DevcdDump) -> bool {
        dump.failing_bdf
            .as_ref()
            .is_some_and(|bdf| self.known.contains_key(bdf))
    }

    fn on_devcd(&mut self, at: Stamp, dump: DevcdDump) {
        if dump.gpu_class {
            if let Some(bdf) = &dump.failing_bdf {
                self.learn_gpu(bdf, Vendor::Unknown);
            }
            self.devcd_trigger(at, dump);
            return;
        }
        if self.dump_is_from_gpu(&dump) {
            self.devcd_trigger(at, dump);
            return;
        }
        self.waiting_dumps.push(WaitingDump {
            at,
            tick: self.tick_seq,
            dump,
        });
    }

    fn recheck_dumps(&mut self, now: Stamp) {
        if self.waiting_dumps.is_empty() {
            return;
        }
        for waiting in std::mem::take(&mut self.waiting_dumps) {
            if self.dump_is_from_gpu(&waiting.dump) {
                self.devcd_trigger(waiting.at, waiting.dump);
            } else if self.tick_seq.saturating_sub(waiting.tick) >= DEVCD_WAIT_TICKS {
                self.ignore_dump(&waiting.dump, now);
            } else {
                self.waiting_dumps.push(waiting);
            }
        }
    }

    fn ignore_dump(&mut self, dump: &DevcdDump, now: Stamp) {
        let device = dump
            .failing_bdf
            .as_ref()
            .map_or("no PCI device", |b| b.as_str());
        self.warn(
            "devcoredump_ignored",
            format!("{} from {device}: not a known GPU", dump.name),
            now,
        );
    }

    fn devcd_trigger(&mut self, at: Stamp, dump: DevcdDump) {
        let kind = TriggerKind::Devcoredump;
        let policy = policy_for(&kind, &self.cfg.policy);
        let trigger = TriggerRec {
            kind,
            code: None,
            gpu_bdf: dump.failing_bdf.clone(),
            source: vec!["devcd".to_string()],
            kmsg_seq: None,
            kmsg_ts_usec: None,
            received_at: at,
            event_time_us: at.mono_us,
            backfilled: false,
            raw: vec![format!("devcoredump {}", dump.name)],
            class: Some(policy.class),
        };
        let handling = Handling {
            scope: policy.quarantine,
            class: policy.class,
            time_us: at.mono_us,
        };
        self.dispatch_trigger(
            at,
            trigger,
            Vendor::Unknown,
            handling,
            Some(dump),
            Vec::new(),
        );
    }

    fn on_stall(&mut self, at: Stamp, stall: StallRecord) {
        let parsed = stall
            .target
            .as_deref()
            .and_then(|t| t.parse::<Target>().ok());
        if let Some(Target::Gpu(bdf)) = parsed {
            self.warned.insert(bdf);
        }
        let detail = format!(
            "actor={} target={} since_mono_us={} replaced={}{}",
            stall.actor,
            stall.target.as_deref().unwrap_or("none"),
            stall.since.mono_us,
            stall.replaced,
            if stall.replaced {
                ""
            } else {
                "; actor stays down"
            }
        );
        self.keep_warning(
            Warning {
                code: "snapshot_worker_stalled".to_string(),
                detail,
                at,
            },
            !stall.replaced,
        );
        for state in [&mut self.open, &mut self.behind].into_iter().flatten() {
            state.dirty = true;
        }
    }

    fn on_tick(&mut self, at: Stamp) {
        self.tick_seq += 1;
        self.touch_heartbeat(at);
        self.recheck_dumps(at);
        self.retry_unwritten(at);
        let period_ms = self.cfg.period_ms;
        let telemetry_ms = self.cfg.telemetry_period_ms.max(period_ms);
        let entry = RingEntry {
            seq: self.tick_seq,
            at,
            phase: Phase::Pre,
            procs: part_of(&self.procs, at, period_ms),
            nvidia: part_of(&self.nvidia, at, period_ms),
            ras: part_of(&self.ras, at, period_ms),
            telemetry: part_of(&self.telemetry, at, telemetry_ms),
        };
        if let Some(state) = &mut self.open
            && !state.backfilled
            && state.ring.len() - state.pre.len() < self.post_cap
        {
            let post = RingEntry {
                phase: Phase::Post,
                ..entry.clone()
            };
            let post = self
                .redactor
                .redact_entry(&post, &mut state.ring_redactions);
            state.ring.push(post);
        }
        self.ring.push(entry);
        let actions = self.coalescer.on_time(at.mono_us, false);
        self.apply(at, actions, None);
        self.flush_pending(at);
        if self.open.as_ref().is_some_and(|s| s.dirty) {
            self.write_slot(false);
        }
        if self.behind.as_ref().is_some_and(|s| s.dirty) {
            self.write_slot(true);
        }
    }

    fn touch_heartbeat(&mut self, at: Stamp) {
        if self
            .heartbeat_at_ms
            .is_some_and(|last| at.wall_ms.saturating_sub(last) < HEARTBEAT_EVERY_MS)
        {
            return;
        }
        self.heartbeat_at_ms = Some(at.wall_ms);
        self.writer.touch_heartbeat(at.wall_ms);
    }

    fn dispatch_trigger(
        &mut self,
        at: Stamp,
        rec: TriggerRec,
        vendor: Vendor,
        handling: Handling,
        attachment: Option<DevcdDump>,
        redactions: Vec<RedactionCount>,
    ) {
        if attachment.is_none() && self.try_merge(at, &rec, &redactions) {
            return;
        }
        let placement = self.submit(
            at,
            Submission {
                rec: rec.clone(),
                vendor,
                handling,
                attachment,
                redactions,
            },
        );
        self.remember(at, &rec, &placement);
        if matches!(rec.kind, TriggerKind::AmdRingTimeout { .. }) {
            self.pending_timeout = match placement {
                Placement::Incident(id, index) => Some(PendingTimeout {
                    counter: self.kmsg_counter,
                    gpu: rec.gpu_bdf.clone(),
                    id,
                    index,
                }),
                _ => None,
            };
        }
    }

    fn try_merge(&mut self, at: Stamp, rec: &TriggerRec, redactions: &[RedactionCount]) -> bool {
        let Some((gpu, code, source)) = mergeable(rec) else {
            return false;
        };
        let window = self.cfg.quiet_seconds.saturating_mul(US);
        self.recent
            .retain(|r| at.mono_us.saturating_sub(r.at_us) <= window);
        let Some(found) = self.recent.iter_mut().find(|r| {
            r.gpu == *gpu
                && r.code == code
                && !r.sources.iter().any(|s| s == source)
                && (!rec.backfilled || rec.event_time_us.abs_diff(r.at_us) <= window)
        }) else {
            return false;
        };
        found.sources.push(source.to_string());
        found.sources.sort();
        let sources = found.sources.clone();
        let placement = found.placement.clone();
        match placement {
            Placement::Incident(id, index) => {
                let Some(state) = slot_of(&mut self.open, &mut self.behind, &id) else {
                    self.followup(at, &id, rec, None);
                    return true;
                };
                if let Some(existing) = state.incident.triggers.get_mut(index) {
                    existing.source = sources;
                    existing.raw.extend(rec.raw.iter().cloned());
                    add_counts(&mut state.ring_redactions, redactions);
                    if source == SOURCE_KMSG {
                        existing.kind = rec.kind.clone();
                        existing.kmsg_seq = rec.kmsg_seq;
                        existing.kmsg_ts_usec = rec.kmsg_ts_usec;
                    }
                }
                state.dirty = true;
            }
            Placement::Followup(id) => {
                self.followup(at, &id, rec, None);
            }
            Placement::Suppressed(joined) => {
                self.suppress(at, joined, rec, None);
            }
            Placement::Dropped => {}
        }
        true
    }

    fn remember(&mut self, at: Stamp, rec: &TriggerRec, placement: &Placement) {
        if rec.backfilled {
            return;
        }
        let Some((gpu, code, _)) = mergeable(rec) else {
            return;
        };
        self.recent.push(RecentTrigger {
            gpu: gpu.clone(),
            code,
            sources: rec.source.clone(),
            at_us: at.mono_us,
            placement: placement.clone(),
        });
        if self.recent.len() > MAX_RECENT_TRIGGERS {
            self.recent.remove(0);
        }
    }

    fn submit(&mut self, at: Stamp, sub: Submission) -> Placement {
        let key = TriggerKey {
            gpu: sub.rec.gpu_bdf.clone(),
            kind_name: kind_name(&sub.rec.kind),
        };
        let seq_hint = match sub.rec.kmsg_seq {
            Some(seq) => seq.to_string(),
            None => format!("x{}", at.mono_us / 1000),
        };
        let incoming = Incoming {
            event_time_us: sub.handling.time_us,
            key,
            backfilled: sub.rec.backfilled,
            seq_hint,
            class: sub.handling.class,
        };
        let writer = &self.writer;
        let actions = self
            .coalescer
            .on_trigger_checked(&incoming, &|id| writer.has_bundle(id));
        self.apply(at, actions, Some(sub))
    }

    fn add_quarantine(&mut self, at: Stamp, sub: &Submission, action: &Action) {
        if sub.handling.scope == QuarantineScope::None {
            return;
        }
        let target_id = match action {
            Action::Open { id, .. } | Action::Append { id } => Some(id.as_str()),
            _ => None,
        };
        let live = target_id.filter(|id| self.coalescer.open_id() == Some(id));
        let behind = target_id.filter(|id| self.coalescer.behind_id() == Some(id));
        let joined = live.or(behind).map(str::to_string);
        let incident = if sub.handling.scope == QuarantineScope::Incident {
            if live.is_none() {
                return;
            }
            joined.clone()
        } else {
            None
        };
        let targets: Vec<Bdf> = match &sub.rec.gpu_bdf {
            Some(bdf) => vec![bdf.clone()],
            None if sub.vendor == Vendor::Unknown => Vec::new(),
            None => self
                .known
                .iter()
                .filter(|(_, vendor)| **vendor == sub.vendor)
                .map(|(bdf, _)| bdf.clone())
                .collect(),
        };
        for bdf in targets {
            if let Some(id) = &joined {
                self.own_quarantine
                    .entry(id.clone())
                    .or_default()
                    .insert(Target::Gpu(bdf.clone()));
            }
            self.quarantine.add(
                Target::Gpu(bdf),
                QEntry {
                    reason: kind_name(&sub.rec.kind),
                    scope: sub.handling.scope,
                    since: at,
                    incident: incident.clone(),
                },
            );
        }
    }

    fn apply(&mut self, at: Stamp, actions: Vec<Action>, mut sub: Option<Submission>) -> Placement {
        let mut placement = Placement::Dropped;
        let mut closed = false;
        for action in actions {
            if !matches!(action, Action::Close { .. })
                && let Some(s) = &sub
            {
                self.add_quarantine(at, s, &action);
            }
            match action {
                Action::Close { id } => {
                    self.close_incident(&id, at);
                    closed = true;
                }
                Action::Open {
                    id,
                    related_to,
                    pinned,
                    suppressed_before,
                } => {
                    if let Some(s) = sub.take() {
                        placement = self.open_new(at, id, related_to, pinned, suppressed_before, s);
                    }
                }
                Action::Append { id } => {
                    if let Some(s) = sub.take() {
                        placement = self.append(at, id, s);
                    }
                }
                Action::Followup { id } => {
                    if let Some(s) = sub.take() {
                        placement = self.followup(at, &id, &s.rec, s.attachment.as_ref());
                    }
                }
                Action::Suppress => {
                    if let Some(s) = sub.take() {
                        placement = self.suppress(at, None, &s.rec, s.attachment.as_ref());
                    }
                }
            }
        }
        if closed {
            self.rotate(at);
        }
        placement
    }

    fn open_new(
        &mut self,
        at: Stamp,
        id: String,
        related_to: Option<String>,
        pinned: bool,
        suppressed_before: u64,
        sub: Submission,
    ) -> Placement {
        if self.writer.exists(&id) {
            self.warn(
                "duplicate_trigger_skipped",
                format!("incident {id} already exists on disk"),
                at,
            );
            self.skipped_open.insert(id);
            self.note_dropped_attachment(at, sub.attachment.as_ref());
            return Placement::Dropped;
        }
        let backfilled = sub.rec.backfilled;
        let attachment_cap = self.cfg.max_bundle_bytes;
        let pre = self.ring.entries();
        let mut ring_redactions = BTreeMap::new();
        let ring: Vec<RingEntry> = pre
            .iter()
            .map(|entry| self.redactor.redact_entry(entry, &mut ring_redactions))
            .collect();
        for line in &self.kmsg_tail {
            add_counts(&mut ring_redactions, &line.redactions);
        }
        add_counts(&mut ring_redactions, &sub.redactions);
        let incident = Incident {
            schema_version: SCHEMA_VERSION,
            incident_id: id.clone(),
            status: IncidentStatus::Open,
            pinned,
            related_to,
            followup_count: 0,
            last_followup_at: None,
            suppressed_before,
            quarantine: Vec::new(),
            opened_at: at,
            closed_at: None,
            node: self.node.clone(),
            triggers: vec![sub.rec],
            windows: windows_of(&ring, pre.len(), self.cfg.period_ms),
            attribution: Attribution {
                candidates: Vec::new(),
                unattributed: Vec::new(),
            },
            collection: Collection {
                sources: Vec::new(),
                warnings: Vec::new(),
                errors: Vec::new(),
                redacted: Vec::new(),
                truncated: Vec::new(),
                triggers_dropped: 0,
            },
            files: Vec::new(),
        };
        let mut state = OpenState {
            incident,
            pre,
            ring,
            ring_redactions,
            attachments: Vec::new(),
            backfilled,
            dirty: false,
            write_failed: false,
            tail_pre: self.kmsg_tail.iter().map(|l| l.text.clone()).collect(),
            tail_post: Vec::new(),
        };
        if let Some(dump) = sub.attachment {
            state.absorb(dump, attachment_cap);
        }
        let behind = self.coalescer.behind_id() == Some(id.as_str());
        if behind {
            self.behind = Some(state);
        } else {
            self.open = Some(state);
        }
        self.write_slot(behind);
        let slot = if behind { &self.behind } else { &self.open };
        let opened = slot
            .as_ref()
            .map(|s| self.event_of(EventKind::Opened, &s.incident));
        self.outbox.extend(opened);
        Placement::Incident(id, 0)
    }

    fn append(&mut self, at: Stamp, id: String, sub: Submission) -> Placement {
        if self.skipped_open.contains(&id) {
            self.note_dropped_attachment(at, sub.attachment.as_ref());
            return Placement::Dropped;
        }
        let attachment_cap = self.cfg.max_bundle_bytes;
        let Some(state) = slot_of(&mut self.open, &mut self.behind, &id) else {
            return self.suppress(at, Some(id), &sub.rec, sub.attachment.as_ref());
        };
        if state.incident.triggers.len() >= MAX_TRIGGERS_PER_INCIDENT {
            state.incident.collection.triggers_dropped += 1;
            if let Some(dump) = sub.attachment {
                state.absorb(dump, attachment_cap);
            }
            state.dirty = true;
            return self.followup(at, &id, &sub.rec, None);
        }
        state.incident.triggers.push(sub.rec);
        let index = state.incident.triggers.len() - 1;
        add_counts(&mut state.ring_redactions, &sub.redactions);
        if let Some(dump) = sub.attachment {
            state.absorb(dump, attachment_cap);
        }
        state.dirty = true;
        Placement::Incident(id, index)
    }

    fn followup(
        &mut self,
        at: Stamp,
        id: &str,
        rec: &TriggerRec,
        attachment: Option<&DevcdDump>,
    ) -> Placement {
        self.note_dropped_attachment(at, attachment);
        self.counters.followups += 1;
        let max = self.cfg.max_followups;
        let pending = self
            .pending_followups
            .entry(id.to_string())
            .or_insert_with(|| PendingFollowups {
                lines: Vec::new(),
                count: 0,
                last_at: at,
            });
        if (pending.lines.len() as u64) < max {
            pending
                .lines
                .push(serde_json::json!({ "at": at, "trigger": rec }));
        }
        pending.count += 1;
        pending.last_at = at;
        Placement::Followup(id.to_string())
    }

    fn flush_pending(&mut self, at: Stamp) {
        let batches = std::mem::take(&mut self.pending_followups);
        for (id, batch) in batches {
            if let Err(e) = self.write_followup_lines(&id, &batch.lines) {
                self.warn("followup_write_failed", format!("{id}: {e}"), at);
                continue;
            }
            if let Some(state) = slot_of(&mut self.open, &mut self.behind, &id) {
                state.incident.followup_count += batch.count;
                state.incident.last_followup_at = Some(batch.last_at);
                state.dirty = true;
                continue;
            }
            if let Some(state) = self
                .unwritten_closed
                .iter_mut()
                .find(|s| s.incident.incident_id == id)
            {
                state.incident.followup_count += batch.count;
                state.incident.last_followup_at = Some(batch.last_at);
                continue;
            }
            let updated = self.writer.read_incident(&id).and_then(|mut incident| {
                incident.followup_count += batch.count;
                incident.last_followup_at = Some(batch.last_at);
                self.writer.rewrite_incident(&incident)
            });
            if let Err(e) = updated {
                self.warn("followup_counter_failed", format!("{id}: {e}"), at);
            }
        }
        let batches = std::mem::take(&mut self.pending_suppressed);
        let mut lines = Vec::with_capacity(batches.len());
        for ((gpu, kind, incident), batch) in batches {
            if batch.class == FaultClass::Hardware {
                self.warn(
                    "hardware_trigger_suppressed",
                    format!(
                        "{kind} on {} suppressed {} time(s), see suppressed.jsonl",
                        gpu.as_deref().unwrap_or("unknown"),
                        batch.count
                    ),
                    at,
                );
            }
            lines.push(serde_json::json!({
                "at": batch.first_at,
                "last_at": batch.last_at,
                "count": batch.count,
                "class": batch.class,
                "incident": incident,
                "boot_id": self.node.boot_id,
                "trigger": batch.trigger,
            }));
        }
        if let Err(e) = self.writer.append_suppressed(&lines) {
            self.warn("suppressed_write_failed", e.to_string(), at);
        }
    }

    fn write_followup_lines(&mut self, id: &str, lines: &[serde_json::Value]) -> io::Result<()> {
        let written = match self.followup_lines.get(id) {
            Some(n) => *n,
            None => self.writer.count_followups(id)?,
        };
        let room =
            usize::try_from(self.cfg.max_followups.saturating_sub(written)).unwrap_or(usize::MAX);
        let take = room.min(lines.len());
        if take > 0 {
            self.writer.append_followups(id, &lines[..take])?;
        }
        self.followup_lines
            .insert(id.to_string(), written + take as u64);
        Ok(())
    }

    fn suppress(
        &mut self,
        at: Stamp,
        joined: Option<String>,
        rec: &TriggerRec,
        attachment: Option<&DevcdDump>,
    ) -> Placement {
        self.note_dropped_attachment(at, attachment);
        let class = rec
            .class
            .unwrap_or_else(|| policy_for(&rec.kind, &self.cfg.policy).class);
        *self.counters.suppressed.entry(class).or_insert(0) += 1;
        let key = (
            rec.gpu_bdf.as_ref().map(|b| b.as_str().to_string()),
            kind_name(&rec.kind),
            joined.clone(),
        );
        self.pending_suppressed
            .entry(key)
            .and_modify(|batch| {
                batch.count += 1;
                batch.last_at = at;
            })
            .or_insert_with(|| SuppressedBatch {
                first_at: at,
                last_at: at,
                count: 1,
                class,
                trigger: serde_json::json!(rec),
            });
        Placement::Suppressed(joined)
    }

    fn close_incident(&mut self, id: &str, at: Stamp) {
        self.skipped_open.remove(id);
        let behind = self.behind.take_if(|s| s.incident.incident_id == id);
        let was_behind = behind.is_some();
        let taken = behind.or_else(|| self.open.take_if(|s| s.incident.incident_id == id));
        if let Some(mut state) = taken {
            state.incident.status = IncidentStatus::Closed;
            state.incident.closed_at = Some(at);
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                self.refresh(&mut state);
                self.persist(&mut state)
            }));
            let unwritten = match outcome {
                Ok(true) => {
                    let closed = self.event_of(EventKind::Closed, &state.incident);
                    self.outbox.push(closed);
                    None
                }
                Ok(false) => Some(state),
                Err(_) => {
                    self.warn("engine_panic", format!("{id}: close write panicked"), at);
                    None
                }
            };
            let mark = match was_behind {
                true => self.deferred_mark.take(),
                false if self.behind.is_some() => {
                    self.deferred_mark = Some(self.warning_seq);
                    None
                }
                false => Some(self.warning_seq),
            };
            if let Some(mark) = mark {
                self.warnings_mark = mark;
                self.dropped_since_mark = 0;
            }
            if let Some(state) = unwritten {
                self.hold_unwritten(state, at);
            }
        }
        self.quarantine.lift_incident(id);
        self.own_quarantine.remove(id);
    }

    fn event_of(&self, event: EventKind, incident: &Incident) -> IncidentEvent {
        IncidentEvent::from_incident(
            event,
            incident,
            self.writer.bundle_path(&incident.incident_id),
        )
    }

    fn hold_unwritten(&mut self, state: OpenState, at: Stamp) {
        while self.unwritten_closed.len() >= MAX_UNWRITTEN_CLOSED {
            let Some(dropped) = self.unwritten_closed.pop_front() else {
                break;
            };
            let id = dropped.incident.incident_id;
            tracing::error!(
                incident = %id,
                path = %self.writer.bundle_path(&id).display(),
                waiting = MAX_UNWRITTEN_CLOSED,
                "closed incident dropped, the queue of unwritten closed incidents is full"
            );
            self.warn(
                "closed_incident_dropped",
                format!(
                    "{id}: never written, {MAX_UNWRITTEN_CLOSED} closed incidents already wait"
                ),
                at,
            );
        }
        self.unwritten_closed.push_back(state);
    }

    fn retry_unwritten(&mut self, at: Stamp) {
        if self.unwritten_closed.is_empty() {
            return;
        }
        let mut written = false;
        for mut state in std::mem::take(&mut self.unwritten_closed) {
            let outcome = catch_unwind(AssertUnwindSafe(|| self.persist(&mut state)));
            match outcome {
                Ok(true) => {
                    written = true;
                    let closed = self.event_of(EventKind::Closed, &state.incident);
                    self.outbox.push(closed);
                }
                Ok(false) => self.unwritten_closed.push_back(state),
                Err(_) => self.warn(
                    "engine_panic",
                    format!("{}: retried write panicked", state.incident.incident_id),
                    at,
                ),
            }
        }
        if written {
            self.rotate(at);
        }
    }

    fn write_slot(&mut self, behind: bool) {
        let taken = if behind {
            self.behind.take()
        } else {
            self.open.take()
        };
        let Some(mut state) = taken else {
            return;
        };
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.refresh(&mut state);
            self.persist(&mut state)
        }));
        if let Ok(written) = &outcome {
            state.dirty = !written;
        }
        if behind {
            self.behind = Some(state);
        } else {
            self.open = Some(state);
        }
        if let Err(payload) = outcome {
            resume_unwind(payload);
        }
    }

    fn refresh(&self, state: &mut OpenState) {
        let incident = &mut state.incident;
        let own = self.own_quarantine.get(&incident.incident_id);
        incident.quarantine = self
            .quarantine
            .snapshot()
            .into_iter()
            .filter(|(target, _)| own.is_some_and(|targets| targets.contains(target)))
            .map(|(target, entry)| QuarantineRec {
                target: target.to_string(),
                reason: entry.reason,
                until: scope_name(entry.scope).to_string(),
            })
            .collect();
        let (attribution, redacted) = attribute(&incident.triggers, &state.pre, &self.redactor);
        let mut totals = state.ring_redactions.clone();
        for r in redacted {
            *totals.entry(r.rule).or_insert(0) += r.count;
        }
        incident.attribution = attribution;
        incident.collection.redacted = totals
            .into_iter()
            .map(|(rule, count)| RedactionCount { rule, count })
            .collect();
        incident.collection.warnings = self.bundle_warnings();
        incident.collection.sources = self.sources.values().cloned().collect();
        incident.windows = windows_of(&state.ring, state.pre.len(), self.cfg.period_ms);
    }

    fn persist(&mut self, state: &mut OpenState) -> bool {
        #[cfg(test)]
        {
            if std::mem::take(&mut self.fail_next_persist) {
                panic!("injected persist panic");
            }
            self.bundle_writes += 1;
        }
        let tail: Vec<String> = state
            .tail_pre
            .iter()
            .chain(state.tail_post.iter())
            .cloned()
            .collect();
        let written = self.writer.write(&BundleUpdate {
            incident: &state.incident,
            ring: &state.ring,
            kmsg_tail: &tail,
            environment: &self.environment,
            attachments: &state.attachments,
        });
        match written {
            Ok(outcome) => {
                state.incident.files = outcome.files;
                if std::mem::take(&mut state.write_failed) {
                    let id = &state.incident.incident_id;
                    tracing::info!(
                        incident = %id,
                        path = %self.writer.bundle_path(id).display(),
                        "bundle written after an earlier write failure"
                    );
                }
                true
            }
            Err(e) => {
                self.bundle_write_failures += 1;
                push_unique(
                    &mut state.incident.collection.errors,
                    format!("bundle write failed: {e}"),
                );
                if !std::mem::replace(&mut state.write_failed, true) {
                    let id = state.incident.incident_id.clone();
                    tracing::error!(
                        incident = %id,
                        path = %self.writer.bundle_path(&id).display(),
                        error = %e,
                        "cannot write the bundle, keeping the incident in memory and retrying on every tick"
                    );
                    let warning = Warning {
                        code: "bundle_write_failed".to_string(),
                        detail: format!("{id}: {e}"),
                        at: self.last_stamp,
                    };
                    state.incident.collection.warnings.push(warning.clone());
                    self.push_warning(warning, false);
                }
                false
            }
        }
    }

    fn rotate(&mut self, at: Stamp) {
        self.flush_pending(at);
        match self.writer.rotate() {
            Ok(sweep) => {
                for id in &sweep.ids {
                    self.followup_lines.remove(id);
                }
                if sweep.pinned_over_budget {
                    self.warn(
                        "pinned_over_budget",
                        "pinned incidents alone fill max_incidents or max_total_bytes".to_string(),
                        at,
                    );
                }
                for failure in sweep.failures {
                    self.warn(
                        "rotate_failed",
                        format!("{}: {}", failure.id, failure.error),
                        at,
                    );
                }
            }
            Err(e) => self.warn("rotate_failed", e.to_string(), at),
        }
    }

    fn push_tail(&mut self, raw: &str) {
        if self.cfg.kmsg_tail_records == 0 {
            return;
        }
        let (mut line, redactions) = self.redactor.redact_line(raw);
        line.truncate(cut_at_char_boundary(&line, KMSG_TAIL_LINE_MAX).len());
        for state in [&mut self.open, &mut self.behind].into_iter().flatten() {
            if state.tail_post.len() < self.cfg.kmsg_tail_records {
                state.tail_post.push(line.clone());
                add_counts(&mut state.ring_redactions, &redactions);
            } else if !state
                .incident
                .collection
                .truncated
                .iter()
                .any(|t| t == KMSG_POST_TRUNCATED)
            {
                state
                    .incident
                    .collection
                    .truncated
                    .push(KMSG_POST_TRUNCATED.to_string());
                state.dirty = true;
            }
        }
        self.kmsg_tail.push_back(TailLine {
            text: line,
            redactions,
        });
        while self.kmsg_tail.len() > self.cfg.kmsg_tail_records {
            self.kmsg_tail.pop_front();
        }
    }

    fn warn(&mut self, code: &str, detail: String, at: Stamp) {
        self.push_warning(
            Warning {
                code: code.to_string(),
                detail,
                at,
            },
            false,
        );
    }

    fn push_warning(&mut self, warning: Warning, sticky: bool) {
        self.warning_seq += 1;
        self.warnings.push_back(Noted {
            seq: self.warning_seq,
            warning,
            sticky,
        });
        while self.warnings.len() > MAX_WARNINGS {
            let Some(dropped) = self.warnings.pop_front() else {
                break;
            };
            self.dropped_total += 1;
            if dropped.seq > self.warnings_mark {
                self.dropped_since_mark += 1;
            }
            self.last_dropped_at = Some(dropped.warning.at);
        }
    }

    fn keep_warning(&mut self, warning: Warning, sticky: bool) {
        self.warning_seq += 1;
        self.kept_warnings.push_back(Noted {
            seq: self.warning_seq,
            warning,
            sticky,
        });
        if self.kept_warnings.len() > MAX_KEPT_WARNINGS {
            match self.kept_warnings.iter().position(|n| !n.sticky) {
                Some(index) => {
                    self.kept_warnings.remove(index);
                }
                None => {
                    self.kept_warnings.pop_front();
                }
            }
        }
    }

    fn truncation_warning(&self, count: u64) -> Warning {
        Warning {
            code: "warnings_truncated".to_string(),
            detail: format!("{count} older warnings dropped, the newest {MAX_WARNINGS} are kept"),
            at: self.last_dropped_at.unwrap_or(self.last_stamp),
        }
    }

    fn bundle_warnings(&self) -> Vec<Warning> {
        let mark = self.warnings_mark;
        let mut picked: Vec<&Noted> = self
            .kept_warnings
            .iter()
            .filter(|n| n.sticky || n.seq > mark)
            .chain(self.warnings.iter().filter(|n| n.seq > mark))
            .collect();
        picked.sort_by_key(|n| n.seq);
        let mut out = Vec::new();
        if self.dropped_since_mark > 0 {
            out.push(self.truncation_warning(self.dropped_since_mark));
        }
        out.extend(picked.into_iter().map(|n| n.warning.clone()));
        out
    }

    fn note_dropped_attachment(&mut self, at: Stamp, dump: Option<&DevcdDump>) {
        if let Some(dump) = dump {
            self.warn(
                "devcoredump_dropped",
                format!("{} was not attached: no open incident took it", dump.name),
                at,
            );
        }
    }

    fn note_warned(&mut self, gpu: Option<&Bdf>) {
        if let Some(bdf) = gpu
            && self.known.contains_key(bdf)
        {
            self.warned.insert(bdf.clone());
        }
    }

    fn learn_gpu(&mut self, bdf: &Bdf, vendor: Vendor) {
        let slot = self.known.entry(bdf.clone()).or_insert(vendor);
        if *slot == Vendor::Unknown {
            *slot = vendor;
        }
    }

    fn learn_procs(&mut self, snapshot: &ProcSnapshot) {
        for process in &snapshot.processes {
            for handle in &process.handles {
                if let GpuRef::Bdf(bdf) = &handle.gpu {
                    let driver = handle.drm.as_ref().and_then(|d| d.driver.as_deref());
                    self.learn_gpu(bdf, handle_vendor(handle.class, driver));
                }
            }
        }
    }

    fn aer_gpus_of(&self, device: &Bdf) -> Vec<Bdf> {
        if self.known.contains_key(device) {
            return vec![device.clone()];
        }
        self.upstream
            .iter()
            .filter(|(_, chain)| chain.contains(device))
            .map(|(gpu, _)| gpu.clone())
            .collect()
    }
}

fn slot_of<'a>(
    open: &'a mut Option<OpenState>,
    behind: &'a mut Option<OpenState>,
    id: &str,
) -> Option<&'a mut OpenState> {
    [open, behind]
        .into_iter()
        .flatten()
        .find(|s| s.incident.incident_id == id)
}

fn mergeable(rec: &TriggerRec) -> Option<(&Bdf, u32, &str)> {
    if !matches!(
        rec.kind,
        TriggerKind::NvidiaXid { .. } | TriggerKind::NvmlXid { .. }
    ) {
        return None;
    }
    let source = rec.source.first()?;
    Some((rec.gpu_bdf.as_ref()?, rec.code?, source.as_str()))
}

fn part_of<T: Clone>(slot: &Option<(Stamp, T)>, now: Stamp, period_ms: u64) -> Part<T> {
    match slot {
        None => Part::Missing,
        Some((seen, data)) => {
            let age_ms = now.mono_us.saturating_sub(seen.mono_us) / 1000;
            if age_ms <= period_ms.saturating_mul(2) {
                Part::Fresh {
                    data: data.clone(),
                    age_ms,
                }
            } else {
                Part::Stale { age_ms }
            }
        }
    }
}

fn windows_of(ring: &[RingEntry], pre_count: usize, period_ms: u64) -> Windows {
    Windows {
        pre_count: pre_count as u64,
        post_count: (ring.len() - pre_count) as u64,
        period_ms,
        first_at: ring.first().map(|e| e.at),
        last_at: ring.last().map(|e| e.at),
    }
}

fn handle_vendor(class: DevClass, driver: Option<&str>) -> Vendor {
    match class {
        DevClass::Nvidia | DevClass::NvidiaUvm | DevClass::NvidiaCaps => Vendor::Nvidia,
        DevClass::Kfd => Vendor::Amd,
        DevClass::Drm => match driver {
            Some("amdgpu") => Vendor::Amd,
            Some("i915" | "xe") => Vendor::Intel,
            Some("nvidia-drm" | "nouveau") => Vendor::Nvidia,
            _ => Vendor::Unknown,
        },
    }
}

fn upstream_from_environment(environment: &serde_json::Value) -> BTreeMap<Bdf, Vec<Bdf>> {
    environment
        .get("gpu_pci_paths")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(gpu, chain)| {
                    let ports = chain
                        .as_array()?
                        .iter()
                        .filter_map(|p| p.as_str().and_then(Bdf::parse))
                        .collect();
                    Some((Bdf::parse(gpu)?, ports))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn full_bdf(token: &str) -> Option<Bdf> {
    let token = token.trim_end_matches([':', '.', ',']);
    if token.contains('.') {
        Bdf::parse(token)
    } else {
        None
    }
}

fn aer_source(message: &str) -> Option<Bdf> {
    if let Some((_, rest)) = message.split_once("received from ") {
        return full_bdf(rest.split_whitespace().next()?);
    }
    let (_, rest) = message.split_once("received: ")?;
    let token = rest.split_whitespace().next()?;
    match token.strip_prefix("id=") {
        Some(id) => bdf_from_aer_id(id),
        None => full_bdf(token),
    }
}

fn bdf_from_aer_id(id: &str) -> Option<Bdf> {
    let id = u16::from_str_radix(id.trim_end_matches([',', ':', '.']), 16).ok()?;
    let (bus, devfn) = (id >> 8, id & 0xff);
    Bdf::parse(&format!("0000:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 7))
}

fn aer_reporter(rec: &KmsgRecord) -> Option<Bdf> {
    rec.props
        .get("DEVICE")
        .and_then(|d| full_bdf(d))
        .or_else(|| {
            full_bdf(
                rec.message
                    .split(": AER:")
                    .next()?
                    .split_whitespace()
                    .last()?,
            )
        })
}

fn gpus_from_environment(environment: &serde_json::Value) -> BTreeMap<Bdf, Vendor> {
    environment
        .get("gpus")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|g| g.get("bdf")?.as_str().and_then(Bdf::parse))
                .map(|bdf| (bdf, Vendor::Nvidia))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn boot8_of(boot_id: &str) -> String {
    let id: String = boot_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    if id.is_empty() {
        "unknown".to_string()
    } else {
        id
    }
}

fn cut_at_char_boundary(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn short_bdf(bdf: &Bdf) -> String {
    let mut parts = bdf.as_str().split(':');
    let _domain = parts.next();
    let bus = parts.next().unwrap_or("00");
    let device = parts
        .next()
        .and_then(|d| d.split('.').next())
        .unwrap_or("00");
    format!("{bus}:{device}")
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn scope_name(scope: QuarantineScope) -> &'static str {
    match scope {
        QuarantineScope::None => "none",
        QuarantineScope::Incident => "incident",
        QuarantineScope::UntilRecovery => "until_recovery",
        QuarantineScope::Boot => "boot",
    }
}

fn kind_name(kind: &TriggerKind) -> String {
    match kind {
        TriggerKind::NvidiaXid { code, .. } | TriggerKind::NvmlXid { code } => {
            format!("nvidia_xid:{code}")
        }
        TriggerKind::AmdRingTimeout { .. } => "amd_ring_timeout".to_string(),
        TriggerKind::AmdProcessInfo { .. } => "amd_process_info".to_string(),
        TriggerKind::AmdResetBegin => "amd_reset_begin".to_string(),
        TriggerKind::AmdResetDone => "amd_reset_done".to_string(),
        TriggerKind::AmdRas { .. } => "amd_ras".to_string(),
        TriggerKind::I915Hang { .. } => "i915_hang".to_string(),
        TriggerKind::XeHang => "xe_hang".to_string(),
        TriggerKind::IntelResetDone => "intel_reset_done".to_string(),
        TriggerKind::PcieAer { .. } => "pcie_aer".to_string(),
        TriggerKind::AmdRasCounter { .. } => "amd_ras_counter".to_string(),
        TriggerKind::Devcoredump => "devcoredump".to_string(),
        TriggerKind::NvmlDbe => "nvml_dbe".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::classify::{Bdf, QuarantineScope, TriggerKind};
    use crate::clock::{Clock, FakeClock};
    use crate::event::{Event, NvmlEvent, StallRecord};
    use crate::kmsg::{KmsgRecord, parse_record};
    use crate::quarantine::Target;
    use crate::scan::cgroup::ContainerRef;
    use crate::scan::devcd::DevcdDump;
    use crate::scan::devices::DevClass;
    use crate::scan::nvidia::{NvidiaGpu, NvidiaTable};
    use crate::scan::proc::{GpuHandle, GpuProcess, GpuRef, ProcSnapshot};
    use crate::scan::ras::{RasBlock, RasReading};
    use crate::schema::v1::{Confidence, IncidentStatus, SourceState};

    const BOOT: &str = "a1b2c3d4-0000-0000-0000-000000000000";
    const OTHER_BOOT: &str = "ffffffff-0000-0000-0000-000000000000";
    const NV: &str = "0000:99:00.0";
    const NV_XID: &str = "0000:99:00";
    const NV2: &str = "0000:98:00.0";
    const NV2_XID: &str = "0000:98:00";
    const AMD: &str = "0000:c1:00.0";
    const AMD_DEV: [(&str, &str); 1] = [("DEVICE", "+pci:0000:c1:00.0")];
    const TIMEOUT: &str = "amdgpu 0000:c1:00.0: [drm:amdgpu_job_timedout [amdgpu]] *ERROR* ring sdma0 timeout, signaled seq=23, emitted seq=25";
    const PROC_PID0: &str = "[drm:amdgpu_job_timedout [amdgpu]] *ERROR* Process information: process  pid 0 thread  pid 0";
    const PROC_PID: &str = "[drm:amdgpu_job_timedout [amdgpu]] *ERROR* Process information: process python pid 1234 thread python:cs0 pid 1236";
    const RESET_DONE: &str = "amdgpu 0000:c1:00.0: amdgpu: GPU reset(23) succeeded!";
    const AER: &str = "pcieport 0000:00:01.1: AER: Uncorrectable (Fatal) error message received from 0000:01:00.0";
    const AER_DEV: [(&str, &str); 1] = [("DEVICE", "+pci:0000:00:01.1")];

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn plain_env() -> serde_json::Value {
        json!({"kernel": "6.8.0"})
    }

    fn start_clock() -> FakeClock {
        FakeClock::new(Stamp {
            mono_us: 100_000_000,
            wall_ms: 1_700_000_000_000,
        })
    }

    fn proc_holding(pid: u32, gpu: &str) -> GpuProcess {
        GpuProcess {
            pid,
            start_time: 10,
            comm: "python".into(),
            cmdline: Some(vec!["/usr/bin/python".into(), "train.py".into()]),
            ppid: Some(1),
            nspid: Vec::new(),
            env: None,
            container: ContainerRef::default(),
            handles: vec![GpuHandle {
                fd: 3,
                major: 195,
                minor: 0,
                class: DevClass::Nvidia,
                link: "/dev/nvidia0".into(),
                gpu: GpuRef::Bdf(bdf(gpu)),
                drm: None,
                skipped: None,
            }],
            mps_server: false,
            state: 'S',
        }
    }

    fn snapshot_of(procs: Vec<GpuProcess>) -> ProcSnapshot {
        ProcSnapshot {
            processes: procs,
            ..ProcSnapshot::default()
        }
    }

    fn nvidia_table(bdfs: &[&str]) -> NvidiaTable {
        NvidiaTable {
            gpus: bdfs
                .iter()
                .enumerate()
                .map(|(i, b)| NvidiaGpu {
                    bdf: bdf(b),
                    minor: i as u32,
                    model: None,
                    uuid: None,
                    skipped: None,
                })
                .collect(),
            driver_version: None,
        }
    }

    fn ras_reading(ue: u64, ce: u64) -> RasReading {
        RasReading {
            blocks: vec![RasBlock {
                card: "card0".into(),
                bdf: Some(bdf(AMD)),
                block: "umc".into(),
                ue,
                ce,
            }],
            skipped: Vec::new(),
        }
    }

    fn dump(name: &str, len: usize) -> DevcdDump {
        DevcdDump {
            name: name.into(),
            failing_bdf: Some(bdf(AMD)),
            data: vec![7; len],
            truncated: false,
            error: None,
            gpu_class: false,
        }
    }

    struct H {
        engine: Engine,
        clock: FakeClock,
        quarantine: Quarantine,
        state: TempDir,
        seq: u64,
    }

    impl H {
        fn new() -> H {
            H::with(Config::default())
        }

        fn with(cfg: Config) -> H {
            H::boot(
                TempDir::new().unwrap(),
                start_clock(),
                cfg,
                BOOT,
                1000,
                plain_env(),
            )
        }

        fn with_env(env: serde_json::Value) -> H {
            H::boot(
                TempDir::new().unwrap(),
                start_clock(),
                Config::default(),
                BOOT,
                1000,
                env,
            )
        }

        fn boot(
            state: TempDir,
            clock: FakeClock,
            cfg: Config,
            boot_id: &str,
            seq: u64,
            env: serde_json::Value,
        ) -> H {
            let quarantine = Quarantine::new();
            let writer = BundleWriter::new(state.path().to_path_buf(), &cfg).unwrap();
            let redactor = Redactor::new(&cfg).unwrap();
            let node = NodeInfo {
                hostname: "gpu01".into(),
                boot_id: boot_id.into(),
                kernel: "6.8.0".into(),
            };
            let engine = Engine::new(cfg, node, env, writer, quarantine.clone(), redactor);
            H {
                engine,
                clock,
                quarantine,
                state,
                seq,
            }
        }

        fn restart(self, boot_id: &str, seq: u64) -> H {
            H::boot(
                self.state,
                self.clock,
                Config::default(),
                boot_id,
                seq,
                plain_env(),
            )
        }

        fn now(&self) -> Stamp {
            self.clock.now()
        }

        fn send(&mut self, event: Event) {
            let at = self.clock.now();
            self.engine.handle(Envelope { at, event });
        }

        fn tick(&mut self) {
            self.clock.advance_ms(5000);
            self.send(Event::Tick);
        }

        fn ticks(&mut self, n: usize) {
            for _ in 0..n {
                self.tick();
            }
        }

        fn record(&mut self, message: &str, props: &[(&str, &str)]) -> KmsgRecord {
            self.seq += 1;
            let mut raw = format!("4,{},{},-;{}", self.seq, self.clock.now().mono_us, message);
            for (key, value) in props {
                raw.push_str(&format!("\n {key}={value}"));
            }
            parse_record(&raw).unwrap()
        }

        fn kmsg(&mut self, message: &str, props: &[(&str, &str)]) {
            let rec = self.record(message, props);
            self.send(Event::Kmsg(rec));
        }

        fn xid(&mut self, gpu: &str, code: u32) {
            self.kmsg(
                &format!("NVRM: Xid (PCI:{gpu}): {code}, GPU has fallen off the bus."),
                &[],
            );
        }

        fn nvml_xid(&mut self, gpu: &str, code: u32) {
            self.send(Event::Nvml(NvmlEvent {
                bdf: Some(bdf(gpu)),
                kind: TriggerKind::NvmlXid { code },
            }));
        }

        fn dir(&self) -> &Path {
            self.state.path()
        }

        fn ids(&self) -> Vec<String> {
            let mut ids: Vec<String> = fs::read_dir(self.dir().join("incidents"))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            ids.sort();
            ids
        }

        fn incident(&self, id: &str) -> Incident {
            let bytes = fs::read(self.dir().join("incidents").join(id).join("incident.json"));
            serde_json::from_slice(&bytes.unwrap()).unwrap()
        }

        fn only(&self) -> Incident {
            let ids = self.ids();
            assert_eq!(ids.len(), 1, "{ids:?}");
            self.incident(&ids[0])
        }

        fn file(&self, id: &str, name: &str) -> String {
            fs::read_to_string(self.dir().join("incidents").join(id).join(name)).unwrap()
        }

        fn ring(&self, id: &str) -> Vec<serde_json::Value> {
            self.file(id, "ring.jsonl")
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }

        fn has_warning(&self, code: &str) -> bool {
            self.engine.warnings().iter().any(|w| w.code == code)
        }

        fn break_store(&self) {
            let incidents = self.dir().join("incidents");
            fs::rename(&incidents, self.dir().join("incidents.saved")).unwrap();
            fs::write(&incidents, b"blocked").unwrap();
        }

        fn heal_store(&self) {
            let incidents = self.dir().join("incidents");
            fs::remove_file(&incidents).unwrap();
            fs::rename(self.dir().join("incidents.saved"), &incidents).unwrap();
        }

        fn jam_ring(&self, id: &str) {
            let ring = self.dir().join("incidents").join(id).join("ring.jsonl");
            fs::remove_file(&ring).unwrap();
            fs::create_dir(&ring).unwrap();
        }

        fn unjam_ring(&self, id: &str) {
            let ring = self.dir().join("incidents").join(id).join("ring.jsonl");
            fs::remove_dir(&ring).unwrap();
        }
    }

    fn lines_at<'a>(log: &'a str, level: &str) -> Vec<&'a str> {
        log.lines()
            .filter(|l| l.contains(&format!(" {level} ")))
            .collect()
    }

    fn long_open() -> Config {
        Config {
            quiet_seconds: 100,
            max_incident_seconds: 100,
            ..Config::default()
        }
    }

    fn amd_with_process() -> H {
        let mut h = H::new();
        h.send(Event::Proc(snapshot_of(vec![proc_holding(1234, AMD)])));
        h.ticks(2);
        h
    }

    #[test]
    fn trigger_writes_open_bundle_before_close() {
        let mut h = H::new();
        h.ticks(3);
        h.xid(NV_XID, 79);
        let inc = h.only();
        assert_eq!(inc.incident_id, "a1b2c3d4-1001");
        assert_eq!(inc.status, IncidentStatus::Open);
        assert!(inc.closed_at.is_none());
        assert_eq!(inc.windows.pre_count, 3);
        assert_eq!(inc.windows.post_count, 0);
        assert!(inc.pinned);
        let ring = h.ring(&inc.incident_id);
        assert_eq!(ring.len(), 3);
        assert!(ring.iter().all(|l| l["phase"] == "pre"));
        assert!(h.engine.open_incident().is_some());
    }

    #[test]
    fn quarantine_added_before_write() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::Boot)
        );
        let inc = h.only();
        let rec = inc
            .quarantine
            .iter()
            .find(|q| q.target == format!("gpu:{NV}"))
            .expect("quarantine entry in the open bundle");
        assert_eq!(rec.until, "boot");
        assert_eq!(inc.status, IncidentStatus::Open);
    }

    #[test]
    fn xid45_no_quarantine() {
        let mut h = H::new();
        h.xid(NV_XID, 45);
        assert!(h.quarantine.snapshot().is_empty());
        let inc = h.only();
        assert!(inc.quarantine.is_empty());
        assert_eq!(inc.triggers[0].code, Some(45));
    }

    #[test]
    fn close_after_quiet_adds_post_entries() {
        let mut h = H::new();
        h.ticks(3);
        h.xid(NV_XID, 79);
        h.ticks(3);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert!(inc.closed_at.is_some());
        assert!(inc.windows.post_count >= 2);
        let ring = h.ring(&inc.incident_id);
        assert_eq!(ring.iter().filter(|l| l["phase"] == "pre").count(), 3);
        assert_eq!(
            ring.iter().filter(|l| l["phase"] == "post").count() as u64,
            inc.windows.post_count
        );
        assert!(h.engine.open_incident().is_none());
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::Boot)
        );
    }

    #[test]
    fn kmsg_and_nvml_merge() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        h.clock.advance_ms(1000);
        h.xid(NV_XID, 79);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.incident_id, "a1b2c3d4-x100000");
        assert_eq!(inc.triggers.len(), 1);
        let t = &inc.triggers[0];
        assert_eq!(t.source, vec!["kmsg", "nvml"]);
        assert_eq!(t.kmsg_seq, Some(1001));
        assert!(matches!(t.kind, TriggerKind::NvidiaXid { code: 79, .. }));
        assert_eq!(t.gpu_bdf, Some(bdf(NV)));
    }

    #[test]
    fn nvml_after_kmsg_merges_too() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.clock.advance_ms(1000);
        h.nvml_xid(NV, 79);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.incident_id, "a1b2c3d4-1001");
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].source, vec!["kmsg", "nvml"]);
    }

    #[test]
    fn merge_needs_same_gpu_and_code() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        h.clock.advance_ms(1000);
        h.xid(NV2_XID, 79);
        h.xid(NV_XID, 45);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 3);
        assert_eq!(inc.triggers[0].source, vec!["nvml"]);
        assert_eq!(inc.triggers[1].source, vec!["kmsg"]);
        assert_eq!(inc.triggers[2].source, vec!["kmsg"]);
    }

    #[test]
    fn amd_process_info_enriches() {
        let mut h = amd_with_process();
        h.kmsg(TIMEOUT, &AMD_DEV);
        h.kmsg(PROC_PID0, &[]);
        h.tick();
        let inc = h.only();
        assert!(
            !inc.triggers
                .iter()
                .any(|t| matches!(t.kind, TriggerKind::AmdProcessInfo { pid: Some(_), .. }))
        );
        assert!(
            inc.attribution
                .candidates
                .iter()
                .all(|c| c.confidence != Confidence::LinePid)
        );
        assert_eq!(inc.attribution.candidates[0].pid, 1234);
        assert_eq!(
            inc.attribution.candidates[0].confidence,
            Confidence::Correlation
        );
        assert!(inc.triggers[0].raw.iter().any(|r| r.contains("pid 0")));

        let mut h = amd_with_process();
        h.kmsg(TIMEOUT, &AMD_DEV);
        h.kmsg(PROC_PID, &[]);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 2);
        assert_eq!(
            inc.triggers[1].kind,
            TriggerKind::AmdProcessInfo {
                pid: Some(1234),
                comm: Some("python".into())
            }
        );
        assert_eq!(inc.triggers[1].gpu_bdf, Some(bdf(AMD)));
        let first = &inc.attribution.candidates[0];
        assert_eq!(first.confidence, Confidence::LinePid);
        assert_eq!(first.pid, 1234);
        assert_eq!(h.engine.open_incident().unwrap().triggers.len(), 2);
    }

    #[test]
    fn amd_process_info_attaches_only_within_three_records() {
        let mut near = amd_with_process();
        near.kmsg(TIMEOUT, &AMD_DEV);
        near.kmsg("unrelated one", &[]);
        near.kmsg("unrelated two", &[]);
        near.kmsg(PROC_PID, &[]);
        near.tick();
        assert_eq!(near.only().triggers.len(), 2);

        let mut far = amd_with_process();
        far.kmsg(TIMEOUT, &AMD_DEV);
        far.kmsg("unrelated one", &[]);
        far.kmsg("unrelated two", &[]);
        far.kmsg("unrelated three", &[]);
        far.kmsg(PROC_PID, &[]);
        far.tick();
        assert_eq!(far.only().triggers.len(), 1);
    }

    #[test]
    fn reset_done_lifts_until_recovery() {
        let mut h = H::new();
        h.kmsg(TIMEOUT, &AMD_DEV);
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(AMD))),
            Some(QuarantineScope::UntilRecovery)
        );
        h.kmsg(RESET_DONE, &AMD_DEV);
        assert!(!h.quarantine.contains(&Target::Gpu(bdf(AMD))));
    }

    #[test]
    fn ras_ue_rise_triggers() {
        let mut h = H::new();
        h.send(Event::Ras(ras_reading(0, 0)));
        assert!(h.ids().is_empty());
        h.tick();
        h.send(Event::Ras(ras_reading(1, 0)));
        let inc = h.only();
        let t = &inc.triggers[0];
        assert!(matches!(
            &t.kind,
            TriggerKind::AmdRasCounter { block, ue_delta: 1 } if block == "umc"
        ));
        assert_eq!(t.gpu_bdf, Some(bdf(AMD)));
        assert_eq!(t.source, vec!["ras"]);
        assert_eq!(t.event_time_us, h.now().mono_us);
        assert!(inc.incident_id.starts_with("a1b2c3d4-x"));
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(AMD))),
            Some(QuarantineScope::Incident)
        );
    }

    #[test]
    fn ras_ce_rise_does_not_trigger() {
        let mut h = H::new();
        h.send(Event::Ras(ras_reading(0, 0)));
        h.tick();
        h.send(Event::Ras(ras_reading(0, 3)));
        assert!(h.ids().is_empty());
        assert!(h.engine.open_incident().is_none());
        assert!(h.quarantine.snapshot().is_empty());
    }

    #[test]
    fn incident_quarantine_is_lifted_when_incident_closes() {
        let mut h = H::new();
        h.xid(NV_XID, 74);
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::Incident)
        );
        h.ticks(3);
        assert!(h.quarantine.snapshot().is_empty());
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.quarantine.len(), 1);
        assert_eq!(inc.quarantine[0].until, "incident");
    }

    #[test]
    fn duplicate_trigger_skipped() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.engine.shutdown(h.now());
        let mut marked = h.only();
        marked.node.hostname = "pre-existing".into();
        let path = h
            .dir()
            .join("incidents")
            .join(&marked.incident_id)
            .join("incident.json");
        fs::write(&path, serde_json::to_vec_pretty(&marked).unwrap()).unwrap();

        let mut h = h.restart(BOOT, 1000);
        h.xid(NV_XID, 79);
        h.xid(NV_XID, 79);
        let inc = h.only();
        assert_eq!(inc.node.hostname, "pre-existing");
        assert!(h.has_warning("duplicate_trigger_skipped"));
        assert!(h.engine.open_incident().is_none());
        assert!(!h.dir().join("suppressed.jsonl").exists());
    }

    #[test]
    fn stall_becomes_warning() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        let since = h.now();
        h.send(Event::Stall(StallRecord {
            actor: "proc-scan".into(),
            target: Some(format!("gpu:{NV2}")),
            since,
            replaced: true,
        }));
        h.tick();
        let open = h.engine.open_incident().unwrap();
        let w = open
            .collection
            .warnings
            .iter()
            .find(|w| w.code == "snapshot_worker_stalled")
            .expect("stall warning on the open incident");
        assert!(w.detail.contains("proc-scan"));
        assert!(w.detail.contains(&format!("gpu:{NV2}")));
        assert!(h.has_warning("snapshot_worker_stalled"));
        let on_disk = h.only();
        assert!(
            on_disk
                .collection
                .warnings
                .iter()
                .any(|w| w.code == "snapshot_worker_stalled")
        );
    }

    #[test]
    fn unreplaced_stall_is_carried_by_every_later_incident() {
        let mut h = H::new();
        let since = h.now();
        h.send(Event::Stall(StallRecord {
            actor: "ras".into(),
            target: Some("ras:card0".into()),
            since,
            replaced: false,
        }));
        h.xid(NV_XID, 79);
        h.ticks(3);
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        let ids = h.ids();
        assert_eq!(ids.len(), 2);
        for id in ids {
            let inc = h.incident(&id);
            let w = inc
                .collection
                .warnings
                .iter()
                .find(|w| w.code == "snapshot_worker_stalled")
                .unwrap_or_else(|| panic!("{id} lacks the stall warning"));
            assert!(w.detail.contains("replaced=false"));
        }
    }

    #[test]
    fn unreplaced_stall_survives_the_warning_cap() {
        let mut h = H::new();
        for i in 0..1500 {
            h.send(Event::KmsgIssue {
                code: "kmsg_gap".into(),
                detail: format!("gap {i}"),
            });
        }
        let since = h.now();
        h.send(Event::Stall(StallRecord {
            actor: "ras".into(),
            target: None,
            since,
            replaced: false,
        }));
        assert!(h.has_warning("snapshot_worker_stalled"));
        assert!(h.has_warning("warnings_truncated"));
        assert!(h.engine.warnings().len() < 1100);
    }

    #[test]
    fn replayed_kmsg_seq_is_dropped() {
        let mut h = H::new();
        let first = h.record("hello", &[]);
        let trigger = h.record(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        h.send(Event::Kmsg(first.clone()));
        h.send(Event::Kmsg(trigger.clone()));
        h.send(Event::Kmsg(trigger.clone()));
        h.send(Event::Kmsg(first));
        let mut older = h.record(
            &format!("NVRM: Xid (PCI:{NV2_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        older.seq = 1;
        h.send(Event::Kmsg(older));
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].kmsg_seq, Some(trigger.seq));
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        assert_eq!(tail.lines().filter(|l| l.contains("Xid")).count(), 1);
        assert_eq!(tail.lines().filter(|l| l.contains("hello")).count(), 1);
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV2))),
            None,
            "dropped record must not quarantine"
        );
    }

    #[test]
    fn first_incident_per_boot_is_pinned_across_restart() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        assert!(h.only().pinned);
        h.engine.shutdown(h.now());

        let mut h = h.restart(BOOT, 5000);
        h.xid(NV2_XID, 79);
        let second = h.incident("a1b2c3d4-5001");
        assert!(!second.pinned);
        h.engine.shutdown(h.now());

        let mut h = h.restart(OTHER_BOOT, 9000);
        h.xid(NV_XID, 79);
        assert!(h.incident("ffffffff-9001").pinned);
    }

    #[test]
    fn pcie_aer_for_unknown_gpu_is_info() {
        let mut h = H::new();
        h.kmsg(AER, &AER_DEV);
        assert!(h.ids().is_empty());
        assert!(h.quarantine.snapshot().is_empty());

        h.send(Event::Nvidia(nvidia_table(&["0000:01:00.0"])));
        h.kmsg(AER, &AER_DEV);
        let inc = h.only();
        assert_eq!(inc.triggers[0].kind, TriggerKind::PcieAer { fatal: true });
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:01:00.0")));
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf("0000:01:00.0"))),
            Some(QuarantineScope::Boot)
        );
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        assert_eq!(tail.matches("AER:").count(), 2);
    }

    #[test]
    fn append_on_closed_incident_is_suppressed() {
        let cfg = Config {
            max_backfill_incidents: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        let mut first = h.record(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        first.backfilled = true;
        h.send(Event::Kmsg(first));
        h.clock.advance_ms(30_000);
        let mut second = h.record(
            &format!("NVRM: Xid (PCI:{NV2_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        second.backfilled = true;
        h.send(Event::Kmsg(second));
        h.tick();

        let inc = h.only();
        assert_eq!(inc.incident_id, "a1b2c3d4-1001");
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.triggers.len(), 1);
        let text = fs::read_to_string(h.dir().join("suppressed.jsonl")).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["incident"], "a1b2c3d4-1001");
        assert_eq!(lines[0]["trigger"]["gpu_bdf"], NV2);
    }

    #[test]
    fn drain_complete_closes_backfilled_incident() {
        let mut h = H::new();
        let mut rec = h.record(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        rec.backfilled = true;
        h.send(Event::Kmsg(rec));
        assert_eq!(h.only().status, IncidentStatus::Open);
        assert!(h.only().triggers[0].backfilled);
        h.send(Event::KmsgDrainComplete);
        assert_eq!(h.only().status, IncidentStatus::Closed);
        assert!(h.engine.open_incident().is_none());
    }

    fn backfilled_xid79_then_drain(h: &mut H) -> String {
        let mut rec = h.record(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        rec.backfilled = true;
        h.send(Event::Kmsg(rec));
        h.send(Event::KmsgDrainComplete);
        h.only().incident_id
    }

    #[test]
    fn a_live_fault_long_after_a_backfilled_one_gets_a_ring_and_links_to_its_bundle() {
        let mut h = H::new();
        let old = backfilled_xid79_then_drain(&mut h);
        h.clock.advance_ms(600_000);
        h.ticks(2);
        h.xid(NV_XID, 79);
        let ids = h.ids();
        assert_eq!(ids.len(), 2, "{ids:?}");
        let new = ids.into_iter().find(|id| *id != old).unwrap();
        let live = h.incident(&new);
        assert_eq!(live.related_to.as_deref(), Some(old.as_str()));
        assert!(!live.triggers[0].backfilled);
        assert_eq!(live.windows.pre_count, 2);
        assert_eq!(
            h.ring(&new).iter().filter(|l| l["phase"] == "pre").count(),
            2
        );
        assert_eq!(h.incident(&old).followup_count, 0);
        assert!(
            !h.dir()
                .join("incidents")
                .join(&old)
                .join("followups.jsonl")
                .exists()
        );
    }

    #[test]
    fn a_live_fault_after_a_backfilled_one_whose_bundle_is_gone_has_no_link() {
        let mut h = H::new();
        let old = backfilled_xid79_then_drain(&mut h);
        fs::remove_dir_all(h.dir().join("incidents").join(&old)).unwrap();
        h.clock.advance_ms(600_000);
        h.ticks(2);
        h.xid(NV_XID, 79);
        let live = h.only();
        assert_ne!(live.incident_id, old);
        assert_eq!(live.related_to, None);
        assert!(!live.triggers[0].backfilled);
    }

    #[test]
    fn chronic_trigger_becomes_followup() {
        let mut h = H::new();
        h.tick();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        h.clock.advance_ms(20_000);
        h.xid(NV_XID, 79);
        let at = h.now();
        h.tick();
        assert_eq!(h.ids(), vec![id.clone()]);
        let inc = h.incident(&id);
        assert_eq!(inc.followup_count, 1);
        assert_eq!(inc.last_followup_at, Some(at));
        assert_eq!(inc.status, IncidentStatus::Closed);
        let followups = h.file(&id, "followups.jsonl");
        assert_eq!(followups.lines().count(), 1);
        let line: serde_json::Value =
            serde_json::from_str(followups.lines().next().unwrap()).unwrap();
        assert_eq!(line["trigger"]["gpu_bdf"], NV);
        assert!(h.engine.open_incident().is_none());
    }

    #[test]
    fn followup_lines_are_capped_but_counted() {
        let cfg = Config {
            max_followups: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        for _ in 0..3 {
            h.clock.advance_ms(20_000);
            h.xid(NV_XID, 79);
        }
        h.tick();
        let inc = h.incident(&id);
        assert_eq!(inc.followup_count, 3);
        assert_eq!(h.file(&id, "followups.jsonl").lines().count(), 1);
        assert_eq!(h.ids().len(), 1);
    }

    #[test]
    fn storm_is_one_bundle_and_lifts_incident_quarantine() {
        let mut h = H::new();
        h.ticks(2);
        for i in 0..40u32 {
            let gpu = format!("0000:{:02x}:00", 0x10 + i % 8);
            let code = if i % 2 == 0 { 45 } else { 74 };
            h.xid(&gpu, code);
            h.clock.advance_ms(200);
        }
        assert_eq!(h.ids().len(), 1);
        h.tick();
        assert_eq!(h.only().triggers.len(), 40);
        assert!(!h.quarantine.snapshot().is_empty());
        h.ticks(3);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.triggers.len(), 40);
        assert!(h.quarantine.snapshot().is_empty());
    }

    #[test]
    fn devcd_attaches_and_records_flags() {
        let mut h = H::new();
        h.send(Event::Ras(ras_reading(0, 0)));
        let mut first = dump("devcd1", 64);
        first.truncated = true;
        h.send(Event::Devcd(first));
        let inc = h.only();
        assert!(matches!(inc.triggers[0].kind, TriggerKind::Devcoredump));
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf(AMD)));
        assert!(
            inc.files
                .iter()
                .any(|f| f.name == "attachments/devcd-devcd1.bin")
        );
        assert!(
            inc.collection
                .truncated
                .contains(&"attachment:devcd1".to_string())
        );
        assert!(h.quarantine.snapshot().is_empty());

        let mut broken = dump("devcd2", 0);
        broken.error = Some("read failed".into());
        h.send(Event::Devcd(broken));
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 2);
        assert!(
            inc.collection
                .errors
                .iter()
                .any(|e| e.contains("devcd2") && e.contains("read failed"))
        );
        assert!(
            !inc.files
                .iter()
                .any(|f| f.name == "attachments/devcd-devcd2.bin")
        );
    }

    #[test]
    fn kmsg_tail_is_capped_and_written() {
        let cfg = Config {
            kmsg_tail_records: 3,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        for i in 0..5 {
            h.kmsg(&format!("noise {i}"), &[]);
        }
        h.xid(NV_XID, 79);
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("noise 3"));
        assert!(lines[2].contains("Xid"));
    }

    #[test]
    fn kmsg_tail_lines_are_cut_so_garbage_cannot_fill_memory() {
        let cfg = Config {
            kmsg_tail_records: 3,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        let long = "x".repeat(200_000);
        for _ in 0..20 {
            h.kmsg(&long, &[]);
        }
        h.xid(NV_XID, 79);
        let held: usize = h.engine.kmsg_tail.iter().map(|l| l.text.len()).sum();
        assert!(held <= 3 * KMSG_TAIL_LINE_MAX, "{held}");
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        assert!(tail.lines().all(|l| l.len() <= KMSG_TAIL_LINE_MAX));
        assert_eq!(tail.lines().count(), 3);
    }

    fn state_entries(h: &H) -> Vec<serde_json::Value> {
        let text = fs::read_to_string(h.dir().join("quarantine.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["boot_id"], BOOT);
        value["entries"].as_array().unwrap().clone()
    }

    #[test]
    fn an_until_recovery_quarantine_is_written_to_the_state_dir_until_the_reset() {
        let mut h = H::new();
        h.kmsg(TIMEOUT, &AMD_DEV);
        let entries = state_entries(&h);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["target"], format!("gpu:{AMD}"));
        assert_eq!(entries[0]["until"], "until_recovery");
        h.kmsg(RESET_DONE, &AMD_DEV);
        assert!(state_entries(&h).is_empty());
    }

    #[test]
    fn a_boot_quarantine_is_written_to_the_state_dir() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        let entries = state_entries(&h);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["target"], format!("gpu:{NV}"));
        assert_eq!(entries[0]["until"], "boot");
    }

    #[test]
    fn a_gsp_timeout_quarantines_until_the_reset_is_reported() {
        let mut h = H::new();
        h.xid(NV_XID, 119);
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::UntilRecovery)
        );
        assert_eq!(state_entries(&h)[0]["until"], "until_recovery");
        h.clock.advance_ms(1000);
        h.kmsg(
            &format!(
                "NVRM: Xid (PCI:{NV_XID}): 154, GPU recovery action changed from 0x1 (GPU Reset Required) to 0x0 (None)"
            ),
            &[],
        );
        assert!(!h.quarantine.contains(&Target::Gpu(bdf(NV))));
        assert!(state_entries(&h).is_empty());
    }

    #[test]
    fn a_failed_quarantine_write_is_retried_once_per_tick_not_once_per_record() {
        let mut h = H::new();
        let blocker = h.dir().join("quarantine.json.tmp");
        fs::create_dir(&blocker).unwrap();
        h.xid(NV_XID, 79);
        assert!(!h.dir().join("quarantine.json").exists());
        fs::remove_dir(&blocker).unwrap();
        h.kmsg("noise one", &[]);
        h.kmsg("noise two", &[]);
        assert!(
            !h.dir().join("quarantine.json").exists(),
            "retried before the next tick"
        );
        h.tick();
        assert_eq!(state_entries(&h).len(), 1);
    }

    #[test]
    fn a_tick_refreshes_the_heartbeat_file_in_the_state_dir() {
        let mut h = H::new();
        h.engine.writer.enable_heartbeat();
        h.tick();
        let path = h.dir().join(".heartbeat");
        let modified = |path: &Path| {
            fs::metadata(path)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        };
        let first = modified(&path);
        assert_eq!(first, h.now().wall_ms);
        h.tick();
        assert_eq!(modified(&path), first);
        h.clock.advance_ms(40_000);
        h.send(Event::Tick);
        assert_eq!(modified(&path), h.now().wall_ms);
    }

    #[test]
    fn a_suppressed_line_names_its_boot() {
        let cfg = Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 45);
        h.ticks(2);
        h.clock.advance_ms(20_000);
        h.xid(NV2_XID, 45);
        h.tick();
        let path = h.dir().join("suppressed.jsonl");
        let lines = json_lines(&fs::read_to_string(path).unwrap());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["boot_id"], BOOT);
    }

    #[test]
    fn an_incident_quarantine_is_not_written_to_the_state_dir() {
        let mut h = H::new();
        h.xid(NV_XID, 48);
        assert!(h.quarantine.contains(&Target::Gpu(bdf(NV))));
        let path = h.dir().join("quarantine.json");
        assert!(!path.exists() || state_entries(&h).is_empty());
    }

    fn backfilled_after(h: &mut H, message: &str, age_seconds: u64) {
        let mut rec = h.record(message, &[]);
        rec.backfilled = true;
        h.clock.advance_ms(age_seconds * 1000);
        h.send(Event::Kmsg(rec));
    }

    #[test]
    fn an_old_backfilled_boot_xid_still_quarantines_until_reboot() {
        let mut h = H::new();
        backfilled_after(
            &mut h,
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            1000,
        );
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::Boot)
        );
    }

    const RESET_REQUIRED: &str =
        "GPU recovery action changed from 0x0 (None) to 0x1 (GPU Reset Required)";

    #[test]
    fn an_old_backfilled_reset_request_starts_no_quarantine() {
        let mut h = H::new();
        backfilled_after(
            &mut h,
            &format!("NVRM: Xid (PCI:{NV_XID}): 154, {RESET_REQUIRED}"),
            1000,
        );
        assert!(h.quarantine.snapshot().is_empty());
        assert_eq!(h.only().triggers.len(), 1);
    }

    #[test]
    fn a_recent_backfilled_reset_request_quarantines_until_recovery() {
        let mut h = H::new();
        backfilled_after(
            &mut h,
            &format!("NVRM: Xid (PCI:{NV_XID}): 154, {RESET_REQUIRED}"),
            100,
        );
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf(NV))),
            Some(QuarantineScope::UntilRecovery)
        );
    }

    #[test]
    fn the_pre_trigger_tail_stays_frozen_under_a_post_open_storm() {
        let cfg = Config {
            kmsg_tail_records: 3,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        for i in 0..3 {
            h.kmsg(&format!("before {i}"), &[]);
        }
        h.xid(NV_XID, 79);
        for i in 0..40 {
            h.kmsg(&format!("storm {i}"), &[]);
        }
        h.engine.shutdown(h.now());
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 6, "{tail}");
        assert!(lines[0].contains("before 1"));
        assert!(lines[1].contains("before 2"));
        assert!(lines[2].contains("Xid"));
        assert!(lines[3].contains("storm 0"));
        assert!(lines[5].contains("storm 2"));
    }

    #[test]
    fn a_post_open_storm_sets_the_tail_truncation_flag_only_when_it_overflows() {
        let cfg = Config {
            kmsg_tail_records: 3,
            ..Config::default()
        };
        let mut quiet = H::with(cfg.clone());
        quiet.xid(NV_XID, 79);
        quiet.kmsg("after 0", &[]);
        quiet.engine.shutdown(quiet.now());
        assert!(
            !quiet
                .only()
                .collection
                .truncated
                .iter()
                .any(|t| t == "kmsg-tail-after-open")
        );

        let mut storm = H::with(cfg);
        storm.xid(NV_XID, 79);
        for i in 0..10 {
            storm.kmsg(&format!("storm {i}"), &[]);
        }
        storm.engine.shutdown(storm.now());
        assert!(
            storm
                .only()
                .collection
                .truncated
                .iter()
                .any(|t| t == "kmsg-tail-after-open")
        );
    }

    #[test]
    fn tail_and_trigger_redactions_are_counted_in_the_bundle() {
        let mut h = H::new();
        h.kmsg(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU fell off, audit path=/home/alice/x"),
            &[],
        );
        h.kmsg("audit path=/home/bob/y", &[]);
        h.engine.shutdown(h.now());
        let inc = h.only();
        let count = inc
            .collection
            .redacted
            .iter()
            .find(|r| r.rule == "home_path")
            .map_or(0, |r| r.count);
        assert_eq!(count, 3, "{:?}", inc.collection.redacted);
    }

    #[test]
    fn unparsed_kmsg_text_is_kept_in_the_tail_after_higher_seq_records() {
        let mut h = H::new();
        h.kmsg("noise before", &[]);
        h.send(Event::KmsgIssue {
            code: "parse_error".into(),
            detail: "garbage without header\n".into(),
        });
        h.kmsg("noise after", &[]);
        h.xid(NV_XID, 79);
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 4, "{tail}");
        assert_eq!(lines[1], "garbage without header");
        assert!(lines[2].contains("noise after"));
        assert!(
            inc.collection
                .warnings
                .iter()
                .any(|w| w.code == "parse_error")
        );
    }

    fn parse_error_warning(h: &H) -> Warning {
        h.engine
            .warnings()
            .iter()
            .find(|w| w.code == "parse_error")
            .cloned()
            .unwrap()
    }

    #[test]
    fn long_parse_error_detail_is_cut_to_256_bytes_but_the_tail_keeps_it_whole() {
        let mut h = H::new();
        let long = format!("{}END", "x".repeat(600));
        h.send(Event::KmsgIssue {
            code: "parse_error".into(),
            detail: long.clone(),
        });
        h.xid(NV_XID, 79);
        let warning = parse_error_warning(&h);
        assert_eq!(warning.detail.len(), 256);
        assert!(long.starts_with(&warning.detail));
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        assert!(tail.contains(&long), "{tail}");
        let stored = inc
            .collection
            .warnings
            .iter()
            .find(|w| w.code == "parse_error")
            .unwrap();
        assert_eq!(stored.detail.len(), 256);
    }

    #[test]
    fn parse_error_detail_is_cut_on_a_char_boundary() {
        let mut h = H::new();
        let long = "\u{20ac}".repeat(100);
        assert_eq!(long.len(), 300);
        h.send(Event::KmsgIssue {
            code: "parse_error".into(),
            detail: long.clone(),
        });
        let detail = parse_error_warning(&h).detail;
        assert_eq!(detail.len(), 255);
        assert!(detail.chars().all(|c| c == '\u{20ac}'));
    }

    #[test]
    fn short_parse_error_detail_is_kept_as_is() {
        let mut h = H::new();
        let exact = "y".repeat(256);
        h.send(Event::KmsgIssue {
            code: "parse_error".into(),
            detail: exact.clone(),
        });
        h.send(Event::KmsgIssue {
            code: "parse_error".into(),
            detail: "short line\n".into(),
        });
        let all = h.engine.warnings();
        let details: Vec<&str> = all
            .iter()
            .filter(|w| w.code == "parse_error")
            .map(|w| w.detail.as_str())
            .collect();
        assert_eq!(details, vec![exact.as_str(), "short line\n"]);
    }

    #[test]
    fn other_kmsg_issue_details_are_not_cut() {
        let mut h = H::new();
        let long = "z".repeat(600);
        h.send(Event::KmsgIssue {
            code: "read_error".into(),
            detail: long.clone(),
        });
        let all = h.engine.warnings();
        let kept = all.iter().find(|w| w.code == "read_error").unwrap();
        assert_eq!(kept.detail, long);
    }

    #[test]
    fn other_kmsg_issues_do_not_enter_the_tail() {
        let mut h = H::new();
        h.send(Event::KmsgIssue {
            code: "kmsg_gap".into(),
            detail: "expected 2 got 4".into(),
        });
        h.xid(NV_XID, 79);
        let inc = h.only();
        let tail = h.file(&inc.incident_id, "kmsg-tail.txt");
        assert_eq!(tail.lines().count(), 1, "{tail}");
    }

    #[test]
    fn ring_parts_are_fresh_stale_or_missing() {
        let mut h = H::new();
        h.send(Event::Nvidia(nvidia_table(&[NV])));
        h.ticks(3);
        h.xid(NV_XID, 79);
        let ring = h.ring(&h.only().incident_id);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring[0]["nvidia"]["state"], "fresh");
        assert_eq!(ring[0]["nvidia"]["age_ms"], 5000);
        assert_eq!(ring[1]["nvidia"]["state"], "fresh");
        assert_eq!(ring[1]["nvidia"]["age_ms"], 10_000);
        assert_eq!(ring[2]["nvidia"]["state"], "stale");
        assert_eq!(ring[2]["nvidia"]["age_ms"], 15_000);
        assert!(ring.iter().all(|l| l["procs"]["state"] == "missing"));
        assert!(ring.iter().all(|l| l["ras"]["state"] == "missing"));
        let seqs: Vec<u64> = ring.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![1, 2, 3]);
    }

    #[test]
    fn gpu_telemetry_lands_in_the_ring_and_a_failed_field_keeps_the_bundle() {
        use crate::scan::telemetry::GpuTelemetry;
        let mut h = H::new();
        let mut sample = GpuTelemetry {
            bdf: NV.to_string(),
            temperature_c: Some(66),
            ..GpuTelemetry::default()
        };
        sample
            .errors
            .insert("ecc".to_string(), "not supported".to_string());
        h.send(Event::Telemetry(vec![sample]));
        h.ticks(2);
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        let ring = h.ring(&id);
        let with = ring
            .iter()
            .find(|l| l.get("telemetry").is_some())
            .expect("a ring entry carries telemetry");
        assert_eq!(with["telemetry"]["state"], json!("fresh"));
        assert_eq!(with["telemetry"]["data"][0]["temperature_c"], json!(66));
        assert_eq!(
            with["telemetry"]["data"][0]["errors"]["ecc"],
            json!("not supported")
        );
    }

    #[test]
    fn pmsg_state_reports_gpu_states() {
        let mut h = H::new();
        h.send(Event::Nvidia(nvidia_table(&[NV, NV2])));
        h.ticks(2);
        let idle = h.engine.pmsg_state(h.now());
        assert_eq!(idle.open_incident, "");
        assert_eq!(
            idle.gpus,
            vec![("98:00".to_string(), 0), ("99:00".to_string(), 0)]
        );

        h.xid(NV2_XID, 8);
        h.xid(NV_XID, 79);
        let s = h.engine.pmsg_state(h.now());
        assert_eq!(s.boot8, "a1b2c3d4");
        assert_eq!(s.seq, 2);
        assert_eq!(s.unix_s, h.now().wall_ms / 1000);
        assert_eq!(
            s.gpus,
            vec![("98:00".to_string(), 1), ("99:00".to_string(), 2)]
        );
        assert_eq!(s.open_incident, "a1b2c3d4-1002");
        assert_eq!(s.warnings, 0);
    }

    #[test]
    fn shutdown_closes_and_writes_open_incident() {
        let mut h = H::new();
        h.xid(NV_XID, 74);
        assert_eq!(h.only().status, IncidentStatus::Open);
        let at = h.now();
        h.engine.shutdown(at);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.closed_at, Some(at));
        assert!(h.engine.open_incident().is_none());
        assert!(h.quarantine.snapshot().is_empty());
    }

    #[test]
    fn issues_and_source_states_reach_the_bundle() {
        let mut h = H::new();
        h.send(Event::SourceState(SourceState {
            name: "nvml".into(),
            state: "unavailable".into(),
            detail: Some("library not found".into()),
        }));
        h.send(Event::KmsgIssue {
            code: "kmsg_overrun".into(),
            detail: "lost from seq 5".into(),
        });
        h.xid(NV_XID, 79);
        let inc = h.only();
        assert_eq!(inc.collection.sources.len(), 1);
        assert_eq!(inc.collection.sources[0].name, "nvml");
        assert!(
            inc.collection
                .warnings
                .iter()
                .any(|w| w.code == "kmsg_overrun" && w.detail == "lost from seq 5")
        );
    }

    #[test]
    fn write_failure_becomes_error_not_panic() {
        let mut h = H::new();
        fs::write(
            h.dir().join("incidents").join("a1b2c3d4-1001"),
            b"in the way",
        )
        .unwrap();
        h.xid(NV_XID, 79);
        let open = h.engine.open_incident().expect("incident stays in memory");
        assert!(
            open.collection
                .errors
                .iter()
                .any(|e| e.contains("bundle write failed"))
        );
        assert!(h.has_warning("bundle_write_failed"));
        h.ticks(3);
        assert!(h.engine.open_incident().is_none());
    }

    #[test]
    fn open_incident_is_retried_every_tick_after_a_failed_write() {
        let mut h = H::with(long_open());
        h.break_store();
        h.xid(NV_XID, 79);
        assert!(h.engine.open_incident().is_some());
        let base = h.engine.bundle_writes;
        h.ticks(2);
        assert_eq!(h.engine.bundle_writes, base + 2);
        h.heal_store();
        h.tick();
        assert_eq!(h.engine.bundle_writes, base + 3);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Open);
        assert!(
            inc.collection
                .errors
                .iter()
                .any(|e| e.contains("bundle write failed"))
        );
        assert!(
            inc.collection
                .warnings
                .iter()
                .any(|w| w.code == "bundle_write_failed")
        );
        h.tick();
        assert_eq!(h.engine.bundle_writes, base + 3);
    }

    #[test]
    fn closed_incident_is_retried_until_the_write_succeeds() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        assert_eq!(h.only().status, IncidentStatus::Open);
        h.break_store();
        h.ticks(3);
        assert!(h.engine.open_incident().is_none());
        let base = h.engine.bundle_writes;
        h.ticks(2);
        assert_eq!(h.engine.bundle_writes, base + 2);
        h.heal_store();
        h.tick();
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert!(inc.closed_at.is_some());
        assert!(
            inc.collection
                .errors
                .iter()
                .any(|e| e.contains("bundle write failed"))
        );
        assert!(
            inc.collection
                .warnings
                .iter()
                .any(|w| w.code == "bundle_write_failed")
        );
        let written = h.engine.bundle_writes;
        h.ticks(2);
        assert_eq!(h.engine.bundle_writes, written);
    }

    #[test]
    fn closed_incident_that_never_reached_disk_is_written_after_recovery() {
        let mut h = H::new();
        h.break_store();
        h.xid(NV_XID, 79);
        h.ticks(4);
        assert!(h.engine.open_incident().is_none());
        h.heal_store();
        h.tick();
        let inc = h.only();
        assert_eq!(inc.incident_id, "a1b2c3d4-1001");
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert!(inc.pinned);
        assert!(inc.windows.post_count >= 1);
        assert!(!h.ring(&inc.incident_id).is_empty());
    }

    #[test]
    fn at_most_eight_closed_incidents_wait_and_the_oldest_is_dropped() {
        let mut h = H::new();
        h.break_store();
        let (_, log) = crate::testlog::capture(|| {
            for i in 0..9u32 {
                let gpu = format!("0000:{:02x}:00", 0x10 + i);
                h.xid(&gpu, 79);
                h.ticks(2);
            }
        });
        let dropped: Vec<&str> = lines_at(&log, "ERROR")
            .into_iter()
            .filter(|l| l.contains("dropped"))
            .collect();
        assert_eq!(dropped.len(), 1, "{log}");
        assert!(dropped[0].contains("a1b2c3d4-1001"), "{log}");
        assert!(h.has_warning("closed_incident_dropped"));
        h.heal_store();
        h.tick();
        let expected: Vec<String> = (1002..=1009).map(|n| format!("a1b2c3d4-{n}")).collect();
        assert_eq!(h.ids(), expected);
        for id in &expected {
            assert_eq!(h.incident(id).status, IncidentStatus::Closed, "{id}");
        }
    }

    #[test]
    fn write_failure_logs_once_per_incident_and_once_on_recovery() {
        let mut h = H::new();
        h.break_store();
        let (_, log) = crate::testlog::capture(|| {
            h.xid(NV_XID, 79);
            h.ticks(12);
            h.xid(NV2_XID, 79);
            h.ticks(12);
        });
        let errors = lines_at(&log, "ERROR");
        assert_eq!(errors.len(), 2, "{log}");
        assert!(errors[0].contains("a1b2c3d4-1001"), "{log}");
        assert!(errors[0].contains("incidents/a1b2c3d4-1001"), "{log}");
        assert!(errors[0].contains("os error"), "{log}");
        assert!(errors[1].contains("a1b2c3d4-1002"), "{log}");
        assert!(lines_at(&log, "INFO").is_empty(), "{log}");
        let (_, log) = crate::testlog::capture(|| {
            h.heal_store();
            h.ticks(3);
        });
        let infos = lines_at(&log, "INFO");
        assert_eq!(infos.len(), 2, "{log}");
        assert!(infos.iter().all(|l| l.contains("written")), "{log}");
        assert!(lines_at(&log, "ERROR").is_empty(), "{log}");
    }

    #[test]
    fn a_second_failure_after_recovery_logs_again() {
        let mut h = H::with(long_open());
        let (_, log) = crate::testlog::capture(|| {
            h.xid(NV_XID, 79);
            h.break_store();
            h.xid(NV2_XID, 45);
            h.ticks(3);
            h.heal_store();
            h.tick();
            h.break_store();
            h.xid("0000:97:00", 45);
            h.ticks(3);
        });
        assert_eq!(lines_at(&log, "ERROR").len(), 2, "{log}");
        assert_eq!(lines_at(&log, "INFO").len(), 1, "{log}");
    }

    #[test]
    fn retried_incidents_keep_the_pin_and_rotation_applies_after_the_write() {
        let cfg = Config {
            max_incidents: 2,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.break_store();
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid("0000:97:00", 79);
        h.ticks(2);
        h.heal_store();
        h.tick();
        assert_eq!(h.ids(), vec!["a1b2c3d4-1001", "a1b2c3d4-1003"]);
        let pinned = h.incident("a1b2c3d4-1001");
        assert!(pinned.pinned);
        assert_eq!(pinned.status, IncidentStatus::Closed);
        assert!(!h.incident("a1b2c3d4-1003").pinned);
    }

    #[test]
    fn followups_to_a_waiting_closed_incident_reach_its_final_write() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        let id = h.only().incident_id;
        h.jam_ring(&id);
        h.ticks(2);
        assert!(h.engine.open_incident().is_none());
        assert_eq!(h.only().status, IncidentStatus::Open);
        h.xid(NV_XID, 79);
        h.tick();
        h.unjam_ring(&id);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.followup_count, 1);
        assert!(inc.last_followup_at.is_some());
    }

    #[test]
    fn shutdown_gives_waiting_closed_incidents_a_last_try() {
        let mut h = H::new();
        h.break_store();
        h.xid(NV_XID, 79);
        h.ticks(3);
        assert!(h.engine.open_incident().is_none());
        h.heal_store();
        let at = h.now();
        h.engine.shutdown(at);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
    }

    #[test]
    fn shutdown_logs_every_incident_that_stays_unwritten() {
        let mut h = H::new();
        h.break_store();
        h.xid(NV_XID, 79);
        h.ticks(3);
        h.xid(NV2_XID, 79);
        let at = h.now();
        let (_, log) = crate::testlog::capture(|| h.engine.shutdown(at));
        let lost: Vec<&str> = lines_at(&log, "ERROR")
            .into_iter()
            .filter(|l| l.contains("lost at shutdown"))
            .collect();
        assert_eq!(lost.len(), 2, "{log}");
        assert!(lost[0].contains("a1b2c3d4-1001"), "{log}");
        assert!(lost[1].contains("a1b2c3d4-1002"), "{log}");
    }

    #[test]
    fn trigger_without_bdf_quarantines_every_known_gpu_of_that_vendor() {
        let mut h = H::new();
        h.send(Event::Nvidia(nvidia_table(&[NV, NV2])));
        h.send(Event::Ras(ras_reading(0, 0)));
        h.kmsg("NVRM: Xid (PCI::): 79, GPU has fallen off the bus.", &[]);
        let inc = h.only();
        assert_eq!(inc.triggers[0].gpu_bdf, None);
        for gpu in [NV, NV2] {
            assert_eq!(
                h.quarantine.scope_of(&Target::Gpu(bdf(gpu))),
                Some(QuarantineScope::Boot),
                "{gpu}"
            );
        }
        assert!(!h.quarantine.contains(&Target::Gpu(bdf(AMD))));
    }

    #[test]
    fn gpus_in_the_environment_are_known() {
        let mut h = H::with_env(json!({"gpus": [{"bdf": "0000:01:00.0", "minor": 0}]}));
        h.kmsg(AER, &AER_DEV);
        let inc = h.only();
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:01:00.0")));
    }

    #[test]
    fn rotation_runs_after_close() {
        let cfg = Config {
            max_incidents: 2,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        for gpu in [NV_XID, NV2_XID, "0000:97:00"] {
            h.xid(gpu, 79);
            h.ticks(2);
            h.clock.advance_ms(120_000);
        }
        let ids = h.ids();
        assert_eq!(ids, vec!["a1b2c3d4-1001", "a1b2c3d4-1003"]);
        assert!(h.incident("a1b2c3d4-1001").pinned);
    }

    #[test]
    fn ring_cmdlines_are_redacted_in_the_bundle() {
        let mut h = H::new();
        let mut secret = proc_holding(1234, NV);
        secret.cmdline = Some(vec![
            "/home/alice/venv/bin/python".into(),
            "train.py".into(),
            "--token".into(),
            "hunter2".into(),
        ]);
        h.send(Event::Proc(snapshot_of(vec![secret])));
        h.ticks(2);
        h.xid(NV_XID, 79);
        h.ticks(2);
        let inc = h.only();
        let ring = h.file(&inc.incident_id, "ring.jsonl");
        assert!(!ring.contains("hunter2"));
        assert!(!ring.contains("train.py"));
        assert!(!ring.contains("alice"));
        assert!(ring.contains("/home/<redacted>/venv/bin/python"));
        assert!(inc.collection.redacted.iter().any(|r| r.count >= 2));
        assert!(!inc.attribution.candidates.is_empty());
        for candidate in &inc.attribution.candidates {
            assert_eq!(candidate.cmdline, vec!["/home/<redacted>/venv/bin/python"]);
        }
    }

    fn json_lines(text: &str) -> Vec<serde_json::Value> {
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn appends_between_ticks_write_once() {
        let mut h = H::new();
        h.ticks(2);
        h.xid(NV_XID, 79);
        assert_eq!(h.engine.bundle_writes, 1);
        h.tick();
        assert_eq!(h.engine.bundle_writes, 1);
        for i in 0..50u32 {
            let gpu = format!("0000:{:02x}:00", 0x10 + i % 8);
            h.xid(&gpu, if i % 2 == 0 { 45 } else { 74 });
        }
        assert_eq!(h.engine.bundle_writes, 1);
        assert_eq!(h.only().triggers.len(), 1);
        h.tick();
        assert_eq!(h.engine.bundle_writes, 2);
        assert_eq!(h.only().triggers.len(), 51);
        assert_eq!(h.engine.open_incident().unwrap().triggers.len(), 51);
    }

    #[test]
    fn merge_and_stall_wait_for_the_tick() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        assert_eq!(h.engine.bundle_writes, 1);
        h.clock.advance_ms(1000);
        h.nvml_xid(NV, 79);
        let since = h.now();
        h.send(Event::Stall(StallRecord {
            actor: "proc-scan".into(),
            target: None,
            since,
            replaced: true,
        }));
        assert_eq!(h.engine.bundle_writes, 1);
        assert_eq!(h.only().triggers[0].source, vec!["kmsg"]);
        h.tick();
        assert_eq!(h.engine.bundle_writes, 2);
        let inc = h.only();
        assert_eq!(inc.triggers[0].source, vec!["kmsg", "nvml"]);
        assert!(
            inc.collection
                .warnings
                .iter()
                .any(|w| w.code == "snapshot_worker_stalled")
        );
    }

    #[test]
    fn enrichment_waits_for_the_tick() {
        let mut h = amd_with_process();
        h.kmsg(TIMEOUT, &AMD_DEV);
        let base = h.engine.bundle_writes;
        h.kmsg(PROC_PID, &[]);
        assert_eq!(h.engine.bundle_writes, base);
        assert_eq!(h.only().triggers.len(), 1);
        h.tick();
        assert_eq!(h.engine.bundle_writes, base + 1);
        assert_eq!(h.only().triggers.len(), 2);
    }

    #[test]
    fn shutdown_flushes_pending_appends() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.xid(NV2_XID, 45);
        assert_eq!(h.only().triggers.len(), 1);
        h.engine.shutdown(h.now());
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.triggers.len(), 2);
    }

    #[test]
    fn unchanged_attachment_keeps_its_file_across_writes() {
        use std::os::unix::fs::MetadataExt;
        let mut h = H::new();
        h.send(Event::Ras(ras_reading(0, 0)));
        h.send(Event::Devcd(dump("devcd1", 64)));
        let id = h.only().incident_id;
        let path = h
            .dir()
            .join("incidents")
            .join(&id)
            .join("attachments")
            .join("devcd-devcd1.bin");
        let first = fs::metadata(&path).unwrap().ino();
        h.xid(NV_XID, 45);
        h.tick();
        assert_eq!(h.only().triggers.len(), 2);
        assert_eq!(fs::metadata(&path).unwrap().ino(), first);
    }

    #[test]
    fn merge_partner_that_was_a_followup_is_recorded() {
        let mut h = H::new();
        h.tick();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        h.clock.advance_ms(20_000);
        h.xid(NV_XID, 79);
        h.clock.advance_ms(1000);
        h.nvml_xid(NV, 79);
        h.tick();
        assert_eq!(h.ids(), vec![id.clone()]);
        assert_eq!(h.incident(&id).followup_count, 2);
        let lines = json_lines(&h.file(&id, "followups.jsonl"));
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["trigger"]["source"], json!(["kmsg"]));
        assert_eq!(lines[1]["trigger"]["source"], json!(["nvml"]));
    }

    #[test]
    fn merge_partner_in_a_closed_incident_is_recorded_as_followup() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.ticks(2);
        assert_eq!(h.only().status, IncidentStatus::Closed);
        h.nvml_xid(NV, 79);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.followup_count, 1);
        let lines = json_lines(&h.file(&inc.incident_id, "followups.jsonl"));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["trigger"]["source"], json!(["nvml"]));
    }

    #[test]
    fn merge_partner_that_was_suppressed_is_recorded() {
        let cfg = Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 45);
        h.ticks(2);
        h.clock.advance_ms(20_000);
        h.xid(NV2_XID, 45);
        h.clock.advance_ms(1000);
        h.nvml_xid(NV2, 45);
        h.tick();
        assert_eq!(h.ids().len(), 1);
        let lines = json_lines(&fs::read_to_string(h.dir().join("suppressed.jsonl")).unwrap());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["count"], json!(2));
        assert_eq!(lines[0]["class"], json!("application"));
        assert_eq!(lines[0]["trigger"]["source"], json!(["kmsg"]));
        assert_eq!(lines[0]["trigger"]["gpu_bdf"], NV2);
    }

    #[test]
    fn closed_bundle_does_not_list_the_next_triggers_quarantine() {
        let mut h = H::new();
        h.xid(NV_XID, 45);
        h.clock.advance_ms(30_000);
        h.xid(NV2_XID, 79);
        let old = h.incident("a1b2c3d4-1001");
        assert_eq!(old.status, IncidentStatus::Closed);
        assert!(old.quarantine.is_empty(), "{:?}", old.quarantine);
        let new = h.incident("a1b2c3d4-1002");
        assert_eq!(new.status, IncidentStatus::Open);
        let rec = new
            .quarantine
            .iter()
            .find(|q| q.target == format!("gpu:{NV2}"))
            .expect("new bundle lists its own quarantine");
        assert_eq!(rec.until, "boot");
    }

    #[test]
    fn an_application_bundle_does_not_list_the_hardware_quarantine_of_another_gpu() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.clock.advance_ms(30_000);
        h.xid(NV2_XID, 31);
        h.tick();
        let ids = h.ids();
        assert_eq!(ids.len(), 2, "{ids:?}");
        let hardware = h.incident(&ids[0]);
        assert_eq!(hardware.quarantine.len(), 1);
        assert_eq!(hardware.quarantine[0].target, format!("gpu:{NV}"));
        let application = h.incident(&ids[1]);
        assert!(
            application.quarantine.is_empty(),
            "{:?}",
            application.quarantine
        );
    }

    #[test]
    fn an_application_bundle_on_a_quarantined_gpu_does_not_list_its_hardware_quarantine() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.clock.advance_ms(30_000);
        h.xid(NV_XID, 31);
        h.tick();
        let ids = h.ids();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(h.incident(&ids[1]).quarantine.is_empty());
    }

    #[test]
    fn backfilled_incident_gets_no_post_entries() {
        let mut h = H::new();
        h.ticks(2);
        let mut rec = h.record(
            &format!("NVRM: Xid (PCI:{NV_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        rec.backfilled = true;
        h.send(Event::Kmsg(rec));
        h.ticks(3);
        h.send(Event::KmsgDrainComplete);
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.windows.pre_count, 2);
        assert_eq!(inc.windows.post_count, 0);
        assert!(h.ring(&inc.incident_id).iter().all(|l| l["phase"] == "pre"));
    }

    #[test]
    fn a_live_fault_during_the_drain_keeps_its_post_ring() {
        let mut h = H::new();
        h.ticks(2);
        let mut old = h.record(
            &format!("NVRM: Xid (PCI:{NV2_XID}): 79, GPU has fallen off the bus."),
            &[],
        );
        old.backfilled = true;
        h.tick();
        h.nvml_xid(NV, 79);
        h.send(Event::Kmsg(old));
        assert!(h.engine.open_incident().is_some());
        h.ticks(2);
        h.send(Event::KmsgDrainComplete);
        let live: Vec<Incident> = h
            .ids()
            .iter()
            .map(|id| h.incident(id))
            .filter(|i| !i.triggers[0].backfilled)
            .collect();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].status, IncidentStatus::Closed);
        assert!(live[0].windows.post_count >= 1, "{:?}", live[0].windows);
    }

    const XID48: u32 = 48;

    fn startup_xid(h: &mut H, gpu: &str, code: u32, age_seconds: u64) -> KmsgRecord {
        let mut rec = h.record(
            &format!("NVRM: Xid (PCI:{gpu}): {code}, GPU has fallen off the bus."),
            &[],
        );
        rec.backfilled = true;
        rec.ts_usec -= age_seconds * US;
        rec
    }

    fn send_startup_xid(h: &mut H, gpu: &str, code: u32, age_seconds: u64) {
        let rec = startup_xid(h, gpu, code, age_seconds);
        h.send(Event::Kmsg(rec));
    }

    fn other_than(h: &H, live: &str) -> Vec<Incident> {
        h.ids()
            .iter()
            .filter(|id| *id != live)
            .map(|id| h.incident(id))
            .collect()
    }

    fn gpus_of(inc: &Incident) -> Vec<String> {
        inc.triggers
            .iter()
            .filter_map(|t| t.gpu_bdf.as_ref().map(|b| b.as_str().to_string()))
            .collect()
    }

    fn suppressed_lines(h: &H) -> Vec<serde_json::Value> {
        fs::read_to_string(h.dir().join("suppressed.jsonl"))
            .map(|text| json_lines(&text))
            .unwrap_or_default()
    }

    #[test]
    fn a_startup_fault_behind_a_live_one_gets_a_bundle() {
        let mut h = H::new();
        h.ticks(2);
        h.nvml_xid(NV, 79);
        let live = h.only().incident_id;
        h.engine.take_events();
        send_startup_xid(&mut h, NV2_XID, 79, 60);
        h.send(Event::KmsgDrainComplete);

        let behind = other_than(&h, &live);
        assert_eq!(behind.len(), 1, "{:?}", h.ids());
        let behind = &behind[0];
        assert_eq!(behind.status, IncidentStatus::Closed);
        assert!(behind.triggers[0].backfilled);
        assert_eq!(gpus_of(behind), vec![NV2.to_string()]);
        assert_eq!(behind.quarantine.len(), 1);
        assert_eq!(behind.quarantine[0].target, format!("gpu:{NV2}"));

        let events = h.engine.take_events();
        assert_eq!(
            kinds_of(&events),
            vec![EventKind::Opened, EventKind::Closed]
        );
        assert!(events.iter().all(|e| e.incident_id == behind.incident_id));

        assert_eq!(h.engine.open_incident().unwrap().incident_id, live);
        h.ticks(3);
        let live = h.incident(&live);
        assert_eq!(live.status, IncidentStatus::Closed);
        assert_eq!(gpus_of(&live), vec![NV.to_string()]);
        assert_eq!(live.quarantine.len(), 1);
        assert_eq!(live.quarantine[0].target, format!("gpu:{NV}"));
        assert!(live.windows.post_count >= 1, "{:?}", live.windows);
        assert!(suppressed_lines(&h).is_empty());
    }

    #[test]
    fn the_records_of_one_startup_fault_behind_a_live_one_share_a_bundle() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        let live = h.only().incident_id;
        send_startup_xid(&mut h, NV2_XID, 79, 60);
        send_startup_xid(&mut h, NV2_XID, XID48, 59);
        h.send(Event::KmsgDrainComplete);
        let behind = other_than(&h, &live);
        assert_eq!(behind.len(), 1, "{:?}", h.ids());
        assert_eq!(behind[0].triggers.len(), 2);
        assert_eq!(h.incident(&live).triggers.len(), 1);
    }

    #[test]
    fn an_incident_scope_of_a_startup_fault_behind_a_live_one_holds_nothing() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        send_startup_xid(&mut h, NV2_XID, XID48, 30);
        assert_eq!(h.ids().len(), 2);
        assert!(!h.quarantine.contains(&Target::Gpu(bdf(NV2))));
    }

    #[test]
    fn the_kernel_lines_of_the_live_fault_join_its_incident() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        send_startup_xid(&mut h, NV_XID, 79, 0);
        send_startup_xid(&mut h, NV_XID, 79, 0);
        send_startup_xid(&mut h, NV_XID, XID48, 0);
        h.send(Event::KmsgDrainComplete);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers[0].source, vec!["kmsg", "nvml"]);
        assert!(!inc.triggers[0].backfilled);
        assert_eq!(inc.triggers.len(), 3);
        assert_eq!(inc.status, IncidentStatus::Open);
        assert!(suppressed_lines(&h).is_empty());
        assert!(h.engine.counters().suppressed.is_empty());
        assert_eq!(kinds_of(&h.engine.take_events()), vec![EventKind::Opened]);
    }

    #[test]
    fn an_older_fault_on_the_gpu_of_the_live_one_gets_its_own_bundle() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        let live = h.only().incident_id;
        send_startup_xid(&mut h, NV_XID, 79, 60);
        h.send(Event::KmsgDrainComplete);
        let behind = other_than(&h, &live);
        assert_eq!(behind.len(), 1, "{:?}", h.ids());
        assert!(behind[0].triggers[0].backfilled);
        assert_eq!(h.incident(&live).triggers.len(), 1);
    }

    #[test]
    fn the_kernel_line_of_a_leftover_devcoredump_joins_its_incident() {
        let mut h = H::new();
        let mut leftover = dump("devcd1", 16);
        leftover.gpu_class = true;
        h.send(Event::Devcd(leftover));
        let mut rec = h.record(TIMEOUT, &AMD_DEV);
        rec.backfilled = true;
        rec.ts_usec -= 60 * US;
        h.send(Event::Kmsg(rec));
        h.send(Event::KmsgDrainComplete);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 2);
        assert!(suppressed_lines(&h).is_empty());
    }

    #[test]
    fn startup_faults_behind_a_live_one_count_in_the_backfill_cap() {
        let mut h = H::with(Config {
            max_backfill_incidents: 1,
            ..Config::default()
        });
        h.nvml_xid(NV, 79);
        let live = h.only().incident_id;
        send_startup_xid(&mut h, NV2_XID, 79, 90);
        send_startup_xid(&mut h, NV2_XID, XID48, 40);
        h.send(Event::KmsgDrainComplete);
        h.tick();
        let behind = other_than(&h, &live);
        assert_eq!(behind.len(), 1, "{:?}", h.ids());
        assert_eq!(behind[0].triggers.len(), 1);
        let lines = suppressed_lines(&h);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["incident"], behind[0].incident_id.as_str());
        assert_eq!(h.engine.open_incident().unwrap().incident_id, live);
    }

    #[test]
    fn a_startup_fault_behind_a_live_one_uses_the_hourly_budget() {
        let mut h = H::with(Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        });
        h.nvml_xid(NV, 31);
        send_startup_xid(&mut h, NV2_XID, 31, 60);
        h.send(Event::KmsgDrainComplete);
        h.tick();
        assert_eq!(h.ids().len(), 1);
        assert_eq!(suppressed_lines(&h).len(), 1);
    }

    #[test]
    fn shutdown_closes_the_incident_behind_the_live_one() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        send_startup_xid(&mut h, NV2_XID, 79, 60);
        let at = h.now();
        h.engine.shutdown(at);
        let ids = h.ids();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(
            ids.iter()
                .all(|id| h.incident(id).status == IncidentStatus::Closed)
        );
    }

    #[test]
    fn the_kernel_lines_of_the_live_fault_beat_an_older_bundle_of_the_same_kind() {
        let mut h = H::new();
        h.clock.advance_ms(1_000_000);
        let mut leftover = dump("devcd1", 16);
        leftover.gpu_class = true;
        h.send(Event::Devcd(leftover));
        let live = h.only().incident_id;
        let lines = [
            (1000, TIMEOUT, &AMD_DEV[..]),
            (100, TIMEOUT, &AMD_DEV[..]),
            (100, PROC_PID, &[][..]),
        ];
        for (age_seconds, message, props) in lines {
            let mut rec = h.record(message, props);
            rec.backfilled = true;
            rec.ts_usec -= age_seconds * US;
            h.send(Event::Kmsg(rec));
        }
        h.send(Event::KmsgDrainComplete);
        h.tick();

        let inc = h.incident(&live);
        assert_eq!(inc.triggers.len(), 3, "{:?}", inc.triggers);
        assert!(inc.triggers.iter().any(|t| matches!(
            t.kind,
            TriggerKind::AmdProcessInfo {
                pid: Some(1234),
                ..
            }
        )));
        let behind = other_than(&h, &live);
        assert_eq!(behind.len(), 1, "{:?}", h.ids());
        assert_eq!(behind[0].triggers.len(), 1);
    }

    #[test]
    fn the_bundle_behind_keeps_its_warnings_when_the_live_one_closes_first() {
        let gap = |w: &Warning| w.code == "kmsg_gap";
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        let live = h.only().incident_id;
        h.send(Event::KmsgIssue {
            code: "kmsg_gap".into(),
            detail: "gap".into(),
        });
        send_startup_xid(&mut h, NV2_XID, 79, 60);
        h.ticks(3);
        assert_eq!(h.incident(&live).status, IncidentStatus::Closed);
        h.send(Event::KmsgDrainComplete);
        let behind = other_than(&h, &live);
        assert!(behind[0].collection.warnings.iter().any(gap));

        h.nvml_xid(NV, 31);
        let next = h.engine.open_incident().unwrap().incident_id.clone();
        assert!(!h.incident(&next).collection.warnings.iter().any(gap));
    }

    #[test]
    fn post_entries_are_bounded() {
        let cfg = Config {
            ring_seconds: 10,
            quiet_seconds: 100,
            max_incident_seconds: 100,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.tick();
        h.xid(NV_XID, 79);
        h.ticks(6);
        h.engine.shutdown(h.now());
        let inc = h.only();
        assert_eq!(inc.windows.pre_count, 1);
        assert_eq!(inc.windows.post_count, 2);
        let ring = h.ring(&inc.incident_id);
        assert_eq!(ring.iter().filter(|l| l["phase"] == "post").count(), 2);
    }

    #[test]
    fn panic_while_writing_keeps_the_open_incident() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.xid(NV2_XID, 45);
        h.engine.fail_next_persist = true;
        h.tick();
        assert!(h.has_warning("engine_panic"));
        let open = h
            .engine
            .open_incident()
            .expect("incident survives the panic");
        assert_eq!(open.triggers.len(), 2);
        h.engine.shutdown(h.now());
        let inc = h.only();
        assert_eq!(inc.status, IncidentStatus::Closed);
        assert_eq!(inc.triggers.len(), 2);
    }

    #[test]
    fn panic_while_closing_still_lifts_the_incident_quarantine() {
        let mut h = H::new();
        h.xid(NV_XID, 74);
        assert!(!h.quarantine.snapshot().is_empty());
        h.engine.fail_next_persist = true;
        h.ticks(2);
        assert!(h.has_warning("engine_panic"));
        assert!(h.engine.open_incident().is_none());
        assert!(h.quarantine.snapshot().is_empty());
    }

    #[test]
    fn rotation_failures_become_warnings() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let cfg = Config {
            max_incidents: 2,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid("0000:97:00", 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        let blocker = h.dir().join("incidents/a1b2c3d4-1002.removing/inner");
        fs::create_dir_all(&blocker).unwrap();
        fs::write(blocker.join("file"), "x").unwrap();
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o555)).unwrap();
        h.xid(NV2_XID, 79);
        h.ticks(2);
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o755)).unwrap();
        let all = h.engine.warnings();
        let warning = all
            .iter()
            .find(|w| w.code == "rotate_failed")
            .expect("rotation failure is reported");
        assert!(warning.detail.contains("a1b2c3d4-1002"));
    }

    fn warning_details(inc: &Incident) -> Vec<String> {
        inc.collection
            .warnings
            .iter()
            .map(|w| w.detail.clone())
            .collect()
    }

    #[test]
    fn chronic_followup_to_a_removed_bundle_opens_a_new_incident() {
        let mut h = H::new();
        h.tick();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        fs::remove_dir_all(h.dir().join("incidents").join(&id)).unwrap();
        h.clock.advance_ms(20_000);
        h.xid(NV_XID, 79);
        h.tick();
        let ids = h.ids();
        assert_eq!(ids.len(), 1, "{ids:?}");
        assert_ne!(ids[0], id);
        assert!(!h.has_warning("followup_write_failed"));
        h.clock.advance_ms(20_000);
        h.xid(NV_XID, 79);
        h.tick();
        assert_eq!(h.ids(), ids);
    }

    #[test]
    fn triggers_past_the_cap_become_followups_of_the_open_incident() {
        let mut h = H::new();
        for i in 0..1100u32 {
            let gpu = format!("0000:{:02x}:00", 0x10 + i % 8);
            h.xid(&gpu, 45);
        }
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1000);
        assert_eq!(inc.collection.triggers_dropped, 100);
        assert_eq!(inc.followup_count, 100);
        let lines = h.file(&inc.incident_id, "followups.jsonl");
        assert_eq!(lines.lines().count(), 100);
        h.ticks(3);
        let closed = h.only();
        assert_eq!(closed.status, IncidentStatus::Closed);
        assert_eq!(closed.triggers.len(), 1000);
        assert_eq!(closed.followup_count, 100);
    }

    #[test]
    fn chronic_followups_are_written_once_per_tick() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        for _ in 0..5 {
            h.clock.advance_ms(1000);
            h.xid(NV_XID, 79);
        }
        let at = h.now();
        let path = h.dir().join("incidents").join(&id).join("followups.jsonl");
        assert!(!path.exists());
        assert_eq!(h.incident(&id).followup_count, 0);
        h.tick();
        let inc = h.incident(&id);
        assert_eq!(inc.followup_count, 5);
        assert_eq!(inc.last_followup_at, Some(at));
        assert_eq!(h.file(&id, "followups.jsonl").lines().count(), 5);
    }

    #[test]
    fn suppressed_triggers_are_written_once_per_tick() {
        let cfg = Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 45);
        h.ticks(2);
        h.clock.advance_ms(20_000);
        h.xid(NV2_XID, 45);
        h.xid("0000:97:00", 45);
        let path = h.dir().join("suppressed.jsonl");
        assert!(!path.exists());
        h.tick();
        let text = fs::read_to_string(path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("\"class\":\"application\""), "{text}");
    }

    #[test]
    fn a_hardware_trigger_opens_an_incident_after_the_application_budget_is_spent() {
        let cfg = Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 45);
        h.ticks(2);
        h.clock.advance_ms(20_000);
        h.xid(NV2_XID, 79);
        h.ticks(2);
        assert_eq!(h.ids().len(), 2);
        assert!(!h.dir().join("suppressed.jsonl").exists());
        assert_eq!(h.engine.counters().suppressed.len(), 0);
    }

    #[test]
    fn a_repeated_hardware_storm_never_hits_the_cap() {
        let cfg = Config {
            max_new_incidents_per_hour: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        for i in 0..4 {
            h.xid(NV_XID, 79);
            h.ticks(2);
            h.clock.advance_ms(40_000);
            h.xid(NV2_XID, 79);
            h.ticks(2);
            h.clock.advance_ms(40_000 + i);
        }
        assert!(!h.dir().join("suppressed.jsonl").exists());
        assert!(!h.ids().is_empty());
    }

    #[test]
    fn a_kernel_clock_that_runs_far_ahead_of_the_monotonic_clock_does_not_split_a_storm() {
        let mut h = H::new();
        let skew_us = 3_600_000_000u64;
        for _ in 0..30 {
            h.seq += 1;
            let raw = format!(
                "4,{},{},-;NVRM: Xid (PCI:{NV_XID}): 45, drifted",
                h.seq,
                h.clock.now().mono_us + skew_us
            );
            let rec = parse_record(&raw).unwrap();
            h.send(Event::Kmsg(rec));
            h.clock.advance_ms(1000);
        }
        h.ticks(2);
        assert_eq!(h.ids().len(), 1);
        assert!(!h.dir().join("suppressed.jsonl").exists());
    }

    #[test]
    fn a_kernel_clock_that_runs_behind_the_monotonic_clock_does_not_reopen_incidents() {
        let mut h = H::new();
        h.clock.advance_ms(2_000_000);
        for _ in 0..30 {
            h.seq += 1;
            let raw = format!(
                "4,{},{},-;NVRM: Xid (PCI:{NV_XID}): 45, drifted",
                h.seq,
                h.clock.now().mono_us.saturating_sub(1_500_000_000)
            );
            let rec = parse_record(&raw).unwrap();
            h.send(Event::Kmsg(rec));
            h.clock.advance_ms(1000);
        }
        h.ticks(2);
        assert_eq!(h.ids().len(), 1);
    }

    #[test]
    fn shutdown_flushes_pending_followups() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        h.clock.advance_ms(1000);
        h.xid(NV_XID, 79);
        h.engine.shutdown(h.now());
        assert_eq!(h.incident(&id).followup_count, 1);
        assert_eq!(h.file(&id, "followups.jsonl").lines().count(), 1);
    }

    #[test]
    fn replaced_stall_after_many_warnings_reaches_the_bundle() {
        let mut h = H::new();
        for i in 0..1500 {
            h.send(Event::KmsgIssue {
                code: "kmsg_gap".into(),
                detail: format!("gap {i}"),
            });
        }
        let since = h.now();
        h.send(Event::Stall(StallRecord {
            actor: "proc-scan".into(),
            target: None,
            since,
            replaced: true,
        }));
        h.xid(NV_XID, 79);
        let inc = h.only();
        let codes: Vec<&str> = inc
            .collection
            .warnings
            .iter()
            .map(|w| w.code.as_str())
            .collect();
        assert!(codes.contains(&"snapshot_worker_stalled"));
        assert!(codes.contains(&"warnings_truncated"));
        assert!(codes.len() <= 1002, "{}", codes.len());
        let details = warning_details(&inc);
        assert!(details.contains(&"gap 1499".to_string()));
        assert!(!details.contains(&"gap 0".to_string()));
    }

    #[test]
    fn bundle_has_only_warnings_since_the_previous_close() {
        let mut h = H::new();
        h.send(Event::KmsgIssue {
            code: "kmsg_gap".into(),
            detail: "before first".into(),
        });
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.send(Event::KmsgIssue {
            code: "kmsg_gap".into(),
            detail: "after first".into(),
        });
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        let first = warning_details(&h.incident("a1b2c3d4-1001"));
        let second = warning_details(&h.incident("a1b2c3d4-1002"));
        assert!(first.contains(&"before first".to_string()), "{first:?}");
        assert!(!first.contains(&"after first".to_string()), "{first:?}");
        assert!(second.contains(&"after first".to_string()), "{second:?}");
        assert!(!second.contains(&"before first".to_string()), "{second:?}");
    }

    #[test]
    fn devcoredump_from_a_device_that_is_not_a_known_gpu_is_ignored() {
        let mut h = H::new();
        let mut wifi = dump("devcd1", 64);
        wifi.failing_bdf = Some(bdf("0000:02:00.0"));
        h.send(Event::Devcd(wifi));
        let mut orphan = dump("devcd2", 64);
        orphan.failing_bdf = None;
        h.send(Event::Devcd(orphan));
        h.tick();
        assert!(!h.has_warning("devcoredump_ignored"));
        h.tick();
        assert!(h.ids().is_empty());
        assert!(h.engine.open_incident().is_none());
        let all = h.engine.warnings();
        let ignored: Vec<&Warning> = all
            .iter()
            .filter(|w| w.code == "devcoredump_ignored")
            .collect();
        assert_eq!(ignored.len(), 2);
        assert!(ignored[0].detail.contains("devcd1"));
        assert!(ignored[0].detail.contains("0000:02:00.0"));
        assert!(h.engine.pmsg_state(h.now()).gpus.is_empty());
        h.xid(NV_XID, 79);
        assert!(h.only().pinned);
    }

    #[test]
    fn fatal_aer_naming_no_known_gpu_is_recorded() {
        let mut h = H::new();
        h.send(Event::Nvidia(nvidia_table(&[NV])));
        h.kmsg(AER, &AER_DEV);
        assert!(h.ids().is_empty());
        let all = h.engine.warnings();
        let w = all
            .iter()
            .find(|w| w.code == "pcie_aer_unmapped")
            .expect("unmapped AER is recorded");
        assert!(w.detail.contains("0000:00:01.1"), "{}", w.detail);
    }

    #[test]
    fn pins_filling_the_budget_do_not_delete_the_new_incident() {
        let cfg = Config {
            max_incidents: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        h.ticks(2);
        assert_eq!(h.ids(), vec!["a1b2c3d4-1001", "a1b2c3d4-1002"]);
        assert!(h.has_warning("pinned_over_budget"));
    }

    #[test]
    fn devcoredump_waits_for_the_snapshot_that_names_its_gpu() {
        let mut h = H::new();
        h.send(Event::Devcd(dump("devcd1", 64)));
        assert!(h.ids().is_empty());
        let mut holder = proc_holding(1234, AMD);
        holder.handles[0].class = DevClass::Drm;
        h.send(Event::Proc(snapshot_of(vec![holder])));
        let inc = h.only();
        assert!(matches!(inc.triggers[0].kind, TriggerKind::Devcoredump));
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf(AMD)));
        assert!(
            inc.files
                .iter()
                .any(|f| f.name == "attachments/devcd-devcd1.bin")
        );
        assert!(!h.has_warning("devcoredump_ignored"));
    }

    const SURPRISE_DOWN: &str = "pcieport 0000:02:08.0: AER: Uncorrectable (Fatal) error message received from 0000:02:08.0";
    const SWITCH_DOWN: &str = "pcieport 0000:01:00.0: AER: Uncorrectable (Fatal) error message received from 0000:01:00.0";
    const OTHER_PORT: &str = "pcieport 0000:00:1c.0: AER: Uncorrectable (Fatal) error message received from 0000:00:1c.0";

    fn switch_env() -> serde_json::Value {
        json!({
            "gpus": [],
            "gpu_pci_paths": {
                "0000:03:00.0": ["0000:00:01.0", "0000:01:00.0", "0000:02:08.0"],
                "0000:04:00.0": ["0000:00:01.0", "0000:01:00.0", "0000:02:10.0"],
            }
        })
    }

    #[test]
    fn surprise_down_on_the_port_above_a_gpu_triggers_for_that_gpu() {
        let mut h = H::with_env(switch_env());
        h.kmsg(SURPRISE_DOWN, &[("DEVICE", "+pci:0000:02:08.0")]);
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].kind, TriggerKind::PcieAer { fatal: true });
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:03:00.0")));
        assert_eq!(
            h.quarantine.scope_of(&Target::Gpu(bdf("0000:03:00.0"))),
            Some(QuarantineScope::Boot)
        );
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:04:00.0"))));
        assert!(!h.has_warning("pcie_aer_unmapped"));
    }

    #[test]
    fn aer_on_a_port_above_several_gpus_triggers_for_each() {
        let mut h = H::with_env(switch_env());
        h.kmsg(SWITCH_DOWN, &[("DEVICE", "+pci:0000:01:00.0")]);
        h.tick();
        let inc = h.only();
        let gpus: Vec<Option<Bdf>> = inc.triggers.iter().map(|t| t.gpu_bdf.clone()).collect();
        assert_eq!(
            gpus,
            vec![Some(bdf("0000:03:00.0")), Some(bdf("0000:04:00.0"))]
        );
        for gpu in ["0000:03:00.0", "0000:04:00.0"] {
            assert_eq!(
                h.quarantine.scope_of(&Target::Gpu(bdf(gpu))),
                Some(QuarantineScope::Boot)
            );
        }
    }

    #[test]
    fn aer_on_a_port_in_no_gpu_chain_stays_unmapped() {
        let mut h = H::with_env(switch_env());
        h.kmsg(OTHER_PORT, &[("DEVICE", "+pci:0000:00:1c.0")]);
        assert!(h.ids().is_empty());
        assert!(h.has_warning("pcie_aer_unmapped"));
    }

    const ROOT_PORT: [(&str, &str); 1] = [("DEVICE", "+pci:0000:00:01.0")];

    fn aer_via_root_port(source: &str) -> String {
        format!(
            "pcieport 0000:00:01.0: AER: Uncorrectable (Fatal) error message received from {source}"
        )
    }

    #[test]
    fn aer_from_a_nic_under_a_shared_root_port_triggers_nothing() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&aer_via_root_port("0000:05:00.0"), &ROOT_PORT);
        h.tick();
        assert!(h.ids().is_empty());
        assert!(h.engine.open_incident().is_none());
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:03:00.0"))));
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:04:00.0"))));
        let all = h.engine.warnings();
        let w = all
            .iter()
            .find(|w| w.code == "pcie_aer_non_gpu")
            .expect("non-GPU AER is recorded");
        assert!(w.detail.contains("0000:05:00.0"), "{}", w.detail);
        assert!(!h.has_warning("pcie_aer_unmapped"));
    }

    #[test]
    fn aer_from_a_gpu_triggers_for_that_gpu_only() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&aer_via_root_port("0000:04:00.0"), &ROOT_PORT);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:04:00.0")));
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:03:00.0"))));
    }

    #[test]
    fn surprise_down_reported_by_the_root_port_triggers_for_the_gpus_below_the_source() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&aer_via_root_port("0000:02:08.0"), &ROOT_PORT);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:03:00.0")));
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:04:00.0"))));
    }

    fn old_kernel_aer(source: &str) -> String {
        format!("pcieport 0000:00:01.0: AER: Uncorrected (Fatal) error received: {source}")
    }

    fn assert_no_gpu_trigger(h: &H) {
        assert!(h.ids().is_empty());
        assert!(h.engine.open_incident().is_none());
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:03:00.0"))));
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:04:00.0"))));
        assert!(h.has_warning("pcie_aer_non_gpu"));
    }

    #[test]
    fn old_kernel_aer_with_a_bdf_from_a_nic_triggers_nothing() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&old_kernel_aer("0000:05:00.0"), &ROOT_PORT);
        h.tick();
        assert_no_gpu_trigger(&h);
    }

    #[test]
    fn old_kernel_aer_with_an_id_from_a_nic_triggers_nothing() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&old_kernel_aer("id=0500"), &ROOT_PORT);
        h.tick();
        assert_no_gpu_trigger(&h);
    }

    #[test]
    fn old_kernel_aer_with_an_id_of_a_gpu_triggers_for_that_gpu_only() {
        let mut h = H::with_env(switch_env());
        h.kmsg(&old_kernel_aer("id=0400"), &ROOT_PORT);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1);
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:04:00.0")));
        assert!(!h.quarantine.contains(&Target::Gpu(bdf("0000:03:00.0"))));
    }

    #[test]
    fn aer_id_decodes_bus_device_and_function() {
        assert_eq!(
            aer_source("AER: Uncorrected (Fatal) error received: id=0241"),
            Some(bdf("0000:02:08.1"))
        );
        assert_eq!(
            aer_source("AER: Multiple Uncorrected (Fatal) error received: 0000:3b:00.0"),
            Some(bdf("0000:3b:00.0"))
        );
        assert_eq!(
            aer_source("AER: Uncorrected (Fatal) error received: id=zz"),
            None
        );
    }

    #[test]
    fn two_part_address_in_aer_text_is_not_a_source() {
        let mut h = H::with_env(switch_env());
        h.kmsg(
            "pcieport 0000:00:1c.0: AER: Uncorrectable (Fatal) error message received from 01:00",
            &[("DEVICE", "+pci:0000:00:1c.0")],
        );
        h.tick();
        assert!(h.ids().is_empty());
        assert!(h.has_warning("pcie_aer_unmapped"));
    }

    #[test]
    fn dump_from_a_gpu_class_device_triggers_at_once() {
        let mut h = H::new();
        let mut gpu = dump("devcd1", 64);
        gpu.failing_bdf = Some(bdf("0000:07:00.0"));
        gpu.gpu_class = true;
        h.send(Event::Devcd(gpu));
        let inc = h.only();
        assert_eq!(inc.triggers[0].gpu_bdf, Some(bdf("0000:07:00.0")));
        assert!(
            inc.files
                .iter()
                .any(|f| f.name == "attachments/devcd-devcd1.bin")
        );
    }

    #[test]
    fn dumps_still_waiting_at_shutdown_are_recorded_as_ignored() {
        let mut h = H::new();
        let mut wifi = dump("devcd1", 0);
        wifi.failing_bdf = Some(bdf("0000:02:00.0"));
        h.send(Event::Devcd(wifi));
        h.engine.shutdown(h.now());
        assert!(h.has_warning("devcoredump_ignored"));
    }

    #[test]
    fn followup_queued_before_a_rotation_is_written_first() {
        let cfg = Config {
            max_incidents: 2,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        h.xid("0000:97:00", 79);
        h.xid(NV2_XID, 79);
        h.clock.advance_ms(20_000);
        h.xid("0000:96:00", 79);
        h.tick();
        assert!(!h.has_warning("followup_write_failed"));
        assert_eq!(h.ids(), vec!["a1b2c3d4-1001", "a1b2c3d4-1005"]);
    }

    #[test]
    fn enrichment_past_the_cap_goes_to_followups() {
        let mut h = amd_with_process();
        for i in 0..999u32 {
            let gpu = format!("0000:{:02x}:00", 0x10 + i % 8);
            h.xid(&gpu, 45);
        }
        h.kmsg(TIMEOUT, &AMD_DEV);
        h.kmsg(PROC_PID, &[]);
        h.tick();
        let inc = h.only();
        assert_eq!(inc.triggers.len(), 1000);
        assert_eq!(inc.collection.triggers_dropped, 1);
        assert_eq!(inc.followup_count, 1);
        let lines = json_lines(&h.file(&inc.incident_id, "followups.jsonl"));
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["trigger"]["kind"]["kind"], "amd_process_info");
    }

    fn kinds_of(events: &[IncidentEvent]) -> Vec<EventKind> {
        events.iter().map(|e| e.event).collect()
    }

    #[test]
    fn an_incident_queues_an_opened_event_and_later_a_closed_event() {
        let mut h = H::new();
        h.ticks(3);
        assert!(h.engine.take_events().is_empty());
        h.xid(NV_XID, 79);
        let opened = h.engine.take_events();
        assert_eq!(kinds_of(&opened), vec![EventKind::Opened]);
        let event = &opened[0];
        assert_eq!(event.incident_id, "a1b2c3d4-1001");
        assert_eq!(event.kind, "nvidia_xid");
        assert_eq!(event.code, Some(79));
        assert_eq!(event.gpu.as_deref(), Some(NV));
        assert_eq!(
            event.bundle_dir,
            h.dir().join("incidents").join("a1b2c3d4-1001")
        );
        assert_eq!(event.at, h.engine.open_incident().unwrap().opened_at);
        assert!(event.bundle_dir.join("incident.json").is_file());
        assert!(h.engine.take_events().is_empty());
        h.ticks(3);
        let closed = h.engine.take_events();
        assert_eq!(kinds_of(&closed), vec![EventKind::Closed]);
        assert_eq!(closed[0].incident_id, "a1b2c3d4-1001");
        assert_eq!(closed[0].at, h.only().closed_at.unwrap());
        assert!(h.engine.take_events().is_empty());
    }

    #[test]
    fn the_event_names_the_container_and_pod_of_the_first_candidate() {
        let mut h = H::new();
        let mut holder = proc_holding(1234, NV);
        holder.container = ContainerRef {
            container_id: Some("c0ffee".into()),
            pod_uid: Some("1a2b3c4d-5e6f".into()),
            qos: None,
            cgroup_path: "/kubepods/pod1a2b3c4d".into(),
            ..ContainerRef::default()
        };
        h.send(Event::Proc(snapshot_of(vec![holder])));
        h.ticks(2);
        h.xid(NV_XID, 79);
        let opened = h.engine.take_events();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].container_id.as_deref(), Some("c0ffee"));
        assert_eq!(opened[0].pod_uid.as_deref(), Some("1a2b3c4d-5e6f"));
        h.ticks(3);
        let closed = h.engine.take_events();
        assert_eq!(closed[0].pod_uid.as_deref(), Some("1a2b3c4d-5e6f"));
    }

    #[test]
    fn an_event_without_a_holder_or_code_has_empty_optional_fields() {
        let mut h = amd_with_process();
        h.engine.take_events();
        h.kmsg(TIMEOUT, &AMD_DEV);
        let opened = h.engine.take_events();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].kind, "amd_ring_timeout");
        assert_eq!(opened[0].code, None);
        assert_eq!(opened[0].gpu.as_deref(), Some(AMD));
        assert_eq!(opened[0].pod_uid, None);
        assert_eq!(opened[0].container_id, None);
    }

    #[test]
    fn merged_triggers_and_followups_queue_no_extra_events() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        h.clock.advance_ms(1000);
        h.xid(NV_XID, 79);
        h.xid(NV_XID, 79);
        h.xid(NV_XID, 45);
        let opened = h.engine.take_events();
        assert_eq!(kinds_of(&opened), vec![EventKind::Opened]);
        h.ticks(4);
        h.xid(NV_XID, 79);
        h.tick();
        let rest = h.engine.take_events();
        assert_eq!(kinds_of(&rest), vec![EventKind::Closed]);
    }

    #[test]
    fn an_nvml_first_incident_reports_the_same_kind_as_a_kmsg_first_one() {
        let mut h = H::new();
        h.nvml_xid(NV, 79);
        let opened = h.engine.take_events();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].kind, "nvidia_xid");
        assert_eq!(opened[0].code, Some(79));
        assert_eq!(opened[0].gpu.as_deref(), Some(NV));
    }

    #[test]
    fn shutdown_queues_the_closed_event_of_an_open_incident() {
        let mut h = H::with(long_open());
        h.xid(NV_XID, 79);
        assert_eq!(kinds_of(&h.engine.take_events()), vec![EventKind::Opened]);
        let at = h.now();
        h.engine.shutdown(at);
        let closed = h.engine.take_events();
        assert_eq!(kinds_of(&closed), vec![EventKind::Closed]);
        assert_eq!(h.only().status, IncidentStatus::Closed);
    }

    #[test]
    fn the_closed_event_waits_until_the_bundle_is_written() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.engine.take_events();
        h.break_store();
        h.ticks(4);
        assert!(h.engine.open_incident().is_none());
        assert!(h.engine.take_events().is_empty());
        h.heal_store();
        h.tick();
        let closed = h.engine.take_events();
        assert_eq!(kinds_of(&closed), vec![EventKind::Closed]);
        assert_eq!(closed[0].incident_id, "a1b2c3d4-1001");
        h.ticks(2);
        assert!(h.engine.take_events().is_empty());
    }

    #[test]
    fn an_incident_that_could_not_be_written_still_queues_its_opened_event() {
        let mut h = H::new();
        h.break_store();
        h.xid(NV_XID, 79);
        let opened = h.engine.take_events();
        assert_eq!(kinds_of(&opened), vec![EventKind::Opened]);
        h.ticks(4);
        assert!(h.engine.take_events().is_empty());
        h.heal_store();
        h.tick();
        assert_eq!(kinds_of(&h.engine.take_events()), vec![EventKind::Closed]);
    }

    #[test]
    fn a_skipped_duplicate_incident_queues_no_event() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.engine.shutdown(h.now());
        let mut h = h.restart(BOOT, 1000);
        h.xid(NV_XID, 79);
        assert!(h.has_warning("duplicate_trigger_skipped"));
        h.ticks(4);
        assert!(h.engine.take_events().is_empty());
    }

    #[test]
    fn each_incident_queues_its_own_pair_in_order() {
        let mut h = H::new();
        h.xid(NV_XID, 79);
        h.ticks(3);
        h.clock.advance_ms(120_000);
        h.xid(NV2_XID, 79);
        h.ticks(3);
        let events = h.engine.take_events();
        let seen: Vec<(EventKind, &str)> = events
            .iter()
            .map(|e| (e.event, e.incident_id.as_str()))
            .collect();
        assert_eq!(
            seen,
            vec![
                (EventKind::Opened, "a1b2c3d4-1001"),
                (EventKind::Closed, "a1b2c3d4-1001"),
                (EventKind::Opened, "a1b2c3d4-1002"),
                (EventKind::Closed, "a1b2c3d4-1002"),
            ]
        );
    }

    #[test]
    fn failed_bundle_writes_are_counted_per_attempt() {
        let mut h = H::with(long_open());
        assert_eq!(h.engine.bundle_write_failures(), 0);
        h.break_store();
        h.xid(NV_XID, 79);
        assert_eq!(h.engine.bundle_write_failures(), 1);
        h.ticks(2);
        assert_eq!(h.engine.bundle_write_failures(), 3);
        h.heal_store();
        h.tick();
        assert_eq!(h.engine.bundle_write_failures(), 3);
        h.ticks(2);
        assert_eq!(h.engine.bundle_write_failures(), 3);
    }

    #[test]
    fn source_states_are_readable_from_outside() {
        let mut h = H::new();
        assert!(h.engine.sources().is_empty());
        h.send(Event::SourceState(SourceState {
            name: "nvml".into(),
            state: "unavailable".into(),
            detail: Some("no library".into()),
        }));
        let sources = h.engine.sources();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].name, "nvml");
        assert_eq!(sources[0].state, "unavailable");
    }
}
