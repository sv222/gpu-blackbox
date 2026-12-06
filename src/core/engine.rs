use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use crate::bundle::{BundleUpdate, BundleWriter};
use crate::classify::{
    Bdf, Classified, QuarantineScope, Role, Severity, TriggerKind, Vendor, classify, policy_for,
};
use crate::clock::Stamp;
use crate::config::Config;
use crate::core::attrib::attribute;
use crate::core::coalesce::{Action, CoalesceCfg, Coalescer, Incoming, TriggerKey};
use crate::core::redact::Redactor;
use crate::core::ring::{Phase, Ring, RingEntry};
use crate::event::{Envelope, Event, NvmlEvent, PARSE_ERROR_CODE, Part, StallRecord};
use crate::kmsg::KmsgRecord;
use crate::quarantine::{QEntry, Quarantine, Target};
use crate::scan::devcd::DevcdDump;
use crate::scan::devices::DevClass;
use crate::scan::nvidia::NvidiaTable;
use crate::scan::proc::{GpuRef, ProcSnapshot};
use crate::scan::ras::{RasReading, ras_deltas};
use crate::schema::SCHEMA_VERSION;
use crate::schema::v1::{
    Attribution, Collection, Incident, IncidentStatus, NodeInfo, QuarantineRec, RedactionCount,
    SourceState, TriggerRec, Warning, Windows,
};

const MAX_WARNINGS: usize = 1000;
const PARSE_ERROR_DETAIL_MAX: usize = 256;
const MAX_RECENT_TRIGGERS: usize = 256;
const ENRICH_WINDOW_RECORDS: u64 = 3;
const US: u64 = 1_000_000;
const SOURCE_KMSG: &str = "kmsg";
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

struct Submission {
    rec: TriggerRec,
    vendor: Vendor,
    scope: QuarantineScope,
    attachment: Option<DevcdDump>,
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

struct OpenState {
    incident: Incident,
    pre: Vec<RingEntry>,
    ring: Vec<RingEntry>,
    ring_redactions: BTreeMap<String, u64>,
    attachments: Vec<DevcdDump>,
    backfilled: bool,
    dirty: bool,
}

impl OpenState {
    fn absorb(&mut self, dump: DevcdDump) {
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
    kmsg_tail: VecDeque<String>,
    kmsg_counter: u64,
    last_kmsg_seq: Option<u64>,
    procs: Option<(Stamp, ProcSnapshot)>,
    nvidia: Option<(Stamp, NvidiaTable)>,
    ras: Option<(Stamp, RasReading)>,
    ras_baseline: RasReading,
    known: BTreeMap<Bdf, Vendor>,
    warned: BTreeSet<Bdf>,
    sources: BTreeMap<String, SourceState>,
    warnings: Vec<Warning>,
    warnings_capped: bool,
    recent: Vec<RecentTrigger>,
    pending_timeout: Option<PendingTimeout>,
    open: Option<OpenState>,
    skipped_open: Option<String>,
    last_stamp: Stamp,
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
        let known = gpus_from_environment(&environment);
        Engine {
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
            ras_baseline: RasReading::default(),
            known,
            warned: BTreeSet::new(),
            sources: BTreeMap::new(),
            warnings: Vec::new(),
            warnings_capped: false,
            recent: Vec::new(),
            pending_timeout: None,
            open: None,
            skipped_open: None,
            last_stamp: Stamp {
                mono_us: 0,
                wall_ms: 0,
            },
            #[cfg(test)]
            bundle_writes: 0,
            #[cfg(test)]
            fail_next_persist: false,
        }
    }

    pub fn handle(&mut self, env: Envelope) {
        let at = env.at;
        let outcome = catch_unwind(AssertUnwindSafe(|| self.dispatch(env)));
        if outcome.is_err() {
            self.warn(
                "engine_panic",
                "event handler panicked, event dropped".to_string(),
                at,
            );
        }
    }

    pub fn open_incident(&self) -> Option<&Incident> {
        self.open.as_ref().map(|s| &s.incident)
    }

    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    pub fn shutdown(&mut self, at: Stamp) {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.last_stamp = at;
            let id = self.open.as_ref().map(|s| s.incident.incident_id.clone());
            if let Some(id) = id {
                self.close_incident(&id, at);
                self.rotate(at);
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
            warnings: u32::try_from(self.warnings.len()).unwrap_or(u32::MAX),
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
            }
            Event::Nvidia(table) => {
                for gpu in &table.gpus {
                    self.learn_gpu(&gpu.bdf, Vendor::Nvidia);
                }
                self.nvidia = Some((at, table));
            }
            Event::Ras(reading) => self.on_ras(at, reading),
            Event::Devcd(dump) => self.on_devcd(at, dump),
            Event::Nvml(event) => self.on_nvml(at, event),
            Event::Stall(stall) => self.on_stall(at, stall),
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
        let policy = policy_for(&classified.kind, &self.cfg.policy);
        match policy.role {
            Role::Trigger if policy.severity == Severity::Trigger => {
                self.kmsg_trigger(at, &rec, classified, policy.quarantine);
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

    fn kmsg_trigger(
        &mut self,
        at: Stamp,
        rec: &KmsgRecord,
        classified: Classified,
        scope: QuarantineScope,
    ) {
        let mut gpu = classified.gpu.clone();
        if matches!(classified.kind, TriggerKind::PcieAer { .. }) {
            gpu = self.resolve_aer_gpu(rec, gpu.as_ref());
            if gpu.is_none() {
                return;
            }
        }
        let code = match &classified.kind {
            TriggerKind::NvidiaXid { code, .. } => Some(*code),
            _ => None,
        };
        let trigger = TriggerRec {
            kind: classified.kind,
            code,
            gpu_bdf: gpu,
            source: vec![SOURCE_KMSG.to_string()],
            kmsg_seq: Some(rec.seq),
            kmsg_ts_usec: Some(rec.ts_usec),
            received_at: at,
            event_time_us: rec.ts_usec,
            backfilled: rec.backfilled,
            raw: vec![rec.raw.trim_end().to_string()],
        };
        self.dispatch_trigger(at, trigger, classified.vendor, scope, None);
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
        let line = rec.raw.trim_end().to_string();
        let Some(state) = self
            .open
            .as_mut()
            .filter(|s| s.incident.incident_id == pending.id)
        else {
            return;
        };
        if pid.is_some() {
            state.incident.triggers.push(TriggerRec {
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
            });
        } else if let Some(timeout) = state.incident.triggers.get_mut(pending.index) {
            timeout.raw.push(line);
        }
        state.dirty = true;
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
        };
        self.dispatch_trigger(at, trigger, Vendor::Nvidia, policy.quarantine, None);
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
            };
            self.dispatch_trigger(at, trigger, Vendor::Amd, policy.quarantine, None);
        }
    }

    fn on_devcd(&mut self, at: Stamp, dump: DevcdDump) {
        if let Some(bdf) = &dump.failing_bdf {
            self.learn_gpu(bdf, Vendor::Unknown);
        }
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
        };
        self.dispatch_trigger(at, trigger, Vendor::Unknown, policy.quarantine, Some(dump));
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
        self.push_warning(
            Warning {
                code: "snapshot_worker_stalled".to_string(),
                detail,
                at,
            },
            !stall.replaced,
        );
        if let Some(state) = &mut self.open {
            state.dirty = true;
        }
    }

    fn on_tick(&mut self, at: Stamp) {
        self.tick_seq += 1;
        let period_ms = self.cfg.period_ms;
        let entry = RingEntry {
            seq: self.tick_seq,
            at,
            phase: Phase::Pre,
            procs: part_of(&self.procs, at, period_ms),
            nvidia: part_of(&self.nvidia, at, period_ms),
            ras: part_of(&self.ras, at, period_ms),
        };
        if let Some(state) = &mut self.open
            && !state.backfilled
            && state.ring.len() - state.pre.len() < self.post_cap
        {
            let post = RingEntry {
                phase: Phase::Post,
                ..entry.clone()
            };
            let post = redact_entry(&self.redactor, &post, &mut state.ring_redactions);
            state.ring.push(post);
        }
        self.ring.push(entry);
        let actions = self.coalescer.on_time(at.mono_us, false);
        self.apply(at, actions, None);
        if self.open.as_ref().is_some_and(|s| s.dirty) {
            self.write_open();
        }
    }

    fn dispatch_trigger(
        &mut self,
        at: Stamp,
        rec: TriggerRec,
        vendor: Vendor,
        scope: QuarantineScope,
        attachment: Option<DevcdDump>,
    ) {
        if attachment.is_none() && self.try_merge(at, &rec) {
            return;
        }
        let placement = self.submit(
            at,
            Submission {
                rec: rec.clone(),
                vendor,
                scope,
                attachment,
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

    fn try_merge(&mut self, at: Stamp, rec: &TriggerRec) -> bool {
        let Some((gpu, code, source)) = mergeable(rec) else {
            return false;
        };
        let window = self.cfg.quiet_seconds.saturating_mul(US);
        self.recent
            .retain(|r| at.mono_us.saturating_sub(r.at_us) <= window);
        let Some(found) = self
            .recent
            .iter_mut()
            .find(|r| r.gpu == *gpu && r.code == code && !r.sources.iter().any(|s| s == source))
        else {
            return false;
        };
        found.sources.push(source.to_string());
        found.sources.sort();
        let sources = found.sources.clone();
        let placement = found.placement.clone();
        match placement {
            Placement::Incident(id, index) => {
                let Some(state) = self.open.as_mut().filter(|s| s.incident.incident_id == id)
                else {
                    self.followup(at, &id, rec, None);
                    return true;
                };
                if let Some(existing) = state.incident.triggers.get_mut(index) {
                    existing.source = sources;
                    existing.raw.extend(rec.raw.iter().cloned());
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
            event_time_us: sub.rec.event_time_us,
            key,
            backfilled: sub.rec.backfilled,
            seq_hint,
        };
        let actions = self.coalescer.on_trigger(&incoming);
        self.apply(at, actions, Some(sub))
    }

    fn add_quarantine(&self, at: Stamp, sub: &Submission, action: &Action) {
        if sub.scope == QuarantineScope::None {
            return;
        }
        let joined = match action {
            Action::Open { id, .. } | Action::Append { id }
                if self.coalescer.open_id() == Some(id.as_str()) =>
            {
                Some(id.clone())
            }
            _ => None,
        };
        let incident = if sub.scope == QuarantineScope::Incident {
            if joined.is_none() {
                return;
            }
            joined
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
            self.quarantine.add(
                Target::Gpu(bdf),
                QEntry {
                    reason: kind_name(&sub.rec.kind),
                    scope: sub.scope,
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
            self.skipped_open = Some(id);
            self.note_dropped_attachment(at, sub.attachment.as_ref());
            return Placement::Dropped;
        }
        let backfilled = sub.rec.backfilled;
        let pre = self.ring.entries();
        let mut ring_redactions = BTreeMap::new();
        let ring: Vec<RingEntry> = pre
            .iter()
            .map(|entry| redact_entry(&self.redactor, entry, &mut ring_redactions))
            .collect();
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
        };
        if let Some(dump) = sub.attachment {
            state.absorb(dump);
        }
        self.open = Some(state);
        self.write_open();
        Placement::Incident(id, 0)
    }

    fn append(&mut self, at: Stamp, id: String, sub: Submission) -> Placement {
        if self.skipped_open.as_deref() == Some(id.as_str()) {
            self.note_dropped_attachment(at, sub.attachment.as_ref());
            return Placement::Dropped;
        }
        let Some(state) = self.open.as_mut().filter(|s| s.incident.incident_id == id) else {
            return self.suppress(at, Some(id), &sub.rec, sub.attachment.as_ref());
        };
        state.incident.triggers.push(sub.rec);
        let index = state.incident.triggers.len() - 1;
        if let Some(dump) = sub.attachment {
            state.absorb(dump);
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
        let placement = Placement::Followup(id.to_string());
        let line = serde_json::json!({ "at": at, "trigger": rec });
        let max = usize::try_from(self.cfg.max_followups).unwrap_or(usize::MAX);
        if let Err(e) = self.writer.append_followup(id, &line, max) {
            self.warn("followup_write_failed", format!("{id}: {e}"), at);
            return placement;
        }
        let updated = self.writer.read_incident(id).and_then(|mut incident| {
            incident.followup_count += 1;
            incident.last_followup_at = Some(at);
            self.writer.rewrite_incident(&incident)
        });
        if let Err(e) = updated {
            self.warn("followup_counter_failed", format!("{id}: {e}"), at);
        }
        placement
    }

    fn suppress(
        &mut self,
        at: Stamp,
        joined: Option<String>,
        rec: &TriggerRec,
        attachment: Option<&DevcdDump>,
    ) -> Placement {
        self.note_dropped_attachment(at, attachment);
        let line = serde_json::json!({ "at": at, "incident": joined, "trigger": rec });
        if let Err(e) = self.writer.append_suppressed(&line) {
            self.warn("suppressed_write_failed", e.to_string(), at);
        }
        Placement::Suppressed(joined)
    }

    fn close_incident(&mut self, id: &str, at: Stamp) {
        if self.skipped_open.as_deref() == Some(id) {
            self.skipped_open = None;
        }
        let taken = self.open.take_if(|s| s.incident.incident_id == id);
        if let Some(mut state) = taken {
            state.incident.status = IncidentStatus::Closed;
            state.incident.closed_at = Some(at);
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                self.refresh(&mut state);
                self.persist(&mut state);
            }));
            if outcome.is_err() {
                self.warn("engine_panic", format!("{id}: close write panicked"), at);
            }
        }
        self.quarantine.lift_incident(id);
    }

    fn write_open(&mut self) {
        let Some(mut state) = self.open.take() else {
            return;
        };
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.refresh(&mut state);
            self.persist(&mut state);
        }));
        match outcome {
            Ok(()) => {
                state.dirty = false;
                self.open = Some(state);
            }
            Err(payload) => {
                self.open = Some(state);
                resume_unwind(payload);
            }
        }
    }

    fn refresh(&self, state: &mut OpenState) {
        let incident = &mut state.incident;
        incident.quarantine = self
            .quarantine
            .snapshot()
            .into_iter()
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
        incident.collection.warnings = self.warnings.clone();
        incident.collection.sources = self.sources.values().cloned().collect();
        incident.windows = windows_of(&state.ring, state.pre.len(), self.cfg.period_ms);
    }

    fn persist(&mut self, state: &mut OpenState) {
        #[cfg(test)]
        {
            if std::mem::take(&mut self.fail_next_persist) {
                panic!("injected persist panic");
            }
            self.bundle_writes += 1;
        }
        let tail: Vec<String> = self.kmsg_tail.iter().cloned().collect();
        let written = self.writer.write(&BundleUpdate {
            incident: &state.incident,
            ring: &state.ring,
            kmsg_tail: &tail,
            environment: &self.environment,
            attachments: &state.attachments,
        });
        match written {
            Ok(outcome) => state.incident.files = outcome.files,
            Err(e) => {
                push_unique(
                    &mut state.incident.collection.errors,
                    format!("bundle write failed: {e}"),
                );
                let at = self.last_stamp;
                self.warn(
                    "bundle_write_failed",
                    format!("{}: {e}", state.incident.incident_id),
                    at,
                );
            }
        }
    }

    fn rotate(&mut self, at: Stamp) {
        match self.writer.rotate() {
            Ok(sweep) => {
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
        self.kmsg_tail.push_back(raw.to_string());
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
        if !sticky && self.warnings.len() >= MAX_WARNINGS {
            if !self.warnings_capped {
                self.warnings_capped = true;
                self.warnings.push(Warning {
                    code: "warnings_truncated".to_string(),
                    detail: format!("more than {MAX_WARNINGS} warnings, later ones dropped"),
                    at: warning.at,
                });
            }
            return;
        }
        self.warnings.push(warning);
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

    fn resolve_aer_gpu(&self, rec: &KmsgRecord, named: Option<&Bdf>) -> Option<Bdf> {
        if let Some(bdf) = named
            && self.known.contains_key(bdf)
        {
            return Some(bdf.clone());
        }
        let device = rec.props.get("DEVICE").map_or("", String::as_str);
        let haystack = format!("{} {device}", rec.message).to_ascii_lowercase();
        self.known
            .keys()
            .find(|bdf| haystack.contains(bdf.as_str()))
            .cloned()
    }
}

fn mergeable(rec: &TriggerRec) -> Option<(&Bdf, u32, &str)> {
    if rec.backfilled
        || !matches!(
            rec.kind,
            TriggerKind::NvidiaXid { .. } | TriggerKind::NvmlXid { .. }
        )
    {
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

fn redact_entry(
    redactor: &Redactor,
    entry: &RingEntry,
    totals: &mut BTreeMap<String, u64>,
) -> RingEntry {
    let mut out = entry.clone();
    if let Part::Fresh { data, .. } = &mut out.procs {
        for process in &mut data.processes {
            let Some(argv) = &process.cmdline else {
                continue;
            };
            let (argv, counts) = redactor.redact_cmdline(argv);
            process.cmdline = Some(argv);
            for r in counts {
                *totals.entry(r.rule).or_insert(0) += r.count;
            }
        }
    }
    out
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

    #[test]
    fn chronic_trigger_becomes_followup() {
        let mut h = H::new();
        h.tick();
        h.xid(NV_XID, 79);
        h.ticks(2);
        let id = h.only().incident_id;
        h.clock.advance_ms(20_000);
        h.xid(NV_XID, 79);
        assert_eq!(h.ids(), vec![id.clone()]);
        let inc = h.incident(&id);
        assert_eq!(inc.followup_count, 1);
        assert_eq!(inc.last_followup_at, Some(h.now()));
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
        let details: Vec<&str> = h
            .engine
            .warnings()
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
        let kept = h
            .engine
            .warnings()
            .iter()
            .find(|w| w.code == "read_error")
            .unwrap();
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
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(20_000);
        h.xid(NV2_XID, 79);
        h.clock.advance_ms(1000);
        h.nvml_xid(NV2, 79);
        assert_eq!(h.ids().len(), 1);
        let lines = json_lines(&fs::read_to_string(h.dir().join("suppressed.jsonl")).unwrap());
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["trigger"]["source"], json!(["kmsg"]));
        assert_eq!(lines[1]["trigger"]["source"], json!(["nvml"]));
        assert_eq!(lines[1]["trigger"]["gpu_bdf"], NV2);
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
            max_incidents: 1,
            ..Config::default()
        };
        let mut h = H::with(cfg);
        h.xid(NV_XID, 79);
        h.ticks(2);
        h.clock.advance_ms(120_000);
        let blocker = h.dir().join("incidents/a1b2c3d4-1002.removing/inner");
        fs::create_dir_all(&blocker).unwrap();
        fs::write(blocker.join("file"), "x").unwrap();
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o555)).unwrap();
        h.xid(NV2_XID, 79);
        h.ticks(2);
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o755)).unwrap();
        let warning = h
            .engine
            .warnings()
            .iter()
            .find(|w| w.code == "rotate_failed")
            .expect("rotation failure is reported");
        assert!(warning.detail.contains("a1b2c3d4-1002"));
    }
}
