use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::classify::{Bdf, TriggerKind};
use crate::clock::Stamp;
use crate::core::redact::Redactor;
use crate::core::ring::RingEntry;
use crate::event::Part;
use crate::quarantine::Target;
use crate::scan::devices::DevClass;
use crate::scan::proc::{GpuHandle, GpuProcess, GpuRef};
use crate::schema::v1::{
    Attribution, Candidate, Confidence, RedactionCount, TriggerRec, Unattributed,
};

type Key = (u32, u64);
type CandidateKey = (u32, u64, Option<Bdf>);

const QUARANTINED_SUFFIX: &str = " quarantined";

#[cfg(test)]
thread_local! {
    static HOLDER_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const NO_HOLDER_FOR_GPU: &str = "no process held this GPU in the pre-fault window";
const NO_HOLDER_ANY_GPU: &str = "no process held any GPU in the pre-fault window";

struct Seen<'a> {
    first: Stamp,
    last: Stamp,
    last_idx: usize,
    proc: &'a GpuProcess,
}

fn fresh_procs(e: &RingEntry) -> Option<&[GpuProcess]> {
    match &e.procs {
        Part::Fresh { data, .. } => Some(&data.processes),
        _ => None,
    }
}

fn rank(c: Confidence) -> u8 {
    match c {
        Confidence::LinePid => 0,
        Confidence::Correlation => 1,
        Confidence::Deduced => 2,
    }
}

fn collect_seen(pre: &[RingEntry]) -> BTreeMap<Key, Seen<'_>> {
    let mut seen: BTreeMap<Key, Seen<'_>> = BTreeMap::new();
    for (idx, entry) in pre.iter().enumerate() {
        let Some(procs) = fresh_procs(entry) else {
            continue;
        };
        for p in procs {
            seen.entry((p.pid, p.start_time))
                .and_modify(|s| {
                    s.last = entry.at;
                    s.last_idx = idx;
                    s.proc = p;
                })
                .or_insert(Seen {
                    first: entry.at,
                    last: entry.at,
                    last_idx: idx,
                    proc: p,
                });
        }
    }
    seen
}

fn quarantined_in(entry: Option<&RingEntry>) -> BTreeSet<Key> {
    let Some(Part::Fresh { data, .. }) = entry.map(|e| &e.procs) else {
        return BTreeSet::new();
    };
    data.skipped
        .iter()
        .filter_map(|s| s.strip_suffix(QUARANTINED_SUFFIX))
        .filter_map(|t| match t.parse::<Target>() {
            Ok(Target::Pid { pid, start }) => Some((pid, start)),
            _ => None,
        })
        .collect()
}

fn holds_direct(p: &GpuProcess, gpu: &Bdf) -> bool {
    p.handles
        .iter()
        .any(|h| matches!(&h.gpu, GpuRef::Bdf(b) if b == gpu))
}

fn control_only(p: &GpuProcess) -> bool {
    !p.handles.is_empty()
        && p.handles.iter().all(|h| {
            h.class == DevClass::NvidiaUvm
                || (h.class == DevClass::Nvidia && h.gpu == GpuRef::AnyNvidia)
        })
}

struct Hold<'a> {
    via_mps: bool,
    proc: &'a GpuProcess,
}

fn holders_of<'a>(pre: &'a [RingEntry], gpu: &Bdf) -> BTreeMap<Key, Hold<'a>> {
    let mut holders = BTreeMap::new();
    for entry in pre {
        let Some(procs) = fresh_procs(entry) else {
            continue;
        };
        let server_holds = procs.iter().any(|p| p.mps_server && holds_direct(p, gpu));
        for p in procs {
            let key = (p.pid, p.start_time);
            if holds_direct(p, gpu) {
                holders.insert(
                    key,
                    Hold {
                        via_mps: false,
                        proc: p,
                    },
                );
            } else if server_holds && !p.mps_server && control_only(p) {
                holders.insert(
                    key,
                    Hold {
                        via_mps: true,
                        proc: p,
                    },
                );
            }
        }
    }
    holders
}

fn any_gpu_holders(pre: &[RingEntry]) -> BTreeMap<Key, Hold<'_>> {
    let mut holders = BTreeMap::new();
    for entry in pre {
        let Some(procs) = fresh_procs(entry) else {
            continue;
        };
        for p in procs.iter().filter(|p| !p.handles.is_empty()) {
            holders.insert(
                (p.pid, p.start_time),
                Hold {
                    via_mps: false,
                    proc: p,
                },
            );
        }
    }
    holders
}

fn holders_for<'a>(pre: &'a [RingEntry], gpu: Option<&Bdf>) -> BTreeMap<Key, Hold<'a>> {
    #[cfg(test)]
    HOLDER_SCANS.with(|n| n.set(n.get() + 1));
    match gpu {
        Some(g) => holders_of(pre, g),
        None => any_gpu_holders(pre),
    }
}

fn handle_vram(h: &GpuHandle) -> Option<u64> {
    let memory = &h.drm.as_ref()?.memory;
    ["vram", "total-vram", "resident-vram"]
        .iter()
        .find_map(|k| memory.get(*k).copied())
}

fn line_pid(kind: &TriggerKind) -> Option<(u32, Option<String>)> {
    match kind {
        TriggerKind::NvidiaXid {
            pid: Some(pid),
            name,
            ..
        } => Some((*pid, name.clone())),
        TriggerKind::AmdProcessInfo {
            pid: Some(pid),
            comm,
        } => Some((*pid, comm.clone())),
        _ => None,
    }
}

struct Builder<'a> {
    seen: &'a BTreeMap<Key, Seen<'a>>,
    last_ref: Option<usize>,
    quarantined: BTreeSet<Key>,
}

impl Builder<'_> {
    fn build(
        &self,
        key: Key,
        gpu: Option<&Bdf>,
        confidence: Confidence,
        hold: Option<&Hold<'_>>,
    ) -> Option<Candidate> {
        let seen = self.seen.get(&key)?;
        let p = seen.proc;
        let gpu_src = hold.map_or(p, |h| h.proc);
        let via_mps = hold.is_some_and(|h| h.via_mps);
        let relevant: Vec<&GpuHandle> = gpu_src
            .handles
            .iter()
            .filter(|h| match gpu {
                Some(g) => matches!(&h.gpu, GpuRef::Bdf(b) if b == g),
                None => true,
            })
            .collect();
        let vram: Vec<u64> = relevant.iter().filter_map(|h| handle_vram(h)).collect();
        let vram_bytes = if vram.is_empty() {
            None
        } else {
            Some(vram.iter().sum())
        };
        let mut engines: BTreeMap<String, u64> = BTreeMap::new();
        for h in &relevant {
            if let Some(drm) = &h.drm {
                for (name, ns) in &drm.engines {
                    *engines.entry(name.clone()).or_insert(0) += ns;
                }
            }
        }
        let gpu_bdf = gpu_src
            .handles
            .iter()
            .filter_map(|h| match &h.gpu {
                GpuRef::Bdf(b) if gpu.is_none_or(|g| g == b) => Some(b.clone()),
                _ => None,
            })
            .min();
        Some(Candidate {
            pid: p.pid,
            comm: p.comm.clone(),
            cmdline: p.cmdline.clone().unwrap_or_default(),
            env: p.env.clone(),
            container_id: p.container.container_id.clone(),
            pod_uid: p.container.pod_uid.clone(),
            slurm_job_id: p.container.slurm_job_id.clone(),
            slurm_step: p.container.slurm_step.clone(),
            slurm_uid: p.container.slurm_uid,
            gpu_bdf,
            vram_bytes,
            engines: if engines.is_empty() {
                None
            } else {
                Some(engines)
            },
            confidence,
            via_mps,
            first_seen: seen.first,
            last_seen: seen.last,
            exited_before_trigger: self.last_ref != Some(seen.last_idx)
                && !self.quarantined.contains(&key),
        })
    }

    fn latest_key_for_pid(&self, pid: u32) -> Option<Key> {
        self.seen
            .iter()
            .filter(|((p, _), _)| *p == pid)
            .max_by_key(|((_, start), s)| (s.last_idx, *start))
            .map(|(k, _)| *k)
    }
}

fn merge(map: &mut BTreeMap<CandidateKey, Candidate>, key: CandidateKey, cand: Candidate) {
    match map.get(&key) {
        Some(old) if rank(old.confidence) <= rank(cand.confidence) => {}
        _ => {
            map.insert(key, cand);
        }
    }
}

struct Distinct<'a> {
    gpu: Option<&'a Bdf>,
    line: Option<(u32, Option<String>)>,
    received_at: Stamp,
}

fn distinct_triggers(triggers: &[TriggerRec]) -> Vec<Distinct<'_>> {
    let mut keys: BTreeSet<(Option<&Bdf>, Option<u32>)> = BTreeSet::new();
    let mut out = Vec::new();
    for t in triggers {
        let line = line_pid(&t.kind);
        let gpu = t.gpu_bdf.as_ref();
        if keys.insert((gpu, line.as_ref().map(|(pid, _)| *pid))) {
            out.push(Distinct {
                gpu,
                line,
                received_at: t.received_at,
            });
        }
    }
    out
}

pub fn attribute(
    triggers: &[TriggerRec],
    pre: &[RingEntry],
    redactor: &Redactor,
) -> (Attribution, Vec<RedactionCount>) {
    let seen = collect_seen(pre);
    let last_ref = pre.iter().rposition(|e| fresh_procs(e).is_some());
    let builder = Builder {
        seen: &seen,
        last_ref,
        quarantined: quarantined_in(last_ref.map(|i| &pre[i])),
    };
    let mut merged: BTreeMap<CandidateKey, Candidate> = BTreeMap::new();
    let mut attributed: BTreeMap<Option<Bdf>, bool> = BTreeMap::new();
    let mut holder_cache: BTreeMap<Option<&Bdf>, BTreeMap<Key, Hold<'_>>> = BTreeMap::new();

    for t in distinct_triggers(triggers) {
        let gpu = t.gpu;
        let holders = holder_cache
            .entry(gpu)
            .or_insert_with(|| holders_for(pre, gpu));
        let confidence = if gpu.is_some() {
            Confidence::Correlation
        } else {
            Confidence::Deduced
        };
        let mut produced = false;

        if let Some((pid, name)) = t.line {
            produced = true;
            match builder.latest_key_for_pid(pid) {
                Some(key) => {
                    let hold = holders.get(&key);
                    if let Some(c) = builder.build(key, gpu, Confidence::LinePid, hold) {
                        merge(&mut merged, (key.0, key.1, gpu.cloned()), c);
                    }
                }
                None => {
                    let c = Candidate {
                        pid,
                        comm: name.unwrap_or_default(),
                        cmdline: Vec::new(),
                        env: None,
                        container_id: None,
                        pod_uid: None,
                        slurm_job_id: None,
                        slurm_step: None,
                        slurm_uid: None,
                        gpu_bdf: gpu.cloned(),
                        vram_bytes: None,
                        engines: None,
                        confidence: Confidence::LinePid,
                        via_mps: false,
                        first_seen: t.received_at,
                        last_seen: t.received_at,
                        exited_before_trigger: true,
                    };
                    merge(&mut merged, (pid, 0, gpu.cloned()), c);
                }
            }
        }

        for (key, hold) in holders.iter() {
            if let Some(c) = builder.build(*key, gpu, confidence, Some(hold)) {
                produced = true;
                merge(&mut merged, (key.0, key.1, gpu.cloned()), c);
            }
        }

        let entry = attributed.entry(gpu.cloned()).or_insert(false);
        *entry |= produced;
    }

    let mut candidates: Vec<Candidate> = merged.into_values().collect();
    candidates.sort_by_key(|c| {
        (
            rank(c.confidence),
            Reverse(c.last_seen.mono_us),
            Reverse(c.vram_bytes.unwrap_or(0)),
            c.pid,
        )
    });

    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for c in &mut candidates {
        let (argv, counts) = redactor.redact_cmdline(&c.cmdline);
        c.cmdline = argv;
        for r in counts {
            *totals.entry(r.rule).or_insert(0) += r.count;
        }
        if let Some(env) = &c.env {
            let (env, counts) = redactor.redact_env(env);
            c.env = Some(env);
            for r in counts {
                *totals.entry(r.rule).or_insert(0) += r.count;
            }
        }
    }
    let redactions = totals
        .into_iter()
        .map(|(rule, count)| RedactionCount { rule, count })
        .collect();

    let unattributed = attributed
        .into_iter()
        .filter(|(_, ok)| !ok)
        .map(|(gpu, _)| Unattributed {
            reason: if gpu.is_some() {
                NO_HOLDER_FOR_GPU
            } else {
                NO_HOLDER_ANY_GPU
            }
            .to_string(),
            gpu,
        })
        .collect();

    (
        Attribution {
            candidates,
            unattributed,
        },
        redactions,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::classify::{Bdf, TriggerKind};
    use crate::clock::Stamp;
    use crate::config::Config;
    use crate::core::ring::Phase;
    use crate::event::Part;
    use crate::scan::cgroup::ContainerRef;
    use crate::scan::devices::DevClass;
    use crate::scan::fdinfo::DrmUsage;
    use crate::scan::proc::{GpuHandle, GpuProcess, GpuRef, ProcSnapshot};
    use crate::schema::v1::{Confidence, Unattributed};

    const GPU_A: &str = "0000:0a:00.0";
    const GPU_B: &str = "0000:0b:00.0";

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn stamp(n: u64) -> Stamp {
        Stamp {
            mono_us: n * 1_000_000,
            wall_ms: n as i64 * 1000,
        }
    }

    fn handle(class: DevClass, gpu: GpuRef, link: &str, drm: Option<DrmUsage>) -> GpuHandle {
        GpuHandle {
            fd: 3,
            major: 195,
            minor: 0,
            class,
            link: link.to_string(),
            gpu,
            drm,
            skipped: None,
        }
    }

    fn gpu_handle(b: &str) -> GpuHandle {
        handle(DevClass::Nvidia, GpuRef::Bdf(bdf(b)), "/dev/nvidia0", None)
    }

    fn drm_handle(b: &str, vram: u64, engine_ns: u64) -> GpuHandle {
        let usage = DrmUsage {
            memory: BTreeMap::from([("vram".to_string(), vram)]),
            engines: BTreeMap::from([("gfx".to_string(), engine_ns)]),
            ..DrmUsage::default()
        };
        handle(
            DevClass::Drm,
            GpuRef::Bdf(bdf(b)),
            "/dev/dri/renderD128",
            Some(usage),
        )
    }

    fn ctl_handle() -> GpuHandle {
        handle(DevClass::Nvidia, GpuRef::AnyNvidia, "/dev/nvidiactl", None)
    }

    fn uvm_handle() -> GpuHandle {
        handle(
            DevClass::NvidiaUvm,
            GpuRef::AnyNvidia,
            "/dev/nvidia-uvm",
            None,
        )
    }

    fn proc_of(pid: u32, start: u64, comm: &str, handles: Vec<GpuHandle>) -> GpuProcess {
        GpuProcess {
            pid,
            start_time: start,
            comm: comm.to_string(),
            cmdline: Some(vec![format!("/usr/bin/{comm}"), "--arg".to_string()]),
            ppid: None,
            nspid: Vec::new(),
            env: None,
            container: ContainerRef {
                container_id: Some(format!("c{pid}")),
                pod_uid: Some(format!("p{pid}")),
                qos: None,
                cgroup_path: String::new(),
                ..ContainerRef::default()
            },
            handles,
            mps_server: false,
            state: 'S',
        }
    }

    fn holder(pid: u32, start: u64, gpu: &str) -> GpuProcess {
        proc_of(pid, start, "app", vec![gpu_handle(gpu)])
    }

    fn entry(seq: u64, procs: Vec<GpuProcess>) -> RingEntry {
        RingEntry {
            seq,
            at: stamp(seq),
            phase: Phase::Pre,
            procs: Part::Fresh {
                data: ProcSnapshot {
                    processes: procs,
                    skipped: Vec::new(),
                    errors: Vec::new(),
                },
                age_ms: 0,
            },
            nvidia: Part::Missing,
            ras: Part::Missing,
            telemetry: Part::Missing,
        }
    }

    fn stale_entry(seq: u64) -> RingEntry {
        RingEntry {
            seq,
            at: stamp(seq),
            phase: Phase::Pre,
            procs: Part::Stale { age_ms: 9000 },
            nvidia: Part::Missing,
            ras: Part::Missing,
            telemetry: Part::Missing,
        }
    }

    fn trigger(gpu: Option<&str>, pid: Option<u32>, name: Option<&str>) -> TriggerRec {
        TriggerRec {
            kind: TriggerKind::NvidiaXid {
                code: 79,
                pid,
                name: name.map(str::to_string),
            },
            code: Some(79),
            gpu_bdf: gpu.map(bdf),
            source: vec!["kmsg".to_string()],
            kmsg_seq: Some(1),
            kmsg_ts_usec: Some(1),
            received_at: stamp(10),
            event_time_us: 10_000_000,
            backfilled: false,
            raw: Vec::new(),
            class: None,
        }
    }

    fn redactor() -> Redactor {
        Redactor::new(&Config::default()).unwrap()
    }

    fn run(triggers: &[TriggerRec], pre: &[RingEntry]) -> Attribution {
        attribute(triggers, pre, &redactor()).0
    }

    fn pids(a: &Attribution) -> Vec<u32> {
        a.candidates.iter().map(|c| c.pid).collect()
    }

    #[test]
    fn line_pid_ranks_first() {
        let pre = vec![entry(1, vec![holder(101, 1, GPU_A), holder(100, 1, GPU_A)])];
        let a = run(&[trigger(Some(GPU_A), Some(100), None)], &pre);
        assert_eq!(a.candidates[0].pid, 100);
        assert_eq!(a.candidates[0].confidence, Confidence::LinePid);
        assert_eq!(a.candidates[1].pid, 101);
        assert_eq!(a.candidates[1].confidence, Confidence::Correlation);
        assert!(a.unattributed.is_empty());
    }

    #[test]
    fn correlation_for_gpu_holders() {
        let pre = vec![entry(
            1,
            vec![
                holder(100, 1, GPU_A),
                holder(101, 1, GPU_A),
                holder(102, 1, GPU_B),
            ],
        )];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(pids(&a), vec![100, 101]);
        assert!(
            a.candidates
                .iter()
                .all(|c| c.confidence == Confidence::Correlation)
        );
        assert_eq!(a.candidates[0].gpu_bdf, Some(bdf(GPU_A)));
        assert_eq!(a.candidates[0].container_id.as_deref(), Some("c100"));
        assert_eq!(a.candidates[0].pod_uid.as_deref(), Some("p100"));
    }

    #[test]
    fn deduced_when_gpu_unknown() {
        let pre = vec![entry(
            1,
            vec![
                holder(100, 1, GPU_A),
                holder(101, 1, GPU_B),
                proc_of(102, 1, "idle", Vec::new()),
            ],
        )];
        let a = run(&[trigger(None, None, None)], &pre);
        assert_eq!(pids(&a), vec![100, 101]);
        assert!(
            a.candidates
                .iter()
                .all(|c| c.confidence == Confidence::Deduced)
        );
        assert_eq!(a.candidates[0].gpu_bdf, Some(bdf(GPU_A)));
        assert_eq!(a.candidates[1].gpu_bdf, Some(bdf(GPU_B)));
    }

    #[test]
    fn gpu_bdf_none_for_non_bdf_handles() {
        let pre = vec![entry(
            1,
            vec![proc_of(100, 1, "app", vec![ctl_handle(), uvm_handle()])],
        )];
        let a = run(&[trigger(None, None, None)], &pre);
        assert_eq!(pids(&a), vec![100]);
        assert_eq!(a.candidates[0].gpu_bdf, None);
    }

    #[test]
    fn exited_process_kept() {
        let pre = vec![
            entry(1, vec![holder(100, 1, GPU_A)]),
            entry(2, vec![holder(100, 1, GPU_A)]),
            entry(3, vec![holder(100, 1, GPU_A)]),
            entry(4, vec![holder(101, 1, GPU_A)]),
        ];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        let gone = a.candidates.iter().find(|c| c.pid == 100).unwrap();
        let live = a.candidates.iter().find(|c| c.pid == 101).unwrap();
        assert!(gone.exited_before_trigger);
        assert_eq!(gone.first_seen, stamp(1));
        assert_eq!(gone.last_seen, stamp(3));
        assert!(!live.exited_before_trigger);
        assert_eq!(live.last_seen, stamp(4));
        assert_eq!(pids(&a), vec![101, 100]);
    }

    #[test]
    fn stale_last_entry_does_not_mark_exited() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)]), stale_entry(2)];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(pids(&a), vec![100]);
        assert!(!a.candidates[0].exited_before_trigger);
        assert_eq!(a.candidates[0].last_seen, stamp(1));
    }

    #[test]
    fn pid_reuse_is_two_candidates() {
        let pre = vec![
            entry(1, vec![holder(100, 5, GPU_A)]),
            entry(2, Vec::new()),
            entry(3, vec![holder(100, 9, GPU_A)]),
        ];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(a.candidates.len(), 2);
        assert_eq!(a.candidates[0].last_seen, stamp(3));
        assert!(!a.candidates[0].exited_before_trigger);
        assert_eq!(a.candidates[1].last_seen, stamp(1));
        assert!(a.candidates[1].exited_before_trigger);
    }

    #[test]
    fn unattributed_reason() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_B)])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert!(a.candidates.is_empty());
        assert_eq!(
            a.unattributed,
            vec![Unattributed {
                gpu: Some(bdf(GPU_A)),
                reason: "no process held this GPU in the pre-fault window".to_string(),
            }]
        );
    }

    #[test]
    fn unattributed_when_ring_empty_and_gpu_unknown() {
        let a = run(&[trigger(None, None, None)], &[]);
        assert!(a.candidates.is_empty());
        assert_eq!(a.unattributed.len(), 1);
        assert_eq!(a.unattributed[0].gpu, None);
    }

    #[test]
    fn no_triggers_gives_empty_attribution() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)])];
        let a = run(&[], &pre);
        assert!(a.candidates.is_empty());
        assert!(a.unattributed.is_empty());
    }

    #[test]
    fn mps_client_flagged() {
        let mut server = proc_of(200, 1, "nvidia-cuda-mps", vec![gpu_handle(GPU_A)]);
        server.mps_server = true;
        let client = proc_of(400, 1, "cuda-app", vec![ctl_handle(), uvm_handle()]);
        let pre = vec![entry(1, vec![server, client])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(pids(&a), vec![200, 400]);
        assert!(!a.candidates[0].via_mps);
        assert!(a.candidates[1].via_mps);
        assert_eq!(a.candidates[1].confidence, Confidence::Correlation);
        assert_eq!(a.candidates[1].gpu_bdf, None);
    }

    #[test]
    fn control_only_client_without_mps_server_is_not_a_holder() {
        let client = proc_of(400, 1, "cuda-app", vec![ctl_handle(), uvm_handle()]);
        let pre = vec![entry(1, vec![client])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert!(a.candidates.is_empty());
        assert_eq!(a.unattributed.len(), 1);
    }

    #[test]
    fn client_with_direct_handle_is_not_via_mps() {
        let mut server = proc_of(200, 1, "nvidia-cuda-mps", vec![gpu_handle(GPU_A)]);
        server.mps_server = true;
        let client = proc_of(400, 1, "cuda-app", vec![ctl_handle(), gpu_handle(GPU_A)]);
        let pre = vec![entry(1, vec![server, client])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert!(a.candidates.iter().all(|c| !c.via_mps));
    }

    #[test]
    fn line_pid_absent_from_ring_still_emitted() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)])];
        let a = run(&[trigger(Some(GPU_A), Some(999), Some("python"))], &pre);
        assert_eq!(pids(&a), vec![999, 100]);
        let ghost = &a.candidates[0];
        assert_eq!(ghost.confidence, Confidence::LinePid);
        assert_eq!(ghost.comm, "python");
        assert!(ghost.cmdline.is_empty());
        assert!(ghost.exited_before_trigger);
        assert_eq!(ghost.first_seen, stamp(10));
        assert_eq!(ghost.last_seen, stamp(10));
        assert_eq!(ghost.gpu_bdf, Some(bdf(GPU_A)));
        assert!(a.unattributed.is_empty());
    }

    #[test]
    fn line_pid_absent_without_name_has_empty_comm() {
        let a = run(&[trigger(Some(GPU_A), Some(999), None)], &[]);
        assert_eq!(pids(&a), vec![999]);
        assert_eq!(a.candidates[0].comm, "");
        assert!(a.unattributed.is_empty());
    }

    #[test]
    fn amd_process_info_comm_used_for_absent_pid() {
        let t = TriggerRec {
            kind: TriggerKind::AmdProcessInfo {
                pid: Some(77),
                comm: Some("blender".to_string()),
            },
            ..trigger(Some(GPU_A), None, None)
        };
        let a = run(&[t], &[]);
        assert_eq!(a.candidates[0].pid, 77);
        assert_eq!(a.candidates[0].comm, "blender");
    }

    #[test]
    fn triggers_merge_keeping_strongest_confidence() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A), holder(101, 1, GPU_A)])];
        let triggers = [
            trigger(Some(GPU_A), None, None),
            trigger(Some(GPU_A), Some(100), None),
            trigger(None, None, None),
        ];
        let a = run(&triggers, &pre);
        let got: Vec<(u32, Confidence)> =
            a.candidates.iter().map(|c| (c.pid, c.confidence)).collect();
        assert_eq!(
            got,
            vec![
                (100, Confidence::LinePid),
                (101, Confidence::Correlation),
                (100, Confidence::Deduced),
                (101, Confidence::Deduced),
            ]
        );
    }

    #[test]
    fn ranks_by_last_seen_then_vram_then_pid() {
        let pre = vec![
            entry(
                1,
                vec![
                    proc_of(300, 1, "old", vec![drm_handle(GPU_A, 999, 1)]),
                    proc_of(200, 1, "mid", vec![drm_handle(GPU_A, 10, 1)]),
                    proc_of(100, 1, "big", vec![drm_handle(GPU_A, 20, 1)]),
                    proc_of(150, 1, "big2", vec![drm_handle(GPU_A, 20, 1)]),
                ],
            ),
            entry(
                2,
                vec![
                    proc_of(200, 1, "mid", vec![drm_handle(GPU_A, 10, 1)]),
                    proc_of(100, 1, "big", vec![drm_handle(GPU_A, 20, 1)]),
                    proc_of(150, 1, "big2", vec![drm_handle(GPU_A, 20, 1)]),
                ],
            ),
        ];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(pids(&a), vec![100, 150, 200, 300]);
    }

    #[test]
    fn vram_and_engines_come_from_matching_handles() {
        let pre = vec![entry(
            1,
            vec![proc_of(
                100,
                1,
                "app",
                vec![
                    drm_handle(GPU_A, 100, 5),
                    drm_handle(GPU_A, 50, 7),
                    drm_handle(GPU_B, 7000, 9),
                ],
            )],
        )];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(a.candidates[0].vram_bytes, Some(150));
        assert_eq!(
            a.candidates[0].engines,
            Some(BTreeMap::from([("gfx".to_string(), 12)]))
        );
    }

    #[test]
    fn deduced_includes_process_that_closed_its_handles() {
        let pre = vec![
            entry(1, vec![holder(100, 1, GPU_A)]),
            entry(2, vec![proc_of(100, 1, "app", Vec::new())]),
        ];
        let a = run(&[trigger(None, None, None)], &pre);
        assert_eq!(pids(&a), vec![100]);
        assert_eq!(a.candidates[0].confidence, Confidence::Deduced);
        assert!(!a.candidates[0].exited_before_trigger);
    }

    #[test]
    fn gpu_data_comes_from_latest_holding_sighting() {
        let pre = vec![
            entry(
                1,
                vec![proc_of(100, 1, "app", vec![drm_handle(GPU_A, 100, 5)])],
            ),
            entry(2, vec![proc_of(100, 1, "app", Vec::new())]),
        ];
        let expected_engines = Some(BTreeMap::from([("gfx".to_string(), 5)]));
        for gpu in [Some(GPU_A), None] {
            let a = run(&[trigger(gpu, None, None)], &pre);
            let c = &a.candidates[0];
            assert_eq!(c.gpu_bdf, Some(bdf(GPU_A)));
            assert_eq!(c.vram_bytes, Some(100));
            assert_eq!(c.engines, expected_engines);
            assert!(!c.exited_before_trigger);
            assert_eq!(c.last_seen, stamp(2));
        }
    }

    #[test]
    fn gpu_data_is_per_trigger_gpu() {
        let pre = vec![
            entry(
                1,
                vec![proc_of(100, 1, "app", vec![drm_handle(GPU_A, 100, 5)])],
            ),
            entry(
                2,
                vec![proc_of(100, 1, "app", vec![drm_handle(GPU_B, 7, 1)])],
            ),
        ];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(a.candidates[0].vram_bytes, Some(100));
        assert_eq!(a.candidates[0].gpu_bdf, Some(bdf(GPU_A)));
        let b = run(&[trigger(Some(GPU_B), None, None)], &pre);
        assert_eq!(b.candidates[0].vram_bytes, Some(7));
    }

    #[test]
    fn vram_none_without_fdinfo() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert_eq!(a.candidates[0].vram_bytes, None);
        assert_eq!(a.candidates[0].engines, None);
    }

    #[test]
    fn cmdline_is_redacted_and_counted() {
        let mut p = holder(100, 1, GPU_A);
        p.cmdline = Some(vec![
            "/home/alice/venv/bin/python".to_string(),
            "--token".to_string(),
            "abc".to_string(),
        ]);
        let pre = vec![entry(1, vec![p])];
        let (a, counts) = attribute(&[trigger(Some(GPU_A), None, None)], &pre, &redactor());
        assert_eq!(
            a.candidates[0].cmdline,
            vec!["/home/<redacted>/venv/bin/python".to_string()]
        );
        assert_eq!(
            counts,
            vec![RedactionCount {
                rule: "home_path".to_string(),
                count: 1
            }]
        );
    }

    #[test]
    fn candidate_carries_slurm_fields_and_env() {
        let mut p = holder(100, 1, GPU_A);
        p.container.slurm_job_id = Some("4711".to_string());
        p.container.slurm_step = Some("batch".to_string());
        p.container.slurm_uid = Some(1000);
        p.env = Some(BTreeMap::from([
            ("RANK".to_string(), "3".to_string()),
            ("HF_TOKEN".to_string(), "abc".to_string()),
        ]));
        let pre = vec![entry(1, vec![p])];
        let (a, counts) = attribute(&[trigger(Some(GPU_A), None, None)], &pre, &redactor());
        let c = &a.candidates[0];
        assert_eq!(c.slurm_job_id.as_deref(), Some("4711"));
        assert_eq!(c.slurm_step.as_deref(), Some("batch"));
        assert_eq!(c.slurm_uid, Some(1000));
        let env = c.env.as_ref().unwrap();
        assert_eq!(env["RANK"], "3");
        assert_eq!(env["HF_TOKEN"], "<redacted>");
        assert!(counts.contains(&RedactionCount {
            rule: "secret_arg".to_string(),
            count: 1
        }));
    }

    #[test]
    fn candidate_without_slurm_or_env_has_none() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        let c = &a.candidates[0];
        assert_eq!((c.slurm_job_id.as_ref(), c.slurm_uid), (None, None));
        assert_eq!(c.env, None);
        let json = serde_json::to_string(c).unwrap();
        assert!(!json.contains("slurm") && !json.contains("env"), "{json}");
    }

    #[test]
    fn missing_cmdline_gives_empty_vec() {
        let mut p = holder(100, 1, GPU_A);
        p.cmdline = None;
        let pre = vec![entry(1, vec![p])];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert!(a.candidates[0].cmdline.is_empty());
    }

    #[test]
    fn one_process_on_two_faulted_gpus_is_one_candidate_per_gpu() {
        let pre = vec![entry(
            1,
            vec![proc_of(
                100,
                1,
                "app",
                vec![drm_handle(GPU_A, 100, 5), drm_handle(GPU_B, 7, 1)],
            )],
        )];
        let a = run(
            &[
                trigger(Some(GPU_A), None, None),
                trigger(Some(GPU_B), None, None),
            ],
            &pre,
        );
        assert_eq!(a.candidates.len(), 2, "{:?}", a.candidates);
        let on_a = a
            .candidates
            .iter()
            .find(|c| c.gpu_bdf == Some(bdf(GPU_A)))
            .unwrap();
        let on_b = a
            .candidates
            .iter()
            .find(|c| c.gpu_bdf == Some(bdf(GPU_B)))
            .unwrap();
        assert_eq!((on_a.pid, on_a.vram_bytes), (100, Some(100)));
        assert_eq!((on_b.pid, on_b.vram_bytes), (100, Some(7)));
        assert!(a.unattributed.is_empty());
    }

    #[test]
    fn same_pid_keeps_best_confidence_per_gpu() {
        let pre = vec![entry(
            1,
            vec![proc_of(
                100,
                1,
                "app",
                vec![gpu_handle(GPU_A), gpu_handle(GPU_B)],
            )],
        )];
        let a = run(
            &[
                trigger(Some(GPU_A), None, None),
                trigger(Some(GPU_B), Some(100), None),
            ],
            &pre,
        );
        let mut got: Vec<(Option<Bdf>, Confidence)> = a
            .candidates
            .iter()
            .map(|c| (c.gpu_bdf.clone(), c.confidence))
            .collect();
        got.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            got,
            vec![
                (Some(bdf(GPU_A)), Confidence::Correlation),
                (Some(bdf(GPU_B)), Confidence::LinePid),
            ]
        );
    }

    #[test]
    fn quarantined_pid_in_the_last_entry_is_not_exited() {
        let mut last = entry(2, vec![holder(101, 1, GPU_A)]);
        if let Part::Fresh { data, .. } = &mut last.procs {
            data.skipped.push("pid:100:1 quarantined".to_string());
        }
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)]), last];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        let stuck = a.candidates.iter().find(|c| c.pid == 100).unwrap();
        assert!(!stuck.exited_before_trigger);
        assert_eq!(stuck.last_seen, stamp(1));
    }

    #[test]
    fn quarantined_pid_with_another_start_time_still_exited() {
        let mut last = entry(2, Vec::new());
        if let Part::Fresh { data, .. } = &mut last.procs {
            data.skipped.push("pid:100:9 quarantined".to_string());
        }
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A)]), last];
        let a = run(&[trigger(Some(GPU_A), None, None)], &pre);
        assert!(a.candidates[0].exited_before_trigger);
    }

    #[test]
    fn holders_are_scanned_once_per_distinct_gpu_and_line_pid() {
        let pre = vec![entry(1, vec![holder(100, 1, GPU_A), holder(101, 1, GPU_B)])];
        let mut triggers = Vec::new();
        for _ in 0..50 {
            triggers.push(trigger(Some(GPU_A), None, None));
            triggers.push(trigger(Some(GPU_B), Some(101), None));
        }
        HOLDER_SCANS.with(|n| n.set(0));
        let a = run(&triggers, &pre);
        assert_eq!(HOLDER_SCANS.with(std::cell::Cell::get), 2);
        assert_eq!(pids(&a), vec![101, 100]);
    }
}
