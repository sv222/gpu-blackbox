use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ContainerRef {
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
    pub qos: Option<String>,
    pub cgroup_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slurm_uid: Option<u32>,
}

#[derive(Default)]
struct SlurmRef {
    job_id: Option<String>,
    step: Option<String>,
    uid: Option<u32>,
}

const MAX_JOB_ID_LEN: usize = 12;
const MAX_STEP_LEN: usize = 32;

fn is_slurm_root(seg: &str) -> bool {
    seg.starts_with("slurm") || seg.contains("_slurmstepd")
}

fn is_step_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_STEP_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_slurm(path: &str) -> SlurmRef {
    let mut out = SlurmRef::default();
    let mut in_slurm = false;
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if !in_slurm {
            in_slurm = is_slurm_root(seg);
            continue;
        }
        if out.job_id.is_none() {
            if let Some(uid) = seg.strip_prefix("uid_").and_then(|u| u.parse().ok()) {
                out.uid = Some(uid);
            } else if let Some(id) = seg.strip_prefix("job_").filter(|id| {
                !id.is_empty()
                    && id.len() <= MAX_JOB_ID_LEN
                    && id.bytes().all(|b| b.is_ascii_digit())
            }) {
                out.job_id = Some(id.to_string());
            }
        } else {
            if let Some(step) = seg.strip_prefix("step_").filter(|s| is_step_name(s)) {
                out.step = Some(step.to_string());
            }
            break;
        }
    }
    if out.job_id.is_none() {
        return SlurmRef::default();
    }
    out
}

struct Entry<'a> {
    controllers: &'a str,
    path: &'a str,
}

fn entries(text: &str) -> Vec<Entry<'_>> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.splitn(3, ':');
            let id = it.next()?;
            let controllers = it.next()?;
            let path = it.next()?;
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Entry { controllers, path })
        })
        .collect()
}

fn pick_path(text: &str) -> String {
    let all = entries(text);
    let unified = all.iter().find(|e| e.controllers.is_empty());
    let memory = || {
        all.iter()
            .find(|e| e.controllers.split(',').any(|c| c == "memory"))
    };
    let cpu = || {
        all.iter().find(|e| {
            e.controllers
                .split(',')
                .any(|c| c == "cpu" || c == "cpuacct")
        })
    };
    let names_a_workload = |e: &&Entry<'_>| {
        e.path.contains("kubepods")
            || e.path.split(['/', '-', '.']).any(is_hex64)
            || names_a_pod(e.path)
    };
    let not_root = |e: &&Entry<'_>| e.path != "/" && !e.path.is_empty();
    all.iter()
        .find(|e| names_a_workload(e) && e.controllers.is_empty())
        .or_else(|| all.iter().find(names_a_workload))
        .or_else(|| unified.filter(not_root))
        .or_else(|| memory().filter(not_root))
        .or_else(|| cpu().filter(not_root))
        .or(unified)
        .or_else(memory)
        .or_else(cpu)
        .map(|e| e.path.to_string())
        .unwrap_or_default()
}

fn names_a_pod(path: &str) -> bool {
    path.split('/').any(|seg| {
        let seg = seg
            .strip_suffix(".slice")
            .or_else(|| seg.strip_suffix(".scope"))
            .unwrap_or(seg);
        seg.strip_prefix("pod").is_some_and(is_uid)
    })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_uid(s: &str) -> bool {
    s.len() >= 8
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
}

pub fn parse_cgroup(text: &str) -> ContainerRef {
    let path = pick_path(text);
    let mut container_id = None;
    let mut pod_uid = None;
    let mut qos = None;
    for seg in path.split('/') {
        let seg = seg
            .strip_suffix(".slice")
            .or_else(|| seg.strip_suffix(".scope"))
            .unwrap_or(seg);
        if let Some(uid) = seg.strip_prefix("pod").filter(|u| is_uid(u)) {
            pod_uid = Some(uid.replace('_', "-"));
        } else if let Some((_, uid)) = seg
            .rsplit_once("-pod")
            .filter(|(p, u)| p.starts_with("kubepods") && is_uid(u))
        {
            pod_uid = Some(uid.replace('_', "-"));
        }
        match seg {
            "kubepods-burstable" | "burstable" => qos = Some("burstable".to_string()),
            "kubepods-besteffort" | "besteffort" => qos = Some("besteffort".to_string()),
            _ => {}
        }
        let candidate = seg.rsplit('-').next().unwrap_or(seg);
        if is_hex64(candidate) {
            container_id = Some(candidate.to_ascii_lowercase());
        }
    }
    if pod_uid.is_some() && qos.is_none() {
        qos = Some("guaranteed".to_string());
    }
    let slurm = parse_slurm(&path);
    ContainerRef {
        container_id,
        pod_uid,
        qos,
        cgroup_path: path,
        slurm_job_id: slurm.job_id,
        slurm_step: slurm.step,
        slurm_uid: slurm.uid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_hybrid_host_reads_the_pod_from_the_v1_lines_when_the_unified_line_is_the_root() {
        let id = "a".repeat(64);
        let text = format!(
            "12:memory:/kubepods/burstable/pod1a2b3c4d-0000-1111-2222-333344445555/{id}\n1:name=systemd:/kubepods/burstable/pod1a2b3c4d-0000-1111-2222-333344445555/{id}\n0::/\n"
        );
        let got = parse_cgroup(&text);
        assert_eq!(got.container_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            got.pod_uid.as_deref(),
            Some("1a2b3c4d-0000-1111-2222-333344445555")
        );
        assert_eq!(got.qos.as_deref(), Some("burstable"));
    }

    #[test]
    fn a_hybrid_host_with_a_systemd_unified_line_keeps_the_workload_line() {
        let id = "b".repeat(64);
        let text = format!("5:memory:/docker/{id}\n0::/system.slice/containerd.service\n");
        assert_eq!(
            parse_cgroup(&text).container_id.as_deref(),
            Some(id.as_str())
        );
    }

    #[test]
    fn a_podman_service_path_is_not_taken_for_a_pod() {
        let id = "c".repeat(64);
        let text = format!("0::/system.slice/podman.service\n5:memory:/docker/{id}\n");
        let got = parse_cgroup(&text);
        assert_eq!(got.container_id.as_deref(), Some(id.as_str()));
        assert_eq!(got.cgroup_path, format!("/docker/{id}"));
    }

    #[test]
    fn a_cgroupfs_pod_segment_still_names_a_workload() {
        let id = "d".repeat(64);
        let text = format!(
            "0::/pod1a2b3c4d-0000-1111-2222-333344445555/{id}\n1:name=systemd:/system.slice/podman.service\n"
        );
        let got = parse_cgroup(&text);
        assert_eq!(
            got.pod_uid.as_deref(),
            Some("1a2b3c4d-0000-1111-2222-333344445555")
        );
    }

    #[test]
    fn cgroup_v2_containerd() {
        let t = format!(
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b3c4d_5e6f_7a8b_9c0d_1e2f3a4b5c6d.slice/cri-containerd-{ID}.scope\n"
        );
        let r = parse_cgroup(&t);
        assert_eq!(
            r.pod_uid.as_deref(),
            Some("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d")
        );
        assert_eq!(r.qos.as_deref(), Some("burstable"));
        assert_eq!(r.container_id.as_deref(), Some(ID));
        assert!(r.cgroup_path.starts_with("/kubepods.slice/"));
    }

    #[test]
    fn cgroup_v1_cgroupfs() {
        let uid = "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d";
        let t = format!("12:cpu,cpuacct:/other\n11:memory:/kubepods/besteffort/pod{uid}/{ID}\n");
        let r = parse_cgroup(&t);
        assert_eq!(r.qos.as_deref(), Some("besteffort"));
        assert_eq!(r.pod_uid.as_deref(), Some(uid));
        assert_eq!(r.container_id.as_deref(), Some(ID));
    }

    #[test]
    fn cgroup_v1_cpu_fallback() {
        let r = parse_cgroup(&format!("4:cpu,cpuacct:/docker/{ID}\n3:pids:/x\n"));
        assert_eq!(r.container_id.as_deref(), Some(ID));
    }

    #[test]
    fn cgroup_guaranteed_pod() {
        let uid = "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d";
        let r = parse_cgroup(&format!("0::/kubepods/pod{uid}/{ID}\n"));
        assert_eq!(r.qos.as_deref(), Some("guaranteed"));
        assert_eq!(r.pod_uid.as_deref(), Some(uid));
    }

    #[test]
    fn cgroup_docker_v2() {
        let r = parse_cgroup(&format!("0::/system.slice/docker-{ID}.scope\n"));
        assert_eq!(r.container_id.as_deref(), Some(ID));
        assert_eq!(r.pod_uid, None);
        assert_eq!(r.qos, None);
    }

    #[test]
    fn cgroup_host_process() {
        let r = parse_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n");
        assert_eq!(r.container_id, None);
        assert_eq!(r.pod_uid, None);
        assert_eq!(r.qos, None);
        assert_eq!(r.cgroup_path, "/user.slice/user-1000.slice/session-3.scope");
    }

    #[test]
    fn cgroup_garbage() {
        let r = parse_cgroup("junk\n::\n\n");
        assert_eq!(r, ContainerRef::default());
    }

    fn slurm(path_line: &str) -> (Option<String>, Option<String>, Option<u32>) {
        let r = parse_cgroup(path_line);
        (r.slurm_job_id, r.slurm_step, r.slurm_uid)
    }

    fn some(
        job: &str,
        step: Option<&str>,
        uid: Option<u32>,
    ) -> (Option<String>, Option<String>, Option<u32>) {
        (Some(job.to_string()), step.map(str::to_string), uid)
    }

    #[test]
    fn slurm_v2_numeric_step() {
        let t = "0::/system.slice/slurmstepd.scope/job_4711/step_0/user/task_3\n";
        assert_eq!(slurm(t), some("4711", Some("0"), None));
    }

    #[test]
    fn slurm_v2_batch_and_extern_and_interactive() {
        for step in ["batch", "extern", "interactive"] {
            let t = format!("0::/system.slice/slurmstepd.scope/job_88/step_{step}/slurm/task_0\n");
            assert_eq!(slurm(&t), some("88", Some(step), None), "{step}");
        }
    }

    #[test]
    fn slurm_v2_node_prefixed_scope() {
        let t = "0::/system.slice/gpu01_slurmstepd.scope/job_12/step_batch/user/task_0\n";
        assert_eq!(slurm(t), some("12", Some("batch"), None));
    }

    #[test]
    fn slurm_v1_with_uid() {
        let t = "11:memory:/slurm/uid_1000/job_4711/step_2/task_1\n3:cpu,cpuacct:/slurm/uid_1000/job_4711/step_2/task_1\n";
        assert_eq!(slurm(t), some("4711", Some("2"), Some(1000)));
    }

    #[test]
    fn slurm_v1_node_named_root() {
        let t = "4:memory:/slurm_gpu01/uid_501/job_9/step_extern\n";
        assert_eq!(slurm(t), some("9", Some("extern"), Some(501)));
    }

    #[test]
    fn slurm_job_without_step() {
        let t = "0::/system.slice/slurmstepd.scope/job_5\n";
        assert_eq!(slurm(t), some("5", None, None));
    }

    #[test]
    fn slurm_job_cgroup_keeps_cgroup_path() {
        let r = parse_cgroup("0::/system.slice/slurmstepd.scope/job_5/step_1/user/task_0\n");
        assert_eq!(
            r.cgroup_path,
            "/system.slice/slurmstepd.scope/job_5/step_1/user/task_0"
        );
        assert_eq!(r.container_id, None);
        assert_eq!(r.pod_uid, None);
    }

    #[test]
    fn non_slurm_paths_give_none() {
        for t in [
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            "0::/system.slice/job_5/step_1\n",
            "0::/user.slice/job_7/step_0\n",
            "11:memory:/uid_1000/job_4711/step_0\n",
            "0::/system.slice/slurmstepd.scope/job_abc/step_0\n",
            "0::/system.slice/slurmstepd.scope/job_/step_0\n",
            "0::/system.slice/slurmstepd.scope\n",
            "0::/system.slice/slurmd.service\n",
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b3c4d_5e6f_7a8b_9c0d_1e2f3a4b5c6d.slice\n",
        ] {
            assert_eq!(slurm(t), (None, None, None), "{t}");
        }
    }

    #[test]
    fn slurm_bad_uid_and_step_are_dropped() {
        let t = "4:memory:/slurm/uid_x/job_3/step_a b/task_0\n";
        assert_eq!(slurm(t), some("3", None, None));
        let t = "4:memory:/slurm/uid_99999999999/job_3/step_1\n";
        assert_eq!(slurm(t), some("3", Some("1"), None));
    }
}
