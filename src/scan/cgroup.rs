use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ContainerRef {
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
    pub qos: Option<String>,
    pub cgroup_path: String,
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
    unified
        .or_else(memory)
        .or_else(cpu)
        .map(|e| e.path.to_string())
        .unwrap_or_default()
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
    ContainerRef {
        container_id,
        pod_uid,
        qos,
        cgroup_path: path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
}
