use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io;

use serde::{Deserialize, Serialize};

use crate::classify::bdf::Bdf;
use crate::fs::RootFs;
use crate::quarantine::{InFlight, Quarantine, Target};
use crate::scan::cgroup::{ContainerRef, parse_cgroup};
use crate::scan::devices::{DevClass, Majors};
use crate::scan::fdinfo::{DrmUsage, parse_fdinfo};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GpuRef {
    Bdf(Bdf),
    AnyNvidia,
    AnyAmd,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GpuHandle {
    pub fd: u32,
    pub major: u32,
    pub minor: u32,
    pub class: DevClass,
    pub link: String,
    pub gpu: GpuRef,
    pub drm: Option<DrmUsage>,
    pub skipped: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GpuProcess {
    pub pid: u32,
    pub start_time: u64,
    pub comm: String,
    pub cmdline: Option<Vec<String>>,
    pub ppid: Option<u32>,
    pub nspid: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    pub container: ContainerRef,
    pub handles: Vec<GpuHandle>,
    pub mps_server: bool,
    pub state: char,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ProcSnapshot {
    pub processes: Vec<GpuProcess>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

pub type EnvCache = BTreeMap<(u32, u64), Option<BTreeMap<String, String>>>;

pub struct ScanCtx<'a> {
    pub fs: &'a dyn RootFs,
    pub majors: &'a Majors,
    pub nvidia_minors: &'a BTreeMap<u32, Bdf>,
    pub quarantine: &'a Quarantine,
    pub inflight: &'a InFlight,
    pub cmdline_cache: &'a mut BTreeMap<(u32, u64), Option<Vec<String>>>,
    pub env_allowlist: &'a [String],
    pub env_cache: &'a mut EnvCache,
    pub read_cap: usize,
}

const MPS_SERVER: &str = "nvidia-cuda-mps-server";
const COMM_LEN: usize = 15;

fn parse_stat(text: &str) -> Option<(char, u64)> {
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let start_time = fields.nth(18)?.parse().ok()?;
    Some((state, start_time))
}

fn parse_status(text: &str) -> (Option<u32>, Vec<u32>) {
    let mut ppid = None;
    let mut nspid = Vec::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("PPid:") {
            ppid = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix("NSpid:") {
            nspid = value
                .split_ascii_whitespace()
                .filter_map(|n| n.parse().ok())
                .collect();
        }
    }
    (ppid, nspid)
}

fn is_mps_server(comm: &str, cmdline: Option<&[String]>) -> bool {
    if comm == MPS_SERVER {
        return true;
    }
    if comm != &MPS_SERVER[..COMM_LEN] {
        return false;
    }
    cmdline
        .and_then(|argv| argv.first())
        .is_some_and(|argv0| argv0.rsplit('/').next() == Some(MPS_SERVER))
}

fn note_error(errors: &mut Vec<String>, path: &str, e: &io::Error) {
    if e.kind() != io::ErrorKind::NotFound {
        errors.push(format!("{path}: {e}"));
    }
}

fn read_text(fs: &dyn RootFs, path: &str, cap: usize, errors: &mut Vec<String>) -> Option<String> {
    match fs.read_to_string(path, cap) {
        Ok(text) => Some(text),
        Err(e) => {
            note_error(errors, path, &e);
            None
        }
    }
}

fn read_cmdline(
    fs: &dyn RootFs,
    pid: u32,
    cap: usize,
    errors: &mut Vec<String>,
) -> Option<Vec<String>> {
    let path = format!("/proc/{pid}/cmdline");
    match fs.read_bytes(&path, cap) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.trim_end_matches('\0');
            if text.is_empty() {
                Some(Vec::new())
            } else {
                Some(text.split('\0').map(str::to_string).collect())
            }
        }
        Err(e) => {
            note_error(errors, &path, &e);
            None
        }
    }
}

fn read_env(
    fs: &dyn RootFs,
    pid: u32,
    cap: usize,
    allow: &[String],
    errors: &mut Vec<String>,
) -> Option<BTreeMap<String, String>> {
    let path = format!("/proc/{pid}/environ");
    let bytes = match fs.read_bytes(&path, cap) {
        Ok(bytes) => bytes,
        Err(e) => {
            note_error(errors, &path, &e);
            return None;
        }
    };
    let mut env = BTreeMap::new();
    for item in bytes.split(|b| *b == 0) {
        let Some(eq) = item.iter().position(|b| *b == b'=') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&item[..eq]) else {
            continue;
        };
        if allow.iter().any(|k| k == key) {
            let value = String::from_utf8_lossy(&item[eq + 1..]).into_owned();
            env.entry(key.to_string()).or_insert(value);
        }
    }
    if env.is_empty() { None } else { Some(env) }
}

fn list_pids(fs: &dyn RootFs, errors: &mut Vec<String>) -> Vec<u32> {
    let names = match fs.read_dir("/proc") {
        Ok(names) => names,
        Err(e) => {
            note_error(errors, "/proc", &e);
            return Vec::new();
        }
    };
    let mut pids: Vec<u32> = names
        .iter()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|n| n.parse().ok())
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn own_pid(fs: &dyn RootFs) -> Option<u32> {
    fs.read_link("/proc/self").ok()?.trim().parse().ok()
}

const OBSERVER_COMM: &str = "gpu-blackbox";
const DAEMON_SUBCOMMAND: &str = "run";
const DELETED_SUFFIX: &str = " (deleted)";

struct OwnIdentity {
    pid_ns: Option<String>,
    root_id: Option<(u64, u64)>,
    exe_id: Option<(u64, u64)>,
    exe_path: Option<String>,
}

impl OwnIdentity {
    fn read(fs: &dyn RootFs) -> Self {
        OwnIdentity {
            pid_ns: fs.read_link("/proc/self/ns/pid").ok(),
            root_id: fs.stat_file_id("/proc/self/root").ok(),
            exe_id: fs.stat_file_id("/proc/self/exe").ok(),
            exe_path: fs
                .read_link("/proc/self/exe")
                .ok()
                .map(|link| strip_deleted(&link).to_string()),
        }
    }
}

fn strip_deleted(link: &str) -> &str {
    link.strip_suffix(DELETED_SUFFIX).unwrap_or(link)
}

fn is_this_daemon(
    fs: &dyn RootFs,
    own: &OwnIdentity,
    pid: u32,
    cmdline: impl FnOnce() -> Option<Vec<String>>,
) -> bool {
    let Some(own_ns) = own.pid_ns.as_deref() else {
        return false;
    };
    match fs.read_link(&format!("/proc/{pid}/ns/pid")) {
        Ok(ns) if ns == own_ns => {}
        _ => return false,
    }
    let exe = format!("/proc/{pid}/exe");
    if let (Some(own_id), Ok(id)) = (own.exe_id, fs.stat_file_id(&exe))
        && own_id == id
    {
        return true;
    }
    let Some(own_root) = own.root_id else {
        return false;
    };
    match fs.stat_file_id(&format!("/proc/{pid}/root")) {
        Ok(root) if root == own_root => {}
        _ => return false,
    }
    let Ok(link) = fs.read_link(&exe) else {
        return false;
    };
    let Some(path) = link.strip_suffix(DELETED_SUFFIX) else {
        return false;
    };
    own.exe_path.as_deref() == Some(path)
        && cmdline().is_some_and(|argv| argv.get(1).map(String::as_str) == Some(DAEMON_SUBCOMMAND))
}

fn cached_cmdline(
    ctx: &mut ScanCtx<'_>,
    pid: u32,
    start_time: u64,
    errors: &mut Vec<String>,
) -> Option<Vec<String>> {
    let key = (pid, start_time);
    if let Some(cached) = ctx.cmdline_cache.get(&key) {
        return cached.clone();
    }
    let read = read_cmdline(ctx.fs, pid, ctx.read_cap, errors);
    ctx.cmdline_cache.insert(key, read.clone());
    read
}

fn collect_handles(ctx: &ScanCtx<'_>, pid: u32, errors: &mut Vec<String>) -> Vec<GpuHandle> {
    let dir = format!("/proc/{pid}/fd");
    let names = match ctx.fs.read_dir(&dir) {
        Ok(names) => names,
        Err(e) => {
            note_error(errors, &dir, &e);
            return Vec::new();
        }
    };
    let mut fds: Vec<u32> = names.iter().filter_map(|n| n.parse().ok()).collect();
    if !fds.is_sorted() {
        fds.sort_unstable();
    }
    let mut handles = Vec::new();
    let mut path = String::with_capacity(dir.len() + 12);
    for fd in fds {
        path.clear();
        let _ = write!(path, "{dir}/{fd}");
        let link = match ctx.fs.read_link(&path) {
            Ok(link) => link,
            Err(e) => {
                note_error(errors, &path, &e);
                continue;
            }
        };
        if !link.starts_with("/dev/") {
            continue;
        }
        let (major, minor) = match ctx.fs.stat_rdev(&path) {
            Ok(Some(rdev)) => rdev,
            Ok(None) => continue,
            Err(e) => {
                note_error(errors, &path, &e);
                continue;
            }
        };
        let Some(class) = ctx.majors.class_of(major) else {
            continue;
        };
        handles.push(GpuHandle {
            fd,
            major,
            minor,
            class,
            link,
            gpu: GpuRef::Unknown,
            drm: None,
            skipped: None,
        });
    }
    handles
}

fn drm_gpu(ctx: &ScanCtx<'_>, minor: u32) -> GpuRef {
    let path = format!("/sys/dev/char/{}:{minor}/device", ctx.majors.drm);
    ctx.fs
        .read_link(&path)
        .ok()
        .and_then(|target| {
            let name = target.trim_end_matches('/').rsplit('/').next()?.to_string();
            Bdf::parse(&name)
        })
        .map_or(GpuRef::Unknown, GpuRef::Bdf)
}

fn resolve_gpu(ctx: &ScanCtx<'_>, h: &GpuHandle, drm_cache: &mut BTreeMap<u32, GpuRef>) -> GpuRef {
    match h.class {
        DevClass::Nvidia => ctx
            .nvidia_minors
            .get(&h.minor)
            .map_or(GpuRef::AnyNvidia, |bdf| GpuRef::Bdf(bdf.clone())),
        DevClass::NvidiaUvm | DevClass::NvidiaCaps => GpuRef::AnyNvidia,
        DevClass::Kfd => GpuRef::AnyAmd,
        DevClass::Drm => drm_cache
            .entry(h.minor)
            .or_insert_with(|| drm_gpu(ctx, h.minor))
            .clone(),
    }
}

fn fill_handles(
    ctx: &ScanCtx<'_>,
    pid_target: &Target,
    handles: Vec<GpuHandle>,
    drm_cache: &mut BTreeMap<u32, GpuRef>,
    errors: &mut Vec<String>,
) -> Vec<GpuHandle> {
    let Target::Pid { pid, .. } = *pid_target else {
        return handles;
    };
    let mut seen_clients: BTreeSet<(Option<String>, u64)> = BTreeSet::new();
    let mut kept = Vec::with_capacity(handles.len());
    for mut handle in handles {
        handle.gpu = resolve_gpu(ctx, &handle, drm_cache);
        if handle.class != DevClass::Drm {
            kept.push(handle);
            continue;
        }
        let gpu_target = match &handle.gpu {
            GpuRef::Bdf(bdf) => Some(Target::Gpu(bdf.clone())),
            _ => None,
        };
        if let Some(target) = &gpu_target {
            if ctx.quarantine.contains(target) {
                handle.skipped = Some("quarantined".to_string());
                kept.push(handle);
                continue;
            }
            ctx.inflight.set(target.clone());
        }
        let path = format!("/proc/{pid}/fdinfo/{}", handle.fd);
        let read = ctx.fs.read_to_string(&path, ctx.read_cap);
        if gpu_target.is_some() {
            ctx.inflight.set(pid_target.clone());
        }
        match read {
            Ok(text) => {
                let usage = parse_fdinfo(&text);
                if let Some(id) = usage.client_id
                    && !seen_clients.insert((usage.driver.clone(), id))
                {
                    continue;
                }
                handle.drm = Some(usage);
            }
            Err(e) => note_error(errors, &path, &e),
        }
        kept.push(handle);
    }
    kept
}

pub fn scan_processes(ctx: &mut ScanCtx<'_>) -> ProcSnapshot {
    let fs = ctx.fs;
    let cap = ctx.read_cap;
    let mut snap = ProcSnapshot::default();
    let mut live: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut drm_cache: BTreeMap<u32, GpuRef> = BTreeMap::new();
    let own = own_pid(fs);
    let mut own_identity: Option<OwnIdentity> = None;
    for pid in list_pids(fs, &mut snap.errors) {
        if Some(pid) == own {
            continue;
        }
        ctx.inflight.clear();
        let stat_path = format!("/proc/{pid}/stat");
        let Some(stat) = read_text(fs, &stat_path, cap, &mut snap.errors) else {
            continue;
        };
        let Some((state, start_time)) = parse_stat(&stat) else {
            snap.errors.push(format!("{stat_path}: unparsable"));
            continue;
        };
        live.insert((pid, start_time));
        let target = Target::Pid {
            pid,
            start: start_time,
        };
        if ctx.quarantine.contains(&target) {
            snap.skipped.push(format!("{target} quarantined"));
            continue;
        }
        ctx.inflight.set(target.clone());
        let handles = collect_handles(ctx, pid, &mut snap.errors);
        if handles.is_empty() {
            continue;
        }
        let handles = fill_handles(ctx, &target, handles, &mut drm_cache, &mut snap.errors);
        let comm = read_text(fs, &format!("/proc/{pid}/comm"), cap, &mut snap.errors)
            .map(|s| s.trim_end().to_string())
            .unwrap_or_default();
        if comm == OBSERVER_COMM {
            let own = own_identity.get_or_insert_with(|| OwnIdentity::read(fs));
            let cmdline = || cached_cmdline(ctx, pid, start_time, &mut snap.errors);
            if is_this_daemon(fs, own, pid, cmdline) {
                continue;
            }
        }
        let (ppid, nspid) = read_text(fs, &format!("/proc/{pid}/status"), cap, &mut snap.errors)
            .map(|t| parse_status(&t))
            .unwrap_or_default();
        let container = read_text(fs, &format!("/proc/{pid}/cgroup"), cap, &mut snap.errors)
            .map(|t| parse_cgroup(&t))
            .unwrap_or_default();
        let key = (pid, start_time);
        let cmdline = cached_cmdline(ctx, pid, start_time, &mut snap.errors);
        let env = if ctx.env_allowlist.is_empty() {
            None
        } else {
            match ctx.env_cache.get(&key) {
                Some(cached) => cached.clone(),
                None => {
                    ctx.inflight.set(target.clone());
                    let read = read_env(fs, pid, cap, ctx.env_allowlist, &mut snap.errors);
                    ctx.env_cache.insert(key, read.clone());
                    read
                }
            }
        };
        let mps_server = is_mps_server(&comm, cmdline.as_deref());
        snap.processes.push(GpuProcess {
            pid,
            start_time,
            comm,
            cmdline,
            ppid,
            nspid,
            env,
            container,
            handles,
            mps_server,
            state,
        });
    }
    ctx.inflight.clear();
    ctx.cmdline_cache.retain(|key, _| live.contains(key));
    ctx.env_cache.retain(|key, _| live.contains(key));
    snap
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::policy::QuarantineScope;
    use crate::clock::Stamp;
    use crate::fs::{FixtureFs, RealFs};
    use crate::quarantine::{QEntry, Target};
    use crate::scan::devices::parse_proc_devices;
    use nix::time::{ClockId, clock_gettime};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tempfile::TempDir;

    const READ_CAP: usize = 65536;

    fn basic_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/scenarios/_shared/roots/basic")
    }

    fn bdf(s: &str) -> Bdf {
        Bdf::parse(s).unwrap()
    }

    fn nvidia_minors() -> BTreeMap<u32, Bdf> {
        BTreeMap::from([(0, bdf("0000:0a:00.0")), (3, bdf("0000:0b:00.0"))])
    }

    struct Env {
        fs: FixtureFs,
        majors: Majors,
        minors: BTreeMap<u32, Bdf>,
        quarantine: Quarantine,
        inflight: InFlight,
        cache: BTreeMap<(u32, u64), Option<Vec<String>>>,
        env_allow: Vec<String>,
        env_cache: EnvCache,
    }

    impl Env {
        fn new() -> Self {
            let fs = FixtureFs::new(basic_root());
            let majors = parse_proc_devices(&fs.read_to_string("/proc/devices", 4096).unwrap());
            Env {
                fs,
                majors,
                minors: nvidia_minors(),
                quarantine: Quarantine::new(),
                inflight: InFlight::new(),
                cache: BTreeMap::new(),
                env_allow: Vec::new(),
                env_cache: BTreeMap::new(),
            }
        }

        fn scan(&mut self) -> ProcSnapshot {
            let mut ctx = ScanCtx {
                fs: &self.fs,
                majors: &self.majors,
                nvidia_minors: &self.minors,
                quarantine: &self.quarantine,
                inflight: &self.inflight,
                cmdline_cache: &mut self.cache,
                env_allowlist: &self.env_allow,
                env_cache: &mut self.env_cache,
                read_cap: READ_CAP,
            };
            scan_processes(&mut ctx)
        }
    }

    fn proc_of(snap: &ProcSnapshot, pid: u32) -> &GpuProcess {
        snap.processes.iter().find(|p| p.pid == pid).unwrap()
    }

    fn quarantine_entry(scope: QuarantineScope) -> QEntry {
        QEntry {
            reason: "test".into(),
            scope,
            since: Stamp {
                mono_us: 1,
                wall_ms: 1,
            },
            incident: None,
        }
    }

    #[test]
    fn finds_gpu_processes_only() {
        let mut env = Env::new();
        let snap = env.scan();
        let pids: Vec<u32> = snap.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![100, 200, 400]);
        assert!(snap.skipped.is_empty());
        assert!(snap.errors.is_empty(), "{:?}", snap.errors);
    }

    #[test]
    fn process_fields_come_from_proc_files() {
        let mut env = Env::new();
        let snap = env.scan();
        let p = proc_of(&snap, 100);
        assert_eq!(p.start_time, 123456);
        assert_eq!(p.state, 'S');
        assert_eq!(p.comm, "python3");
        assert_eq!(
            p.cmdline,
            Some(vec![
                "python3".to_string(),
                "train.py".to_string(),
                "--epochs".to_string(),
                "10".to_string()
            ])
        );
        assert_eq!(p.ppid, Some(1));
        assert_eq!(p.nspid, vec![100, 7]);
        assert_eq!(
            p.container.pod_uid.as_deref(),
            Some("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d")
        );
        assert!(p.container.container_id.is_some());
        assert!(!p.mps_server);
        assert_eq!(proc_of(&snap, 400).state, 'D');
    }

    #[test]
    fn drm_handle_maps_to_bdf_and_parses_fdinfo() {
        let mut env = Env::new();
        let snap = env.scan();
        let h = &proc_of(&snap, 100).handles[0];
        assert_eq!(h.fd, 3);
        assert_eq!((h.major, h.minor), (226, 128));
        assert_eq!(h.class, DevClass::Drm);
        assert_eq!(h.link, "/dev/dri/renderD128");
        assert_eq!(h.gpu, GpuRef::Bdf(bdf("0000:03:00.0")));
        assert_eq!(h.skipped, None);
        let drm = h.drm.as_ref().unwrap();
        assert_eq!(drm.client_id, Some(17));
        assert_eq!(drm.memory["vram"], 1048576);
    }

    #[test]
    fn dedups_same_client_id() {
        let mut env = Env::new();
        let snap = env.scan();
        let handles = &proc_of(&snap, 100).handles;
        assert_eq!(handles.len(), 1);
        assert!(handles[0].drm.is_some());
    }

    #[test]
    fn mps_server_marked() {
        let mut env = Env::new();
        let snap = env.scan();
        assert!(proc_of(&snap, 200).mps_server);
        assert!(!proc_of(&snap, 400).mps_server);
        let h = &proc_of(&snap, 200).handles[0];
        assert_eq!(h.class, DevClass::Nvidia);
        assert_eq!(h.gpu, GpuRef::Bdf(bdf("0000:0a:00.0")));
    }

    #[test]
    fn mps_server_with_truncated_comm_needs_cmdline() {
        use super::is_mps_server;
        let full = Some(vec!["/usr/bin/nvidia-cuda-mps-server".to_string()]);
        let control = Some(vec![
            "nvidia-cuda-mps-control".to_string(),
            "-d".to_string(),
        ]);
        assert!(is_mps_server("nvidia-cuda-mps-server", None));
        assert!(is_mps_server("nvidia-cuda-mps", full.as_deref()));
        assert!(!is_mps_server("nvidia-cuda-mps", control.as_deref()));
        assert!(!is_mps_server("nvidia-cuda-mps", None));
        assert!(!is_mps_server("python3", full.as_deref()));
    }

    #[test]
    fn renamed_device_uses_rdev() {
        let mut env = Env::new();
        let snap = env.scan();
        let h = &proc_of(&snap, 400).handles[0];
        assert_eq!(h.minor, 3);
        assert_eq!(h.class, DevClass::Nvidia);
        assert_eq!(h.link, "/dev/nvidia0");
        assert_eq!(h.gpu, GpuRef::Bdf(env.minors[&3].clone()));
    }

    #[test]
    fn unmapped_nvidia_minor_is_any_nvidia() {
        let mut env = Env::new();
        env.minors.clear();
        let snap = env.scan();
        assert_eq!(proc_of(&snap, 400).handles[0].gpu, GpuRef::AnyNvidia);
    }

    #[test]
    fn non_dev_fds_never_stat() {
        let mut env = Env::new();
        let mark = env.fs.access_mark();
        env.scan();
        let log = env.fs.accesses_since(mark);
        assert!(
            !log.iter()
                .any(|e| e.starts_with("stat:/proc/300/") || e.starts_with("/proc/300/fdinfo")),
            "{log:?}"
        );
        assert!(!log.contains(&"stat:/proc/100/fd/5".to_string()), "{log:?}");
        assert!(log.contains(&"stat:/proc/100/fd/6".to_string()), "{log:?}");
    }

    #[test]
    fn nothing_read_from_process_without_gpu_fd() {
        let mut env = Env::new();
        let mark = env.fs.access_mark();
        env.scan();
        let log = env.fs.accesses_since(mark);
        for name in ["comm", "status", "cgroup", "cmdline"] {
            assert!(!log.contains(&format!("/proc/300/{name}")), "{name}");
        }
        assert!(log.contains(&"/proc/300/stat".to_string()));
        assert!(!log.iter().any(|e| e.contains("environ")));
    }

    #[test]
    fn fdinfo_skipped_for_quarantined_gpu() {
        let mut env = Env::new();
        env.quarantine.add(
            Target::Gpu(bdf("0000:03:00.0")),
            quarantine_entry(QuarantineScope::Boot),
        );
        let mark = env.fs.access_mark();
        let snap = env.scan();
        let handles = &proc_of(&snap, 100).handles;
        assert!(!handles.is_empty());
        for h in handles {
            assert_eq!(h.skipped.as_deref(), Some("quarantined"));
            assert!(h.drm.is_none());
        }
        let log = env.fs.accesses_since(mark);
        assert!(!log.iter().any(|e| e.contains("fdinfo")), "{log:?}");
        assert!(log.contains(&"/proc/100/comm".to_string()));
    }

    #[test]
    fn quarantined_pid_is_skipped() {
        let mut env = Env::new();
        env.quarantine.add(
            Target::Pid {
                pid: 100,
                start: 123456,
            },
            quarantine_entry(QuarantineScope::Boot),
        );
        let mark = env.fs.access_mark();
        let snap = env.scan();
        let pids: Vec<u32> = snap.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![200, 400]);
        assert_eq!(snap.skipped, vec!["pid:100:123456 quarantined".to_string()]);
        let log = env.fs.accesses_since(mark);
        assert!(!log.iter().any(|e| e.contains("/proc/100/fd")), "{log:?}");
        assert!(!log.contains(&"/proc/100/cmdline".to_string()));
    }

    #[test]
    fn pid_quarantine_is_keyed_by_start_time() {
        let mut env = Env::new();
        env.quarantine.add(
            Target::Pid {
                pid: 100,
                start: 999,
            },
            quarantine_entry(QuarantineScope::Boot),
        );
        let snap = env.scan();
        assert!(snap.processes.iter().any(|p| p.pid == 100));
        assert!(snap.skipped.is_empty());
    }

    #[test]
    fn cmdline_read_once() {
        let mut env = Env::new();
        let mark = env.fs.access_mark();
        env.scan();
        let second = env.scan();
        let log = env.fs.accesses_since(mark);
        let reads = log.iter().filter(|e| *e == "/proc/100/cmdline").count();
        assert_eq!(reads, 1);
        assert_eq!(
            proc_of(&second, 100).cmdline.as_ref().map(Vec::len),
            Some(4)
        );
    }

    fn allow(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn environ_is_not_read_without_an_allowlist() {
        let mut env = Env::new();
        let mark = env.fs.access_mark();
        let snap = env.scan();
        let log = env.fs.accesses_since(mark);
        assert!(!log.iter().any(|e| e.contains("environ")), "{log:?}");
        assert!(snap.processes.iter().all(|p| p.env.is_none()));
    }

    #[test]
    fn environ_keeps_only_allowlisted_keys() {
        let mut env = Env::new();
        env.env_allow = allow(&["RANK", "WORLD_SIZE", "API_TOKEN", "MISSING"]);
        let snap = env.scan();
        let got = proc_of(&snap, 100).env.as_ref().unwrap();
        let want: BTreeMap<String, String> =
            [("API_TOKEN", "abc"), ("RANK", "3"), ("WORLD_SIZE", "8")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(got, &want);
        assert_eq!(proc_of(&snap, 400).env, None);
        assert!(snap.errors.is_empty(), "{:?}", snap.errors);
    }

    #[test]
    fn environ_is_read_only_for_gpu_holders() {
        let mut env = Env::new();
        env.env_allow = allow(&["RANK"]);
        let mark = env.fs.access_mark();
        env.scan();
        let log = env.fs.accesses_since(mark);
        assert!(log.contains(&"/proc/100/environ".to_string()), "{log:?}");
        assert!(!log.contains(&"/proc/300/environ".to_string()), "{log:?}");
    }

    #[test]
    fn environ_is_read_once_per_process() {
        let mut env = Env::new();
        env.env_allow = allow(&["RANK"]);
        let mark = env.fs.access_mark();
        env.scan();
        let second = env.scan();
        let log = env.fs.accesses_since(mark);
        let reads = log.iter().filter(|e| *e == "/proc/100/environ").count();
        assert_eq!(reads, 1);
        assert_eq!(
            proc_of(&second, 100)
                .env
                .as_ref()
                .map(|m| m["RANK"].clone()),
            Some("3".to_string())
        );
    }

    #[test]
    fn environ_cache_drops_vanished_processes() {
        let mut env = Env::new();
        env.env_allow = allow(&["RANK"]);
        env.env_cache.insert((999, 1), None);
        env.scan();
        assert!(env.env_cache.contains_key(&(100, 123456)));
        assert!(!env.env_cache.contains_key(&(999, 1)));
    }

    #[test]
    fn environ_is_not_read_for_a_quarantined_pid() {
        let mut env = Env::new();
        env.env_allow = allow(&["RANK"]);
        env.quarantine.add(
            Target::Pid {
                pid: 100,
                start: 123456,
            },
            quarantine_entry(QuarantineScope::Boot),
        );
        let mark = env.fs.access_mark();
        let snap = env.scan();
        let log = env.fs.accesses_since(mark);
        assert!(!log.contains(&"/proc/100/environ".to_string()), "{log:?}");
        assert!(snap.processes.iter().all(|p| p.pid != 100));
    }

    struct Probe {
        inner: FixtureFs,
        inflight: InFlight,
        stat_reads: std::sync::Mutex<Vec<(String, Option<Target>)>>,
        environ_reads: std::sync::Mutex<Vec<(String, Option<Target>)>>,
        fail_link: Option<(String, io::ErrorKind)>,
        self_link: Option<String>,
        comm_of: Vec<(String, String)>,
        exe_links: Vec<(String, String)>,
        cmdline_of: Vec<(String, Vec<u8>)>,
        file_ids: Vec<(String, (u64, u64))>,
        link_reads: std::sync::Mutex<Vec<String>>,
        id_reads: std::sync::Mutex<Vec<String>>,
    }

    impl Probe {
        fn new(fail_link: Option<(&str, io::ErrorKind)>) -> Self {
            Probe {
                inner: FixtureFs::new(basic_root()),
                inflight: InFlight::new(),
                stat_reads: std::sync::Mutex::new(Vec::new()),
                environ_reads: std::sync::Mutex::new(Vec::new()),
                fail_link: fail_link.map(|(p, k)| (p.to_string(), k)),
                self_link: None,
                comm_of: Vec::new(),
                exe_links: Vec::new(),
                cmdline_of: Vec::new(),
                file_ids: Vec::new(),
                link_reads: std::sync::Mutex::new(Vec::new()),
                id_reads: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn scan(&self) -> ProcSnapshot {
            self.scan_with(Majors::default(), &[])
        }

        fn scan_env(&self, allow: &[String]) -> ProcSnapshot {
            let text = self.inner.read_to_string("/proc/devices", 4096).unwrap();
            self.scan_with(parse_proc_devices(&text), allow)
        }

        fn scan_with(&self, majors: Majors, allow: &[String]) -> ProcSnapshot {
            let minors = nvidia_minors();
            let quarantine = Quarantine::new();
            let mut cache = BTreeMap::new();
            let mut env_cache = BTreeMap::new();
            let mut ctx = ScanCtx {
                fs: self,
                majors: &majors,
                nvidia_minors: &minors,
                quarantine: &quarantine,
                inflight: &self.inflight,
                cmdline_cache: &mut cache,
                env_allowlist: allow,
                env_cache: &mut env_cache,
                read_cap: READ_CAP,
            };
            scan_processes(&mut ctx)
        }
    }

    impl RootFs for Probe {
        fn read_to_string(&self, path: &str, cap: usize) -> io::Result<String> {
            if let Some((_, comm)) = self.comm_of.iter().find(|(p, _)| p == path) {
                return Ok(comm.clone());
            }
            if path.starts_with("/proc/") && path.ends_with("/stat") {
                self.stat_reads
                    .lock()
                    .unwrap()
                    .push((path.to_string(), self.inflight.get()));
            }
            self.inner.read_to_string(path, cap)
        }

        fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>> {
            if let Some((_, bytes)) = self.cmdline_of.iter().find(|(p, _)| p == path) {
                return Ok(bytes.clone());
            }
            if path.ends_with("/environ") {
                self.environ_reads
                    .lock()
                    .unwrap()
                    .push((path.to_string(), self.inflight.get()));
            }
            self.inner.read_bytes(path, cap)
        }

        fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
            self.inner.read_dir(path)
        }

        fn read_link(&self, path: &str) -> io::Result<String> {
            self.link_reads.lock().unwrap().push(path.to_string());
            if let Some((_, link)) = self.exe_links.iter().find(|(p, _)| p == path) {
                return Ok(link.clone());
            }
            if path == "/proc/self"
                && let Some(link) = &self.self_link
            {
                return Ok(link.clone());
            }
            if let Some((failing, kind)) = &self.fail_link
                && failing == path
            {
                return Err(io::Error::new(*kind, "injected"));
            }
            self.inner.read_link(path)
        }

        fn stat_rdev(&self, path: &str) -> io::Result<Option<(u32, u32)>> {
            self.inner.stat_rdev(path)
        }

        fn stat_file_id(&self, path: &str) -> io::Result<(u64, u64)> {
            self.id_reads.lock().unwrap().push(path.to_string());
            if let Some((_, id)) = self.file_ids.iter().find(|(p, _)| p == path) {
                return Ok(*id);
            }
            self.inner.stat_file_id(path)
        }

        fn exists(&self, path: &str) -> bool {
            self.inner.exists(path)
        }

        fn is_char_device(&self, path: &str) -> bool {
            self.inner.is_char_device(path)
        }

        fn open_read(&self, path: &str) -> io::Result<std::fs::File> {
            self.inner.open_read(path)
        }

        fn open_rw(&self, path: &str) -> io::Result<std::fs::File> {
            self.inner.open_rw(path)
        }

        fn open_append(&self, path: &str) -> io::Result<std::fs::File> {
            self.inner.open_append(path)
        }

        fn open_write_existing(&self, path: &str) -> io::Result<std::fs::File> {
            self.inner.open_write_existing(path)
        }
    }

    #[test]
    fn the_scanning_process_is_not_listed_as_a_holder() {
        let mut probe = Probe::new(None);
        probe.self_link = Some("100".to_string());
        let snap = probe.scan();
        let pids: Vec<u32> = snap.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![200, 400]);
        assert!(snap.errors.is_empty(), "{:?}", snap.errors);
    }

    #[test]
    fn a_missing_self_link_keeps_every_holder() {
        let probe = Probe::new(None);
        let pids: Vec<u32> = probe.scan().processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![100, 200, 400]);
    }

    const DAEMON_EXE: &str = "/usr/local/bin/gpu-blackbox";
    const HOST_NS: &str = "pid:[4026531836]";
    const TENANT_NS: &str = "pid:[4026532411]";
    const HOST_MNT: &str = "mnt:[4026531841]";
    const TENANT_MNT: &str = "mnt:[4026532500]";
    const DAEMON_ID: (u64, u64) = (66305, 918_274);
    const OTHER_ID: (u64, u64) = (66305, 918_999);
    const HOST_ROOT: (u64, u64) = (66305, 2);
    const CONTAINER_ROOT: (u64, u64) = (97, 1_311_204);
    const DAEMON_ARGV: &[u8] = b"/usr/local/bin/gpu-blackbox\0run\0--root\0/\0";

    impl Probe {
        fn set_link(&mut self, path: &str, link: Option<&str>) {
            self.exe_links.retain(|(p, _)| p != path);
            if let Some(link) = link {
                self.exe_links.push((path.to_string(), link.to_string()));
            }
        }

        fn set_id(&mut self, path: &str, id: Option<(u64, u64)>) {
            self.file_ids.retain(|(p, _)| p != path);
            if let Some(id) = id {
                self.file_ids.push((path.to_string(), id));
            }
        }
    }

    fn daemon_at_200() -> Probe {
        let mut probe = Probe::new(None);
        probe.comm_of = vec![("/proc/200/comm".to_string(), "gpu-blackbox\n".to_string())];
        probe.cmdline_of = vec![("/proc/200/cmdline".to_string(), DAEMON_ARGV.to_vec())];
        probe.set_link("/proc/self/ns/pid", Some(HOST_NS));
        probe.set_link("/proc/200/ns/pid", Some(HOST_NS));
        probe.set_link("/proc/self/ns/mnt", Some(HOST_MNT));
        probe.set_link("/proc/200/ns/mnt", Some(HOST_MNT));
        probe.set_link("/proc/self/exe", Some(DAEMON_EXE));
        probe.set_link("/proc/200/exe", Some(DAEMON_EXE));
        probe.set_id("/proc/self/root", Some(HOST_ROOT));
        probe.set_id("/proc/200/root", Some(HOST_ROOT));
        probe.set_id("/proc/self/exe", Some(DAEMON_ID));
        probe.set_id("/proc/200/exe", Some(DAEMON_ID));
        probe
    }

    fn scanned_pids(probe: &Probe) -> Vec<u32> {
        probe.scan().processes.iter().map(|p| p.pid).collect()
    }

    const ALL: [u32; 3] = [100, 200, 400];
    const WITHOUT_DAEMON: [u32; 2] = [100, 400];

    #[test]
    fn a_running_daemon_is_not_listed_as_a_holder_for_another_process() {
        assert_eq!(scanned_pids(&daemon_at_200()), WITHOUT_DAEMON);
    }

    #[test]
    fn a_hostpid_tenant_named_like_the_daemon_stays_in_the_holder_list() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/ns/pid", Some(TENANT_NS));
        probe.set_id("/proc/200/exe", Some(OTHER_ID));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn the_same_file_in_another_pid_namespace_is_kept() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/ns/pid", Some(TENANT_NS));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn another_file_with_the_same_path_in_the_same_pid_namespace_is_kept() {
        let mut probe = daemon_at_200();
        probe.set_id("/proc/200/exe", Some(OTHER_ID));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn the_same_file_under_another_path_string_is_skipped() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/exe", Some("/opt/gpu-blackbox/bin/gpu-blackbox"));
        assert_eq!(scanned_pids(&probe), WITHOUT_DAEMON);
    }

    #[test]
    fn an_unreadable_pid_namespace_link_keeps_the_holder() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/ns/pid", None);
        assert_eq!(scanned_pids(&probe), ALL);
        let mut probe = daemon_at_200();
        probe.set_link("/proc/self/ns/pid", None);
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn an_unreadable_executable_identity_keeps_the_holder() {
        let mut probe = daemon_at_200();
        probe.set_id("/proc/200/exe", None);
        assert_eq!(scanned_pids(&probe), ALL);
        let mut probe = daemon_at_200();
        probe.set_id("/proc/self/exe", None);
        assert_eq!(scanned_pids(&probe), ALL);
    }

    fn replaced_daemon_at_200() -> Probe {
        let mut probe = daemon_at_200();
        probe.set_link(
            "/proc/200/exe",
            Some("/usr/local/bin/gpu-blackbox (deleted)"),
        );
        probe.set_id("/proc/200/exe", Some(OTHER_ID));
        probe
    }

    #[test]
    fn a_daemon_whose_binary_was_replaced_on_disk_is_still_skipped() {
        assert_eq!(scanned_pids(&replaced_daemon_at_200()), WITHOUT_DAEMON);
    }

    #[test]
    fn a_replaced_binary_is_not_matched_in_another_pid_namespace() {
        let mut probe = replaced_daemon_at_200();
        probe.set_link("/proc/200/ns/pid", Some(TENANT_NS));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn a_replaced_binary_of_a_sandboxed_daemon_with_the_same_root_is_skipped() {
        let mut probe = replaced_daemon_at_200();
        probe.set_link("/proc/200/ns/mnt", Some(TENANT_MNT));
        assert_eq!(scanned_pids(&probe), WITHOUT_DAEMON);
    }

    #[test]
    fn a_replaced_binary_under_another_root_directory_is_kept() {
        let mut probe = replaced_daemon_at_200();
        probe.set_link("/proc/200/ns/mnt", Some(TENANT_MNT));
        probe.set_id("/proc/200/root", Some(CONTAINER_ROOT));
        assert_eq!(scanned_pids(&probe), ALL);
        let mut probe = replaced_daemon_at_200();
        probe.set_id("/proc/200/root", Some(CONTAINER_ROOT));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn an_unreadable_root_directory_keeps_a_replaced_binary() {
        let mut probe = replaced_daemon_at_200();
        probe.set_id("/proc/200/root", None);
        assert_eq!(scanned_pids(&probe), ALL);
        let mut probe = replaced_daemon_at_200();
        probe.set_id("/proc/self/root", None);
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn the_same_file_under_another_root_directory_is_still_skipped() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/ns/mnt", Some(TENANT_MNT));
        probe.set_id("/proc/200/root", Some(CONTAINER_ROOT));
        assert_eq!(scanned_pids(&probe), WITHOUT_DAEMON);
    }

    #[test]
    fn a_deleted_binary_at_another_path_is_kept() {
        let mut probe = replaced_daemon_at_200();
        probe.set_link("/proc/200/exe", Some("/tmp/x/gpu-blackbox (deleted)"));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn a_deleted_binary_that_does_not_run_the_daemon_subcommand_is_kept() {
        let mut probe = replaced_daemon_at_200();
        probe.cmdline_of = vec![(
            "/proc/200/cmdline".to_string(),
            b"/usr/local/bin/gpu-blackbox\0snapshot\0".to_vec(),
        )];
        assert_eq!(scanned_pids(&probe), ALL);
        let mut probe = replaced_daemon_at_200();
        probe.cmdline_of = vec![("/proc/200/cmdline".to_string(), Vec::new())];
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn a_binary_moved_aside_is_listed_until_the_daemon_restarts() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/exe", Some("/usr/local/bin/gpu-blackbox.old"));
        probe.set_id("/proc/200/exe", Some(OTHER_ID));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn a_process_named_like_the_daemon_with_another_binary_is_kept() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/200/exe", Some("/tmp/x/gpu-blackbox"));
        probe.set_id("/proc/200/exe", Some(OTHER_ID));
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn an_unreadable_own_binary_keeps_every_holder() {
        let mut probe = daemon_at_200();
        probe.set_link("/proc/self/exe", None);
        probe.set_id("/proc/self/exe", None);
        assert_eq!(scanned_pids(&probe), ALL);
    }

    #[test]
    fn a_process_with_another_name_is_not_checked_against_the_daemon() {
        let probe = Probe::new(None);
        probe.scan();
        let links = probe.link_reads.lock().unwrap();
        assert!(
            links
                .iter()
                .all(|p| !p.ends_with("/exe") && !p.contains("/ns/")),
            "{links:?}"
        );
        assert!(probe.id_reads.lock().unwrap().is_empty());
    }

    #[test]
    fn inflight_is_clear_when_next_stat_is_read() {
        let probe = Probe::new(None);
        probe.scan();
        let reads = probe.stat_reads.lock().unwrap();
        assert_eq!(reads.len(), 4);
        for (path, inflight) in reads.iter() {
            assert_eq!(*inflight, None, "{path}");
        }
    }

    #[test]
    fn environ_is_read_with_the_process_in_flight() {
        let probe = Probe::new(None);
        probe.scan_env(&allow(&["RANK"]));
        let reads = probe.environ_reads.lock().unwrap();
        assert!(!reads.is_empty());
        for (path, inflight) in reads.iter() {
            let pid: u32 = path.split('/').nth(2).unwrap().parse().unwrap();
            assert!(
                matches!(inflight, Some(Target::Pid { pid: p, .. }) if *p == pid),
                "{path}: {inflight:?}"
            );
        }
    }

    #[test]
    fn read_link_error_is_reported() {
        let probe = Probe::new(Some(("/proc/100/fd/3", io::ErrorKind::PermissionDenied)));
        let snap = probe.scan();
        assert_eq!(snap.errors.len(), 1, "{:?}", snap.errors);
        assert!(snap.errors[0].starts_with("/proc/100/fd/3: "));
        assert_eq!(proc_of(&snap, 100).handles.len(), 1);
    }

    #[test]
    fn read_link_not_found_is_silent() {
        let probe = Probe::new(Some(("/proc/100/fd/3", io::ErrorKind::NotFound)));
        let snap = probe.scan();
        assert!(snap.errors.is_empty(), "{:?}", snap.errors);
    }

    #[test]
    fn stat_fields_survive_awkward_comm() {
        use super::parse_stat;
        let line = "55 (a) b) R 1 55 55 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0 0\n";
        assert_eq!(parse_stat(line), Some(('R', 777)));
        assert_eq!(parse_stat("garbage"), None);
        assert_eq!(parse_stat("1 (x) S 1"), None);
    }

    fn cpu_now() -> Duration {
        let ts = clock_gettime(ClockId::CLOCK_PROCESS_CPUTIME_ID).unwrap();
        Duration::new(ts.tv_sec() as u64, ts.tv_nsec() as u32)
    }

    fn write_stat(proc_dir: &Path, pid: u32) {
        let stat = format!(
            "{pid} (worker) S 1 {pid} {pid} 0 -1 4194304 1500 0 0 0 20 5 0 0 20 0 8 0 {} 1073741824 5000 0 0 0 0 0 0 0 0 0 0 0 0 17 2 0 0 0 0 0\n",
            u64::from(pid) * 10
        );
        std::fs::write(proc_dir.join("stat"), stat).unwrap();
    }

    fn write_fds(proc_dir: &Path, targets: &[String]) {
        let fd_dir = proc_dir.join("fd");
        std::fs::create_dir_all(&fd_dir).unwrap();
        for (n, target) in targets.iter().enumerate() {
            std::os::unix::fs::symlink(target, fd_dir.join(n.to_string())).unwrap();
        }
    }

    fn filler_fds(count: usize) -> Vec<String> {
        (0..count)
            .map(|n| match n % 3 {
                0 => format!("socket:[{}]", 9000 + n),
                1 => format!("pipe:[{}]", 8000 + n),
                _ => format!("/var/lib/data/file{n}.bin"),
            })
            .collect()
    }

    fn build_benchmark_root(root: &Path, gpu: u32, other: u32) {
        let sys = root.join("sys/dev/char/1:3");
        std::fs::create_dir_all(&sys).unwrap();
        std::os::unix::fs::symlink(
            "../../../devices/pci0000:00/0000:00:01.0/0000:03:00.0",
            sys.join("device"),
        )
        .unwrap();
        for pid in 1000..1000 + gpu {
            let dir = root.join(format!("proc/{pid}"));
            std::fs::create_dir_all(dir.join("fdinfo")).unwrap();
            write_stat(&dir, pid);
            std::fs::write(dir.join("comm"), "worker\n").unwrap();
            std::fs::write(dir.join("cmdline"), "worker\0--run\0").unwrap();
            std::fs::write(dir.join("status"), format!("PPid:\t1\nNSpid:\t{pid}\t7\n")).unwrap();
            std::fs::write(dir.join("cgroup"), "0::/system.slice/worker.service\n").unwrap();
            let mut targets = vec!["/dev/null".to_string(); 4];
            targets.extend(filler_fds(16));
            write_fds(&dir, &targets);
            for fd in 0..4u32 {
                let client = u64::from(pid) * 10 + u64::from(fd / 2);
                let body = format!(
                    "pos:\t0\ndrm-driver:\tamdgpu\ndrm-client-id:\t{client}\ndrm-pdev:\t0000:03:00.0\ndrm-memory-vram:\t1024 KiB\ndrm-engine-gfx:\t5000 ns\n"
                );
                std::fs::write(dir.join(format!("fdinfo/{fd}")), body).unwrap();
            }
        }
        for pid in 10_000..10_000 + other {
            let dir = root.join(format!("proc/{pid}"));
            std::fs::create_dir_all(&dir).unwrap();
            write_stat(&dir, pid);
            let mut targets = vec!["/dev/ptmx".to_string(); 2];
            targets.extend(filler_fds(18));
            write_fds(&dir, &targets);
        }
    }

    #[test]
    #[ignore]
    fn scan_budget_256_gpu_2000_other() {
        let dir = TempDir::new().unwrap();
        build_benchmark_root(dir.path(), 256, 2000);
        let fs = RealFs::new(dir.path().to_path_buf());
        let majors = Majors {
            drm: 1,
            ..Majors::default()
        };
        let minors = BTreeMap::new();
        let quarantine = Quarantine::new();
        let inflight = InFlight::new();
        let mut cache = BTreeMap::new();
        let mut env_cache = BTreeMap::new();
        let mut run = || {
            let mut ctx = ScanCtx {
                fs: &fs,
                majors: &majors,
                nvidia_minors: &minors,
                quarantine: &quarantine,
                inflight: &inflight,
                cmdline_cache: &mut cache,
                env_allowlist: &[],
                env_cache: &mut env_cache,
                read_cap: READ_CAP,
            };
            let before = cpu_now();
            let snap = scan_processes(&mut ctx);
            let spent = cpu_now() - before;
            assert_eq!(snap.processes.len(), 256);
            assert!(snap.errors.is_empty(), "{:?}", snap.errors);
            spent
        };
        let first = run();
        let mut samples: Vec<Duration> = (0..10).map(|_| run()).collect();
        samples.sort();
        let median = samples[samples.len() / 2];
        println!("scan_budget first={first:?} median={median:?} samples={samples:?}");
        assert!(median < Duration::from_millis(250), "median {median:?}");
    }
}
