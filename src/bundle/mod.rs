use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::classify::QuarantineScope;
use crate::clock::Stamp;
use crate::config::Config;
use crate::core::ring::RingEntry;
use crate::quarantine::{HEARTBEAT_FILE, QEntry, Quarantine, STATE_FILE, StateFile, Target};
use crate::safe_read::{BUNDLE_FILE_CAP, FileRead, read_regular_capped};
use crate::scan::devcd::DevcdDump;
use crate::schema::v1::{FileRec, Incident, IncidentStatus};

const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const INCIDENTS_DIR: &str = "incidents";
const INCIDENT_FILE: &str = "incident.json";
const RING_FILE: &str = "ring.jsonl";
const KMSG_FILE: &str = "kmsg-tail.txt";
const ENVIRONMENT_FILE: &str = "environment.json";
const FOLLOWUPS_FILE: &str = "followups.jsonl";
const SUPPRESSED_FILE: &str = "suppressed.jsonl";
const SUPPRESSED_ROTATED_FILE: &str = "suppressed.jsonl.1";
pub const SUPPRESSED_MAX_BYTES: u64 = 1024 * 1024;
const KMSG_TRUNCATED: &str = "kmsg-tail";
const ATTACHMENTS_DIR: &str = "attachments";
const REMOVING_SUFFIX: &str = ".removing";
const TMP_SUFFIX: &str = ".tmp";
const MAX_ID_LEN: usize = 200;
const PROTECTED_PIN_BOOTS: usize = 4;
const UNKNOWN_BOOT: &str = "unknown";

#[derive(Clone, Copy, Debug)]
struct Limits {
    max_bundle_bytes: u64,
    max_incidents: usize,
    max_total_bytes: u64,
}

fn move_without_replacing(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    fs::remove_file(from)
}

pub struct BundleWriter {
    state_dir: PathBuf,
    cfg_limits: Limits,
    writing: Mutex<BTreeSet<String>>,
    heartbeat: bool,
}

struct WriteGuard<'a> {
    set: &'a Mutex<BTreeSet<String>>,
    id: String,
}

impl<'a> WriteGuard<'a> {
    fn new(set: &'a Mutex<BTreeSet<String>>, id: &str) -> Self {
        set.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_string());
        WriteGuard {
            set,
            id: id.to_string(),
        }
    }
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

pub struct BundleUpdate<'a> {
    pub incident: &'a Incident,
    pub ring: &'a [RingEntry],
    pub kmsg_tail: &'a [String],
    pub environment: &'a serde_json::Value,
    pub attachments: &'a [DevcdDump],
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct WriteOutcome {
    pub files: Vec<FileRec>,
    pub truncated: Vec<String>,
}

#[derive(Debug)]
pub struct BundleFailure {
    pub id: String,
    pub error: io::Error,
}

#[derive(Debug, Default)]
pub struct Sweep {
    pub ids: Vec<String>,
    pub failures: Vec<BundleFailure>,
    pub pinned_over_budget: bool,
}

struct Found {
    id: String,
    dir: PathBuf,
    incident: Option<Incident>,
}

struct Plan {
    files: Vec<(String, Vec<u8>)>,
    outcome: WriteOutcome,
    incident_json: Vec<u8>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

fn check_id(id: &str) -> io::Result<()> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && !id.starts_with('.')
        && !id.ends_with(REMOVING_SUFFIX)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(invalid("invalid incident id"))
    }
}

fn attachment_file_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{ATTACHMENTS_DIR}/devcd-{clean}.bin")
}

pub(crate) fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(PRIVATE_DIR_MODE).create(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    Ok(file)
}

fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}{TMP_SUFFIX}"));
    let target = dir.join(name);
    let staged = create_private_file(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    let result = staged.and_then(|()| fs::rename(&tmp, &target));
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fsync_dir(dir)
}

fn append_json_lines(path: &Path, lines: &[serde_json::Value]) -> io::Result<()> {
    append_lines(path, lines)
}

pub(crate) fn append_lines<T: serde::Serialize>(path: &Path, lines: &[T]) -> io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let created = fs::symlink_metadata(path).is_err();
    let f = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    f.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    let mut buf = Vec::new();
    if meta.len() > 0 {
        let mut last = [0u8; 1];
        f.read_exact_at(&mut last, meta.len() - 1)?;
        if last[0] != b'\n' {
            buf.push(b'\n');
        }
    }
    for line in lines {
        serde_json::to_writer(&mut buf, line)?;
        buf.push(b'\n');
    }
    let mut f = f;
    f.write_all(&buf)?;
    f.sync_all()?;
    if created && let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn remove_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if is_file && entry.file_name().to_string_lossy().ends_with(TMP_SUFFIX) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn tree_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => tree_bytes(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

fn newest_pin_boots(found: &[(Found, u64)]) -> BTreeSet<String> {
    let mut latest: BTreeMap<&str, (i64, u64)> = BTreeMap::new();
    for incident in found.iter().filter_map(|(f, _)| f.incident.as_ref()) {
        if !incident.pinned {
            continue;
        }
        let at: Stamp = incident.opened_at;
        let slot = latest
            .entry(incident.node.boot_id.as_str())
            .or_insert((at.wall_ms, at.mono_us));
        *slot = (*slot).max((at.wall_ms, at.mono_us));
    }
    let mut boots: Vec<(&str, (i64, u64))> = latest.into_iter().collect();
    boots.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    boots
        .into_iter()
        .take(PROTECTED_PIN_BOOTS)
        .map(|(boot, _)| boot.to_string())
        .collect()
}

fn pretty(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn kmsg_lines(tail: &[String]) -> Vec<String> {
    tail.iter()
        .map(|l| {
            if l.ends_with('\n') {
                l.clone()
            } else {
                format!("{l}\n")
            }
        })
        .collect()
}

impl BundleWriter {
    pub fn new(state_dir: PathBuf, cfg: &Config) -> io::Result<Self> {
        if let Some(parent) = state_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        create_private_dir_all(&state_dir.join(INCIDENTS_DIR))?;
        let writer = BundleWriter {
            state_dir,
            cfg_limits: Limits {
                max_bundle_bytes: cfg.max_bundle_bytes,
                max_incidents: cfg.max_incidents,
                max_total_bytes: cfg.max_total_bytes,
            },
            writing: Mutex::new(BTreeSet::new()),
            heartbeat: false,
        };
        writer.cleanup_leftovers();
        Ok(writer)
    }

    fn cleanup_leftovers(&self) {
        let Ok(entries) = fs::read_dir(self.incidents_dir()) else {
            return;
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let path = entry.path();
            if entry
                .file_name()
                .to_string_lossy()
                .ends_with(REMOVING_SUFFIX)
            {
                let _ = fs::remove_dir_all(&path);
            } else {
                remove_tmp_files(&path);
                remove_tmp_files(&path.join(ATTACHMENTS_DIR));
            }
        }
        let _ = fsync_dir(&self.incidents_dir());
    }

    fn remove_bundle(&self, id: &str, dir: &Path) -> io::Result<()> {
        let trash = self.incidents_dir().join(format!("{id}{REMOVING_SUFFIX}"));
        let _ = fs::remove_dir_all(&trash);
        fs::rename(dir, &trash)?;
        fsync_dir(&self.incidents_dir())?;
        let _ = fs::remove_dir_all(&trash);
        Ok(())
    }

    fn incidents_dir(&self) -> PathBuf {
        self.state_dir.join(INCIDENTS_DIR)
    }

    pub fn bundle_path(&self, id: &str) -> PathBuf {
        self.incidents_dir().join(id)
    }

    fn incident_dir(&self, id: &str) -> io::Result<PathBuf> {
        check_id(id)?;
        Ok(self.incidents_dir().join(id))
    }

    fn plan(&self, u: &BundleUpdate) -> io::Result<Plan> {
        let mut ring = Vec::new();
        for e in u.ring {
            serde_json::to_writer(&mut ring, e)?;
            ring.push(b'\n');
        }
        let environment = pretty(u.environment)?;
        let kmsg = kmsg_lines(u.kmsg_tail);
        let mut kmsg_len: u64 = kmsg.iter().map(|l| l.len() as u64).sum();

        let attachments: Vec<(&str, String, &[u8])> = u
            .attachments
            .iter()
            .filter(|a| a.error.is_none())
            .map(|a| (a.name.as_str(), attachment_file_name(&a.name), &a.data[..]))
            .collect();
        let mut att_lens: Vec<u64> = attachments.iter().map(|a| a.2.len() as u64).collect();

        let mut candidate: Vec<FileRec> = attachments
            .iter()
            .map(|a| FileRec {
                name: a.1.clone(),
                bytes: a.2.len() as u64,
            })
            .collect();
        candidate.push(FileRec {
            name: ENVIRONMENT_FILE.into(),
            bytes: environment.len() as u64,
        });
        candidate.push(FileRec {
            name: KMSG_FILE.into(),
            bytes: kmsg_len,
        });
        candidate.push(FileRec {
            name: RING_FILE.into(),
            bytes: ring.len() as u64,
        });
        candidate.sort_by(|a, b| a.name.cmp(&b.name));

        let mut reserve_incident = u.incident.clone();
        reserve_incident.files = candidate;
        for a in &attachments {
            push_unique(
                &mut reserve_incident.collection.truncated,
                format!("attachment:{}", a.0),
            );
        }
        push_unique(
            &mut reserve_incident.collection.truncated,
            KMSG_TRUNCATED.into(),
        );
        let reserve = pretty(&reserve_incident)?.len() as u64;

        let fixed = ring.len() as u64 + environment.len() as u64 + reserve;
        let variable = kmsg_len + att_lens.iter().sum::<u64>();
        let mut over = (fixed + variable).saturating_sub(self.cfg_limits.max_bundle_bytes);

        let mut truncated = Vec::new();
        for i in (0..attachments.len()).rev() {
            if over == 0 {
                break;
            }
            let cut = over.min(att_lens[i]);
            if cut > 0 {
                att_lens[i] -= cut;
                over -= cut;
                truncated.push(format!("attachment:{}", attachments[i].0));
            }
        }
        truncated.reverse();

        let mut skip = 0;
        while over > 0 && skip < kmsg.len() {
            let len = kmsg[skip].len() as u64;
            over = over.saturating_sub(len);
            kmsg_len -= len;
            skip += 1;
        }
        if skip > 0 {
            truncated.push(KMSG_TRUNCATED.into());
        }
        let kmsg_bytes: Vec<u8> = kmsg[skip..].concat().into_bytes();
        debug_assert_eq!(kmsg_bytes.len() as u64, kmsg_len);

        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for (i, a) in attachments.iter().enumerate() {
            files.push((a.1.clone(), a.2[..att_lens[i] as usize].to_vec()));
        }
        files.push((ENVIRONMENT_FILE.into(), environment));
        files.push((KMSG_FILE.into(), kmsg_bytes));
        files.push((RING_FILE.into(), ring));
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let recs: Vec<FileRec> = files
            .iter()
            .map(|(name, data)| FileRec {
                name: name.clone(),
                bytes: data.len() as u64,
            })
            .collect();

        let mut final_incident = u.incident.clone();
        final_incident.files = recs.clone();
        for t in &truncated {
            push_unique(&mut final_incident.collection.truncated, t.clone());
        }
        Ok(Plan {
            files,
            incident_json: pretty(&final_incident)?,
            outcome: WriteOutcome {
                files: recs,
                truncated,
            },
        })
    }

    pub fn write(&self, u: &BundleUpdate) -> io::Result<WriteOutcome> {
        let dir = self.incident_dir(&u.incident.incident_id)?;
        let _guard = WriteGuard::new(&self.writing, &u.incident.incident_id);
        let plan = self.plan(u)?;
        let existed = dir.is_dir();
        create_private_dir_all(&dir)?;
        if !existed {
            fsync_dir(&self.incidents_dir())?;
            let mut head = u.incident.clone();
            head.files = Vec::new();
            write_atomic(&dir, INCIDENT_FILE, &pretty(&head)?)?;
        }
        for (name, data) in &plan.files {
            match name.split_once('/') {
                Some((sub, file)) => {
                    let sub_dir = dir.join(sub);
                    if !sub_dir.is_dir() {
                        create_private_dir_all(&sub_dir)?;
                        fsync_dir(&dir)?;
                    }
                    let unchanged = sub == ATTACHMENTS_DIR
                        && fs::metadata(sub_dir.join(file))
                            .is_ok_and(|m| m.is_file() && m.len() == data.len() as u64);
                    if !unchanged {
                        write_atomic(&sub_dir, file, data)?;
                    }
                }
                None => write_atomic(&dir, name, data)?,
            }
        }
        write_atomic(&dir, INCIDENT_FILE, &plan.incident_json)?;
        Ok(plan.outcome)
    }

    fn existing_dir(&self, id: &str) -> io::Result<PathBuf> {
        let dir = self.incident_dir(id)?;
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no bundle for incident {id}"),
            ));
        }
        Ok(dir)
    }

    pub fn count_followups(&self, id: &str) -> io::Result<u64> {
        let path = self.existing_dir(id)?.join(FOLLOWUPS_FILE);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes.iter().filter(|&&b| b == b'\n').count() as u64),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn append_followups(&self, id: &str, lines: &[serde_json::Value]) -> io::Result<()> {
        let path = self.existing_dir(id)?.join(FOLLOWUPS_FILE);
        append_json_lines(&path, lines)
    }

    pub fn has_bundle(&self, id: &str) -> bool {
        self.incident_dir(id)
            .is_ok_and(|d| d.join(INCIDENT_FILE).is_file())
    }

    pub fn read_incident(&self, id: &str) -> io::Result<Incident> {
        let dir = self.incident_dir(id)?;
        let bytes = fs::read(dir.join(INCIDENT_FILE))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn rewrite_incident(&self, incident: &Incident) -> io::Result<()> {
        let dir = self.incident_dir(&incident.incident_id)?;
        let _guard = WriteGuard::new(&self.writing, &incident.incident_id);
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no bundle for incident {}", incident.incident_id),
            ));
        }
        write_atomic(&dir, INCIDENT_FILE, &pretty(incident)?)
    }

    pub fn pinned_for_boot(&self, boot_id: &str) -> bool {
        self.scan().is_ok_and(|found| {
            found.iter().any(|f| {
                f.incident
                    .as_ref()
                    .is_some_and(|i| i.pinned && i.node.boot_id == boot_id)
            })
        })
    }

    pub fn exists(&self, id: &str) -> bool {
        self.incident_dir(id)
            .ok()
            .and_then(|d| fs::read(d.join(INCIDENT_FILE)).ok())
            .and_then(|b| serde_json::from_slice::<Incident>(&b).ok())
            .is_some()
    }

    fn scan(&self) -> io::Result<Vec<Found>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.incidents_dir())? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Ok(id) = entry.file_name().into_string() else {
                continue;
            };
            if id.ends_with(REMOVING_SUFFIX) {
                continue;
            }
            let dir = entry.path();
            let incident = fs::read(dir.join(INCIDENT_FILE))
                .ok()
                .and_then(|b| serde_json::from_slice::<Incident>(&b).ok());
            found.push(Found { id, dir, incident });
        }
        found.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(found)
    }

    pub fn mark_interrupted_on_startup(&self) -> io::Result<Sweep> {
        self.cleanup_leftovers();
        let mut sweep = Sweep::default();
        for f in self.scan()? {
            let Some(mut incident) = f.incident else {
                continue;
            };
            if incident.status != IncidentStatus::Open {
                continue;
            }
            incident.status = IncidentStatus::Interrupted;
            let written =
                pretty(&incident).and_then(|body| write_atomic(&f.dir, INCIDENT_FILE, &body));
            match written {
                Ok(()) => sweep.ids.push(f.id),
                Err(error) => sweep.failures.push(BundleFailure { id: f.id, error }),
            }
        }
        Ok(sweep)
    }

    pub fn read_all_incidents(&self) -> Vec<Incident> {
        self.scan()
            .map(|found| found.into_iter().filter_map(|f| f.incident).collect())
            .unwrap_or_default()
    }

    pub fn unreadable_incidents(&self) -> io::Result<Vec<String>> {
        Ok(self
            .scan()?
            .into_iter()
            .filter(|f| f.incident.is_none())
            .map(|f| f.id)
            .collect())
    }

    pub fn rotate(&self) -> io::Result<Sweep> {
        struct Entry {
            id: String,
            dir: PathBuf,
            bytes: u64,
            order: (i64, u64),
        }
        let writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let found: Vec<(Found, u64)> = self
            .scan()?
            .into_iter()
            .map(|f| {
                let bytes = tree_bytes(&f.dir);
                (f, bytes)
            })
            .collect();
        let protected_boots = newest_pin_boots(&found);
        let mut leftovers: Vec<Entry> = Vec::new();
        let mut incidents: Vec<Entry> = Vec::new();
        let mut count = 0usize;
        let mut total = 0u64;
        let mut pin_count = 0usize;
        let mut pin_bytes = 0u64;
        for (f, bytes) in found {
            total += bytes;
            let busy = writing.contains(&f.id);
            match f.incident {
                None => {
                    if !busy {
                        leftovers.push(Entry {
                            id: f.id,
                            dir: f.dir,
                            bytes,
                            order: (0, 0),
                        });
                    }
                }
                Some(i) => {
                    count += 1;
                    let protected_pin = i.pinned && protected_boots.contains(&i.node.boot_id);
                    if protected_pin {
                        pin_count += 1;
                        pin_bytes += bytes;
                    }
                    if i.status != IncidentStatus::Open && !protected_pin && !busy {
                        incidents.push(Entry {
                            id: f.id,
                            dir: f.dir,
                            bytes,
                            order: (i.opened_at.wall_ms, i.opened_at.mono_us),
                        });
                    }
                }
            }
        }
        incidents.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
        let pinned_over_budget = pin_count >= self.cfg_limits.max_incidents
            || pin_bytes >= self.cfg_limits.max_total_bytes;
        if pinned_over_budget {
            incidents.pop();
        }

        let mut sweep = Sweep {
            pinned_over_budget,
            ..Sweep::default()
        };
        let leftover_count = leftovers.len();
        for (idx, e) in leftovers.into_iter().chain(incidents).enumerate() {
            if count <= self.cfg_limits.max_incidents && total <= self.cfg_limits.max_total_bytes {
                break;
            }
            match self.remove_bundle(&e.id, &e.dir) {
                Ok(()) => {
                    if idx >= leftover_count {
                        count -= 1;
                    }
                    total = total.saturating_sub(e.bytes);
                    sweep.ids.push(e.id);
                }
                Err(error) => sweep.failures.push(BundleFailure { id: e.id, error }),
            }
        }
        Ok(sweep)
    }

    pub fn write_quarantine_state(&self, state: &StateFile) -> io::Result<()> {
        write_atomic(&self.state_dir, STATE_FILE, &pretty(state)?)
    }

    pub fn enable_heartbeat(&mut self) {
        self.heartbeat = true;
    }

    pub fn touch_heartbeat(&self, wall_ms: i64) {
        if !self.heartbeat {
            return;
        }
        let opened = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.state_dir.join(HEARTBEAT_FILE));
        if let Ok(file) = opened {
            let at = std::time::UNIX_EPOCH
                + std::time::Duration::from_millis(u64::try_from(wall_ms).unwrap_or(0));
            let _ = file.set_modified(at);
        }
    }

    pub fn has_quarantine_state(&self) -> bool {
        fs::symlink_metadata(self.state_dir.join(STATE_FILE)).is_ok()
    }

    fn read_quarantine_state(&self) -> StateFile {
        match read_regular_capped(&self.state_dir.join(STATE_FILE), BUNDLE_FILE_CAP) {
            FileRead::Text(text) => serde_json::from_str(&text).unwrap_or_default(),
            _ => StateFile::default(),
        }
    }

    pub fn set_aside_corrupt_quarantine_state(&self, wall_ms: i64) -> io::Result<Option<PathBuf>> {
        let path = self.state_dir.join(STATE_FILE);
        match read_regular_capped(&path, BUNDLE_FILE_CAP) {
            FileRead::Missing => return Ok(None),
            FileRead::Text(text) if serde_json::from_str::<StateFile>(&text).is_ok() => {
                return Ok(None);
            }
            FileRead::Text(_) => {}
            FileRead::Skipped => {
                let plain = fs::symlink_metadata(&path)
                    .is_ok_and(|m| m.is_file() && m.len() <= BUNDLE_FILE_CAP);
                if plain {
                    return Err(OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(&path)
                        .err()
                        .unwrap_or_else(|| io::Error::other("read failed")));
                }
            }
        }
        let mut n = 0u32;
        let kept = loop {
            let name = if n == 0 {
                format!("{STATE_FILE}.corrupt-{wall_ms}")
            } else {
                format!("{STATE_FILE}.corrupt-{wall_ms}-{n}")
            };
            let kept = self.state_dir.join(name);
            match move_without_replacing(&path, &kept) {
                Ok(()) => break kept,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e),
            }
        };
        fsync_dir(&self.state_dir)?;
        Ok(Some(kept))
    }

    pub fn restore_quarantine(&self, boot_id: &str, quarantine: &Quarantine) -> usize {
        if boot_id.is_empty() || boot_id == UNKNOWN_BOOT {
            return 0;
        }
        let state = self.read_quarantine_state();
        let found = self.scan().unwrap_or_default();
        let mut restored = 0;
        for incident in found.into_iter().filter_map(|f| f.incident) {
            if incident.node.boot_id != boot_id {
                continue;
            }
            for rec in &incident.quarantine {
                let scope = match rec.until.as_str() {
                    "boot" => QuarantineScope::Boot,
                    "until_recovery" if state.lists(boot_id, &rec.target, "until_recovery") => {
                        QuarantineScope::UntilRecovery
                    }
                    _ => continue,
                };
                let Ok(target) = rec.target.parse::<Target>() else {
                    continue;
                };
                quarantine.add(
                    target,
                    QEntry {
                        reason: rec.reason.clone(),
                        scope,
                        since: incident.opened_at,
                        incident: None,
                    },
                );
                restored += 1;
            }
        }
        if state.boot_id == boot_id {
            for entry in &state.entries {
                let scope = match entry.until.as_str() {
                    "boot" => QuarantineScope::Boot,
                    "until_recovery" => QuarantineScope::UntilRecovery,
                    _ => continue,
                };
                let Ok(target) = entry.target.parse::<Target>() else {
                    continue;
                };
                if quarantine.contains(&target) {
                    continue;
                }
                quarantine.add(
                    target,
                    QEntry {
                        reason: entry.reason.clone(),
                        scope,
                        since: Stamp {
                            mono_us: 0,
                            wall_ms: 0,
                        },
                        incident: None,
                    },
                );
                restored += 1;
            }
        }
        restored
    }

    pub fn append_suppressed(&self, lines: &[serde_json::Value]) -> io::Result<()> {
        let path = self.state_dir.join(SUPPRESSED_FILE);
        if lines.is_empty() {
            return Ok(());
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.len() > SUPPRESSED_MAX_BYTES => {
                fs::rename(&path, self.state_dir.join(SUPPRESSED_ROTATED_FILE))?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        append_json_lines(&path, lines)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::classify::{Bdf, TriggerKind};
    use crate::clock::Stamp;
    use crate::core::ring::Phase;
    use crate::event::Part;
    use crate::schema::v1::{
        Attribution, Collection, IncidentStatus, NodeInfo, TriggerRec, Windows,
    };

    fn stamp(n: u64) -> Stamp {
        Stamp {
            mono_us: n * 1_000_000,
            wall_ms: n as i64 * 1000,
        }
    }

    fn incident(id: &str, status: IncidentStatus, opened: u64, pinned: bool) -> Incident {
        Incident {
            schema_version: 1,
            incident_id: id.into(),
            status,
            pinned,
            related_to: None,
            followup_count: 0,
            last_followup_at: None,
            suppressed_before: 0,
            quarantine: Vec::new(),
            opened_at: stamp(opened),
            closed_at: None,
            node: NodeInfo {
                hostname: "gpu01".into(),
                boot_id: "a1b2c3d4-0000".into(),
                kernel: "6.8.0".into(),
            },
            triggers: vec![TriggerRec {
                kind: TriggerKind::NvidiaXid {
                    code: 79,
                    pid: None,
                    name: None,
                },
                code: Some(79),
                gpu_bdf: Bdf::parse("0000:3b:00.0"),
                source: vec!["kmsg".into()],
                kmsg_seq: Some(1),
                kmsg_ts_usec: Some(1),
                received_at: stamp(opened),
                event_time_us: 1,
                backfilled: false,
                raw: vec!["NVRM: Xid 79".into()],
                class: None,
            }],
            windows: Windows {
                pre_count: 0,
                post_count: 0,
                period_ms: 5000,
                first_at: None,
                last_at: None,
            },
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
        }
    }

    fn entry(seq: u64) -> RingEntry {
        RingEntry {
            seq,
            at: stamp(seq),
            phase: if seq < 2 { Phase::Pre } else { Phase::Post },
            procs: Part::Missing,
            nvidia: Part::Missing,
            ras: Part::Missing,
            telemetry: Part::Missing,
        }
    }

    fn dump(name: &str, len: usize) -> DevcdDump {
        DevcdDump {
            name: name.into(),
            failing_bdf: None,
            data: (0..len).map(|i| (i % 251) as u8).collect(),
            truncated: false,
            error: None,
            gpu_class: true,
        }
    }

    fn writer(dir: &Path, cfg: Config) -> BundleWriter {
        BundleWriter::new(dir.to_path_buf(), &cfg).unwrap()
    }

    fn lines(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("line {i:05}")).collect()
    }

    struct Parts {
        incident: Incident,
        ring: Vec<RingEntry>,
        kmsg: Vec<String>,
        env: serde_json::Value,
        attachments: Vec<DevcdDump>,
    }

    impl Parts {
        fn new(incident: Incident) -> Parts {
            Parts {
                incident,
                ring: (0..4).map(entry).collect(),
                kmsg: lines(10),
                env: json!({"kernel": "6.8.0", "daemon": "0.0.1"}),
                attachments: Vec::new(),
            }
        }

        fn update(&self) -> BundleUpdate<'_> {
            BundleUpdate {
                incident: &self.incident,
                ring: &self.ring,
                kmsg_tail: &self.kmsg,
                environment: &self.env,
                attachments: &self.attachments,
            }
        }
    }

    fn bundle_dir(state: &Path, id: &str) -> PathBuf {
        state.join("incidents").join(id)
    }

    fn dir_bytes(dir: &Path) -> u64 {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let m = e.metadata().unwrap();
                if m.is_dir() {
                    dir_bytes(&e.path())
                } else {
                    m.len()
                }
            })
            .sum()
    }

    fn read_incident(state: &Path, id: &str) -> Incident {
        let text = fs::read(bundle_dir(state, id).join("incident.json")).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    #[test]
    fn writes_all_files_incident_last() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        w.write(&parts.update()).unwrap();
        let dir = bundle_dir(state.path(), "aa-1");
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "environment.json",
                "incident.json",
                "kmsg-tail.txt",
                "ring.jsonl"
            ]
        );
        let incident_mtime = fs::metadata(dir.join("incident.json"))
            .unwrap()
            .modified()
            .unwrap();
        for n in ["environment.json", "kmsg-tail.txt", "ring.jsonl"] {
            let m = fs::metadata(dir.join(n)).unwrap().modified().unwrap();
            assert!(incident_mtime >= m, "{n}");
        }
        let ring = fs::read_to_string(dir.join("ring.jsonl")).unwrap();
        assert_eq!(ring.lines().count(), 4);
        let first: serde_json::Value = serde_json::from_str(ring.lines().next().unwrap()).unwrap();
        assert_eq!(first["seq"], 0);
        assert_eq!(first["phase"], "pre");
        let kmsg = fs::read_to_string(dir.join("kmsg-tail.txt")).unwrap();
        assert_eq!(kmsg.lines().count(), 10);
        assert!(w.exists("aa-1"));
        assert!(!w.exists("aa-2"));
    }

    #[test]
    fn written_incident_lists_files() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        parts.attachments = vec![dump("devcd1", 100)];
        let out = w.write(&parts.update()).unwrap();
        let names: Vec<&str> = out.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "attachments/devcd-devcd1.bin",
                "environment.json",
                "kmsg-tail.txt",
                "ring.jsonl"
            ]
        );
        let dir = bundle_dir(state.path(), "aa-1");
        for f in &out.files {
            assert_eq!(fs::metadata(dir.join(&f.name)).unwrap().len(), f.bytes);
        }
        assert_eq!(read_incident(state.path(), "aa-1").files, out.files);
    }

    #[test]
    fn rewrite_replaces_atomically() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        w.write(&parts.update()).unwrap();
        parts.incident.status = IncidentStatus::Closed;
        parts.ring.push(entry(9));
        w.write(&parts.update()).unwrap();
        assert_eq!(
            read_incident(state.path(), "aa-1").status,
            IncidentStatus::Closed
        );
        let dir = bundle_dir(state.path(), "aa-1");
        let ring = fs::read_to_string(dir.join("ring.jsonl")).unwrap();
        assert_eq!(ring.lines().count(), 5);
        for e in fs::read_dir(&dir).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            assert!(!name.ends_with(".tmp"), "{name}");
        }
    }

    #[test]
    fn rewrite_of_closed_bundle_keeps_followups() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&parts.update()).unwrap();
        w.append_followups("aa-1", &[json!({"n": 1})]).unwrap();
        let before = fs::read(bundle_dir(state.path(), "aa-1").join("followups.jsonl")).unwrap();
        parts.incident.followup_count = 1;
        w.write(&parts.update()).unwrap();
        let after = fs::read(bundle_dir(state.path(), "aa-1").join("followups.jsonl")).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn truncates_attachments_first() {
        let state = tempfile::tempdir().unwrap();
        let cfg = Config {
            max_bundle_bytes: 20_000,
            ..Config::default()
        };
        let w = writer(state.path(), cfg);
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("devcd1", 100_000)];
        let out = w.write(&parts.update()).unwrap();
        assert_eq!(out.truncated, ["attachment:devcd1"]);
        let dir = bundle_dir(state.path(), "aa-1");
        let att = fs::read(dir.join("attachments").join("devcd-devcd1.bin")).unwrap();
        assert!(!att.is_empty() && att.len() < 100_000);
        assert_eq!(att, parts.attachments[0].data[..att.len()]);
        assert_eq!(
            fs::read_to_string(dir.join("ring.jsonl"))
                .unwrap()
                .lines()
                .count(),
            4
        );
        assert_eq!(
            fs::read_to_string(dir.join("kmsg-tail.txt"))
                .unwrap()
                .lines()
                .count(),
            10
        );
        assert!(dir_bytes(&dir) <= 20_000);
        assert_eq!(
            read_incident(state.path(), "aa-1").collection.truncated,
            ["attachment:devcd1"]
        );
    }

    #[test]
    fn truncates_kmsg_tail_from_oldest_after_attachments() {
        let state = tempfile::tempdir().unwrap();
        let base_dir = tempfile::tempdir().unwrap();
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.kmsg = Vec::new();
        let base_writer = writer(base_dir.path(), Config::default());
        base_writer.write(&parts.update()).unwrap();
        let base = dir_bytes(&bundle_dir(base_dir.path(), "aa-1"));
        let limit = base + 2000;
        let w = writer(
            state.path(),
            Config {
                max_bundle_bytes: limit,
                ..Config::default()
            },
        );
        parts.kmsg = lines(5000);
        parts.attachments = vec![dump("devcd1", 500)];
        let out = w.write(&parts.update()).unwrap();
        assert_eq!(out.truncated, ["attachment:devcd1", "kmsg-tail"]);
        let dir = bundle_dir(state.path(), "aa-1");
        assert!(dir_bytes(&dir) <= limit);
        assert_eq!(
            fs::read(dir.join("attachments").join("devcd-devcd1.bin"))
                .unwrap()
                .len(),
            0
        );
        let kmsg = fs::read_to_string(dir.join("kmsg-tail.txt")).unwrap();
        assert!(kmsg.lines().count() > 10 && kmsg.lines().count() < 5000);
        assert_eq!(kmsg.lines().last().unwrap(), "line 04999");
        assert_ne!(kmsg.lines().next().unwrap(), "line 00000");
        assert_eq!(
            read_incident(state.path(), "aa-1").collection.truncated,
            ["attachment:devcd1", "kmsg-tail"]
        );
    }

    #[test]
    fn no_truncation_under_limit() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("devcd1", 1000)];
        let out = w.write(&parts.update()).unwrap();
        assert!(out.truncated.is_empty());
    }

    #[test]
    fn attachment_names_cannot_escape_the_bundle() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("../../evil", 10)];
        let out = w.write(&parts.update()).unwrap();
        let names: Vec<&str> = out.files.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"attachments/devcd-.._.._evil.bin"));
        assert!(!state.path().join("evil.bin").exists());
        assert!(!state.path().join("incidents").join("evil.bin").exists());
    }

    #[test]
    fn errored_attachment_is_not_written() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        let mut bad = dump("devcd1", 0);
        bad.error = Some("read failed".into());
        parts.attachments = vec![bad];
        let out = w.write(&parts.update()).unwrap();
        assert!(
            out.files
                .iter()
                .all(|f| !f.name.starts_with("attachments/"))
        );
        assert!(
            !bundle_dir(state.path(), "aa-1")
                .join("attachments")
                .exists()
        );
    }

    #[test]
    fn bad_incident_id_is_rejected() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        for id in ["", "..", ".", "a/b", "../x", ".hidden", "x.removing"] {
            let parts = Parts::new(incident(id, IncidentStatus::Open, 1, false));
            let err = w.write(&parts.update()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{id:?}");
            assert!(!w.exists(id));
            assert!(w.append_followups(id, &[json!({})]).is_err());
        }
    }

    #[test]
    fn followups_append_in_one_batch_and_are_counted() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&parts.update()).unwrap();
        assert_eq!(w.count_followups("aa-1").unwrap(), 0);
        w.append_followups("aa-1", &[json!({"n": 1}), json!({"n": 2})])
            .unwrap();
        w.append_followups("aa-1", &[]).unwrap();
        let text =
            fs::read_to_string(bundle_dir(state.path(), "aa-1").join("followups.jsonl")).unwrap();
        assert_eq!(text, "{\"n\":1}\n{\"n\":2}\n");
        assert_eq!(w.count_followups("aa-1").unwrap(), 2);
        assert!(w.has_bundle("aa-1"));
        assert!(!w.has_bundle("aa-2"));
    }

    #[test]
    fn followup_on_missing_bundle_is_error() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        assert!(w.append_followups("zz-9", &[json!({})]).is_err());
        assert!(w.count_followups("zz-9").is_err());
        assert!(!bundle_dir(state.path(), "zz-9").exists());
    }

    #[test]
    fn followup_after_torn_line_starts_new_line() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&parts.update()).unwrap();
        let path = bundle_dir(state.path(), "aa-1").join("followups.jsonl");
        fs::write(&path, "{\"n\":1}\n{\"n\":").unwrap();
        w.append_followups("aa-1", &[json!({"n": 3})]).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().last().unwrap(), "{\"n\":3}");
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn a_big_suppressed_file_is_rotated_once() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let path = state.path().join("suppressed.jsonl");
        fs::write(&path, vec![b'x'; (SUPPRESSED_MAX_BYTES + 1) as usize]).unwrap();
        w.append_suppressed(&[json!({"a": 1})]).unwrap();
        let rotated = fs::read(state.path().join("suppressed.jsonl.1")).unwrap();
        assert_eq!(rotated.len() as u64, SUPPRESSED_MAX_BYTES + 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"a\":1}\n");
        fs::write(&path, vec![b'y'; (SUPPRESSED_MAX_BYTES + 1) as usize]).unwrap();
        w.append_suppressed(&[json!({"a": 2})]).unwrap();
        let rotated = fs::read(state.path().join("suppressed.jsonl.1")).unwrap();
        assert_eq!(rotated[0], b'y');
    }

    #[test]
    fn a_bundle_with_only_the_first_incident_json_is_adopted_as_interrupted() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        w.write(&parts.update()).unwrap();
        let dir = bundle_dir(state.path(), "aa-1");
        for name in ["ring.jsonl", "kmsg-tail.txt", "environment.json"] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        let swept = w.mark_interrupted_on_startup().unwrap();
        assert_eq!(swept.ids, ["aa-1"]);
        assert_eq!(
            read_incident(state.path(), "aa-1").status,
            IncidentStatus::Interrupted
        );
        assert!(w.rotate().unwrap().ids.is_empty());
        assert!(dir.join("incident.json").is_file());
    }

    #[test]
    fn suppressed_lines_append() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        w.append_suppressed(&[json!({"a": 1})]).unwrap();
        w.append_suppressed(&[json!({"a": 2})]).unwrap();
        let text = fs::read_to_string(state.path().join("suppressed.jsonl")).unwrap();
        assert_eq!(text, "{\"a\":1}\n{\"a\":2}\n");
    }

    #[test]
    fn interrupted_on_startup() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let open = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        let closed = Parts::new(incident("aa-2", IncidentStatus::Closed, 2, false));
        w.write(&open.update()).unwrap();
        w.write(&closed.update()).unwrap();
        let ring_before = fs::read(bundle_dir(state.path(), "aa-1").join("ring.jsonl")).unwrap();
        let closed_before =
            fs::read(bundle_dir(state.path(), "aa-2").join("incident.json")).unwrap();
        let changed = w.mark_interrupted_on_startup().unwrap().ids;
        assert_eq!(changed, ["aa-1"]);
        assert_eq!(
            read_incident(state.path(), "aa-1").status,
            IncidentStatus::Interrupted
        );
        let ring_after = fs::read(bundle_dir(state.path(), "aa-1").join("ring.jsonl")).unwrap();
        assert_eq!(ring_before, ring_after);
        let closed_after =
            fs::read(bundle_dir(state.path(), "aa-2").join("incident.json")).unwrap();
        assert_eq!(closed_before, closed_after);
        assert!(w.mark_interrupted_on_startup().unwrap().ids.is_empty());
    }

    #[test]
    fn interrupted_marking_continues_after_a_failed_write() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        for id in ["aa-1", "aa-2"] {
            let parts = Parts::new(incident(id, IncidentStatus::Open, 1, false));
            w.write(&parts.update()).unwrap();
        }
        let locked = bundle_dir(state.path(), "aa-1");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let sweep = w.mark_interrupted_on_startup().unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(sweep.ids, ["aa-2"]);
        assert_eq!(sweep.failures.len(), 1);
        assert_eq!(sweep.failures[0].id, "aa-1");
        assert_eq!(
            read_incident(state.path(), "aa-2").status,
            IncidentStatus::Interrupted
        );
        assert_eq!(
            read_incident(state.path(), "aa-1").status,
            IncidentStatus::Open
        );
    }

    #[test]
    fn rotation_reports_failures_next_to_removed_ids() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 1,
                ..Config::default()
            },
        );
        for (id, opened) in [("aa-1", 1), ("aa-2", 2), ("aa-3", 3)] {
            let parts = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            w.write(&parts.update()).unwrap();
        }
        let blocker = state.path().join("incidents/aa-1.removing/inner");
        fs::create_dir_all(&blocker).unwrap();
        fs::write(blocker.join("file"), "x").unwrap();
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o555)).unwrap();
        let sweep = w.rotate().unwrap();
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(sweep.ids, ["aa-2", "aa-3"]);
        assert_eq!(sweep.failures.len(), 1);
        assert_eq!(sweep.failures[0].id, "aa-1");
        assert!(w.exists("aa-1"));
    }

    #[test]
    fn rotation_keeps_pinned_and_open() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 2,
                ..Config::default()
            },
        );
        let specs = [
            ("aa-1", IncidentStatus::Closed, 1, true),
            ("aa-2", IncidentStatus::Open, 2, false),
            ("aa-3", IncidentStatus::Closed, 3, false),
            ("aa-4", IncidentStatus::Interrupted, 4, false),
        ];
        for (id, status, opened, pinned) in specs {
            let parts = Parts::new(incident(id, status, opened, pinned));
            w.write(&parts.update()).unwrap();
        }
        let removed = w.rotate().unwrap().ids;
        assert_eq!(removed, ["aa-3", "aa-4"]);
        assert!(w.exists("aa-1"));
        assert!(w.exists("aa-2"));
        assert!(!w.exists("aa-3"));
        assert!(!bundle_dir(state.path(), "aa-3").exists());
        assert!(w.rotate().unwrap().ids.is_empty());
    }

    #[test]
    fn rotation_removes_oldest_first() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 2,
                ..Config::default()
            },
        );
        for (id, opened) in [("aa-5", 50), ("aa-1", 10), ("aa-3", 30), ("aa-4", 40)] {
            let parts = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            w.write(&parts.update()).unwrap();
        }
        assert_eq!(w.rotate().unwrap().ids, ["aa-1", "aa-3"]);
    }

    #[test]
    fn rotation_enforces_total_bytes() {
        let state = tempfile::tempdir().unwrap();
        let probe = tempfile::tempdir().unwrap();
        let probe_writer = writer(probe.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("devcd1", 5000)];
        probe_writer.write(&parts.update()).unwrap();
        let one = dir_bytes(&bundle_dir(probe.path(), "aa-1"));
        let w = writer(
            state.path(),
            Config {
                max_total_bytes: one * 2 + one / 2,
                ..Config::default()
            },
        );
        for (id, opened) in [("aa-1", 1), ("aa-2", 2), ("aa-3", 3)] {
            let mut p = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            p.attachments = vec![dump("devcd1", 5000)];
            w.write(&p.update()).unwrap();
        }
        assert_eq!(w.rotate().unwrap().ids, ["aa-1"]);
    }

    #[test]
    fn rotation_stops_when_only_protected_remain() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 1,
                ..Config::default()
            },
        );
        for (id, status, pinned) in [
            ("aa-1", IncidentStatus::Open, false),
            ("aa-2", IncidentStatus::Closed, true),
        ] {
            let parts = Parts::new(incident(id, status, 1, pinned));
            w.write(&parts.update()).unwrap();
        }
        assert!(w.rotate().unwrap().ids.is_empty());
        assert!(w.exists("aa-1") && w.exists("aa-2"));
    }

    #[test]
    fn unreadable_bundles_are_left_alone_and_listed() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 1,
                ..Config::default()
            },
        );
        let missing = bundle_dir(state.path(), "bb-1");
        fs::create_dir_all(&missing).unwrap();
        fs::write(missing.join("ring.jsonl"), "x\n").unwrap();
        let garbage = bundle_dir(state.path(), "bb-2");
        fs::create_dir_all(&garbage).unwrap();
        fs::write(garbage.join("incident.json"), "{not json").unwrap();
        fs::write(state.path().join("incidents").join("stray.txt"), "x").unwrap();
        for (id, opened) in [("aa-1", 1), ("aa-2", 2)] {
            let parts = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            w.write(&parts.update()).unwrap();
        }
        assert_eq!(w.unreadable_incidents().unwrap(), ["bb-1", "bb-2"]);
        assert!(w.mark_interrupted_on_startup().unwrap().ids.is_empty());
        assert!(missing.join("ring.jsonl").exists());
        assert_eq!(
            fs::read(garbage.join("incident.json")).unwrap(),
            b"{not json"
        );
        assert!(!w.exists("bb-1") && !w.exists("bb-2"));
    }

    #[test]
    fn attachments_live_in_subdirectory() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("devcd1", 100), dump("devcd2", 50)];
        let out = w.write(&parts.update()).unwrap();
        let dir = bundle_dir(state.path(), "aa-1");
        assert!(dir.join("attachments").is_dir());
        assert_eq!(
            fs::read(dir.join("attachments").join("devcd-devcd2.bin"))
                .unwrap()
                .len(),
            50
        );
        assert!(!dir.join("devcd-devcd1.bin").exists());
        let names: Vec<&str> = out.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            &names[..2],
            [
                "attachments/devcd-devcd1.bin",
                "attachments/devcd-devcd2.bin"
            ]
        );
        w.write(&parts.update()).unwrap();
        let tmp_free = fs::read_dir(dir.join("attachments"))
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp"));
        assert!(tmp_free);
    }

    #[test]
    fn unchanged_attachment_is_not_rewritten() {
        use std::os::unix::fs::MetadataExt;
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        parts.attachments = vec![dump("devcd1", 100)];
        w.write(&parts.update()).unwrap();
        let path = bundle_dir(state.path(), "aa-1")
            .join("attachments")
            .join("devcd-devcd1.bin");
        let first = fs::metadata(&path).unwrap().ino();
        w.write(&parts.update()).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), first);
        parts.attachments = vec![dump("devcd1", 120)];
        w.write(&parts.update()).unwrap();
        let grown = fs::metadata(&path).unwrap();
        assert_ne!(grown.ino(), first);
        assert_eq!(grown.len(), 120);
    }

    #[test]
    fn leftover_dir_is_not_an_incident() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let dir = bundle_dir(state.path(), "aa-1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ring.jsonl"), "x\n").unwrap();
        assert!(!w.exists("aa-1"));
        let parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        w.write(&parts.update()).unwrap();
        assert!(w.exists("aa-1"));
        assert_eq!(read_incident(state.path(), "aa-1").incident_id, "aa-1");
        assert_ne!(fs::read(dir.join("ring.jsonl")).unwrap(), b"x\n");
    }

    #[test]
    fn rotation_removes_leftovers_first_and_counts_their_bytes() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_total_bytes: 50_000,
                ..Config::default()
            },
        );
        let parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&parts.update()).unwrap();
        let leftover = bundle_dir(state.path(), "bb-1");
        fs::create_dir_all(leftover.join("attachments")).unwrap();
        fs::write(
            leftover.join("attachments").join("devcd-x.bin"),
            vec![0u8; 60_000],
        )
        .unwrap();
        assert_eq!(w.rotate().unwrap().ids, ["bb-1"]);
        assert!(!leftover.exists());
        assert!(w.exists("aa-1"));
    }

    #[test]
    fn rotation_removes_leftovers_before_closed_incidents() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 1,
                ..Config::default()
            },
        );
        for (id, opened) in [("aa-1", 1), ("aa-2", 2)] {
            let parts = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            w.write(&parts.update()).unwrap();
        }
        fs::create_dir_all(bundle_dir(state.path(), "bb-1")).unwrap();
        assert_eq!(w.rotate().unwrap().ids, ["bb-1", "aa-1"]);
    }

    #[test]
    fn rotation_skips_bundle_being_written() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_total_bytes: 1,
                ..Config::default()
            },
        );
        fs::create_dir_all(bundle_dir(state.path(), "bb-1")).unwrap();
        fs::write(bundle_dir(state.path(), "bb-1").join("ring.jsonl"), "x\n").unwrap();
        let guard = WriteGuard::new(&w.writing, "bb-1");
        assert!(w.rotate().unwrap().ids.is_empty());
        assert!(bundle_dir(state.path(), "bb-1").exists());
        drop(guard);
        assert_eq!(w.rotate().unwrap().ids, ["bb-1"]);
    }

    #[test]
    fn rotation_leaves_no_removing_dirs() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 1,
                ..Config::default()
            },
        );
        for (id, opened) in [("aa-1", 1), ("aa-2", 2)] {
            let parts = Parts::new(incident(id, IncidentStatus::Closed, opened, false));
            w.write(&parts.update()).unwrap();
        }
        assert_eq!(w.rotate().unwrap().ids, ["aa-1"]);
        let names: Vec<String> = fs::read_dir(state.path().join("incidents"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["aa-2"]);
    }

    fn plant_crash_leftovers(state: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let removing = bundle_dir(state, "x.removing");
        fs::create_dir_all(&removing).unwrap();
        fs::write(removing.join("ring.jsonl"), "x\n").unwrap();
        let bundle = bundle_dir(state, "aa-1");
        let tmp = bundle.join("ring.jsonl.tmp");
        let att_tmp = bundle.join("attachments").join("devcd-a.bin.tmp");
        fs::write(&tmp, "partial").unwrap();
        fs::write(&att_tmp, "partial").unwrap();
        (removing, tmp, att_tmp)
    }

    fn writer_with_bundle(state: &Path) -> BundleWriter {
        let w = writer(state, Config::default());
        let mut parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        parts.attachments = vec![dump("devcd1", 10)];
        w.write(&parts.update()).unwrap();
        w
    }

    #[test]
    fn new_removes_removing_dirs_and_stale_tmp_files() {
        let state = tempfile::tempdir().unwrap();
        drop(writer_with_bundle(state.path()));
        let (removing, tmp, att_tmp) = plant_crash_leftovers(state.path());
        let w = writer(state.path(), Config::default());
        assert!(!removing.exists() && !tmp.exists() && !att_tmp.exists());
        assert!(w.exists("aa-1"));
        assert!(bundle_dir(state.path(), "aa-1").join("ring.jsonl").exists());
    }

    #[test]
    fn startup_path_removes_removing_dirs_and_stale_tmp_files() {
        let state = tempfile::tempdir().unwrap();
        let w = writer_with_bundle(state.path());
        let (removing, tmp, att_tmp) = plant_crash_leftovers(state.path());
        assert!(w.unreadable_incidents().unwrap().is_empty());
        assert!(w.rotate().unwrap().ids.is_empty());
        assert!(removing.exists());
        w.mark_interrupted_on_startup().unwrap();
        assert!(!removing.exists() && !tmp.exists() && !att_tmp.exists());
    }

    #[test]
    fn write_failure_is_reported_not_fatal() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let incidents = state.path().join("incidents");
        fs::set_permissions(&incidents, fs::Permissions::from_mode(0o555)).unwrap();
        let parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        let res = w.write(&parts.update());
        fs::set_permissions(&incidents, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(res.is_err());
        assert!(!w.exists("aa-1"));
    }

    #[test]
    fn new_creates_incidents_dir() {
        let state = tempfile::tempdir().unwrap();
        let nested = state.path().join("var").join("state");
        let _ = writer(&nested, Config::default());
        assert!(nested.join("incidents").is_dir());
    }

    #[test]
    fn read_incident_roundtrips_and_reports_missing() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
        w.write(&parts.update()).unwrap();
        let got = w.read_incident("aa-1").unwrap();
        assert_eq!(got.incident_id, "aa-1");
        assert_eq!(got.status, IncidentStatus::Open);
        assert_eq!(
            w.read_incident("aa-2").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            w.read_incident("../x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn rewrite_incident_touches_only_incident_json() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let parts = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&parts.update()).unwrap();
        let dir = bundle_dir(state.path(), "aa-1");
        let ring_before = fs::read(dir.join("ring.jsonl")).unwrap();
        let kmsg_before = fs::read(dir.join("kmsg-tail.txt")).unwrap();
        let mut got = w.read_incident("aa-1").unwrap();
        got.followup_count = 7;
        w.rewrite_incident(&got).unwrap();
        assert_eq!(w.read_incident("aa-1").unwrap().followup_count, 7);
        assert_eq!(fs::read(dir.join("ring.jsonl")).unwrap(), ring_before);
        assert_eq!(fs::read(dir.join("kmsg-tail.txt")).unwrap(), kmsg_before);
        let leftovers = fs::read_dir(&dir)
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
        let missing = incident("aa-9", IncidentStatus::Closed, 1, false);
        assert_eq!(
            w.rewrite_incident(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn pinned_for_boot_matches_only_pinned_incidents_of_that_boot() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        assert!(!w.pinned_for_boot("a1b2c3d4-0000"));
        let plain = Parts::new(incident("aa-1", IncidentStatus::Closed, 1, false));
        w.write(&plain.update()).unwrap();
        assert!(!w.pinned_for_boot("a1b2c3d4-0000"));
        let pinned = Parts::new(incident("aa-2", IncidentStatus::Closed, 2, true));
        w.write(&pinned.update()).unwrap();
        assert!(w.pinned_for_boot("a1b2c3d4-0000"));
        assert!(!w.pinned_for_boot("ffffffff-0000"));
    }

    fn boot_incident(id: &str, boot: &str, opened: u64, pinned: bool) -> Incident {
        let mut i = incident(id, IncidentStatus::Closed, opened, pinned);
        i.node.boot_id = boot.into();
        i
    }

    fn qrec(target: &str, until: &str) -> crate::schema::v1::QuarantineRec {
        crate::schema::v1::QuarantineRec {
            target: target.into(),
            reason: "test".into(),
            until: until.into(),
        }
    }

    #[test]
    fn same_boot_quarantine_is_restored() {
        use crate::classify::QuarantineScope;
        use crate::quarantine::{Quarantine, Target};
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut this_boot = incident("aa-1", IncidentStatus::Interrupted, 1, true);
        this_boot.quarantine = vec![
            qrec("gpu:0000:3b:00.0", "boot"),
            qrec("gpu:0000:5e:00.0", "incident"),
            qrec("gpu:0000:19:00.0", "until_recovery"),
            qrec("pid:77:5", "boot"),
            qrec("garbage", "boot"),
        ];
        let mut other = boot_incident("bb-1", "ffffffff-0000", 2, true);
        other.quarantine = vec![qrec("gpu:0000:86:00.0", "boot")];
        for i in [this_boot, other] {
            w.write(&Parts::new(i).update()).unwrap();
        }
        w.write_quarantine_state(&crate::quarantine::StateFile {
            boot_id: "a1b2c3d4-0000".into(),
            entries: vec![crate::quarantine::StateEntry {
                target: "gpu:0000:19:00.0".into(),
                until: "until_recovery".into(),
                reason: "test".into(),
            }],
        })
        .unwrap();
        let q = Quarantine::new();
        assert_eq!(w.restore_quarantine("a1b2c3d4-0000", &q), 3);
        let gpu = |s: &str| Target::Gpu(Bdf::parse(s).unwrap());
        assert_eq!(
            q.scope_of(&gpu("0000:3b:00.0")),
            Some(QuarantineScope::Boot)
        );
        assert_eq!(
            q.scope_of(&gpu("0000:19:00.0")),
            Some(QuarantineScope::UntilRecovery)
        );
        assert_eq!(
            q.scope_of(&Target::Pid { pid: 77, start: 5 }),
            Some(QuarantineScope::Boot)
        );
        assert!(!q.contains(&gpu("0000:5e:00.0")));
        assert!(!q.contains(&gpu("0000:86:00.0")));
    }

    #[test]
    fn a_corrupt_quarantine_state_is_kept_aside_not_overwritten() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        fs::write(state.path().join("quarantine.json"), "{\"boot_id\": [").unwrap();
        let kept = w
            .set_aside_corrupt_quarantine_state(1234)
            .unwrap()
            .expect("moved");
        assert_eq!(kept.file_name().unwrap(), "quarantine.json.corrupt-1234");
        assert_eq!(fs::read_to_string(&kept).unwrap(), "{\"boot_id\": [");
        assert!(!state.path().join("quarantine.json").exists());
        assert!(
            w.set_aside_corrupt_quarantine_state(1235)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_second_corrupt_state_in_the_same_millisecond_does_not_replace_the_first() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        fs::write(state.path().join("quarantine.json"), "first").unwrap();
        let first = w.set_aside_corrupt_quarantine_state(7).unwrap().unwrap();
        fs::write(state.path().join("quarantine.json"), "second").unwrap();
        let second = w.set_aside_corrupt_quarantine_state(7).unwrap().unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read_to_string(first).unwrap(), "first");
        assert_eq!(fs::read_to_string(second).unwrap(), "second");
    }

    #[test]
    fn a_valid_or_missing_quarantine_state_is_left_alone() {
        use crate::quarantine::StateFile;
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        assert!(w.set_aside_corrupt_quarantine_state(1).unwrap().is_none());
        w.write_quarantine_state(&StateFile {
            boot_id: "a1b2c3d4-0000".into(),
            entries: Vec::new(),
        })
        .unwrap();
        assert!(w.set_aside_corrupt_quarantine_state(1).unwrap().is_none());
        assert!(state.path().join("quarantine.json").exists());
    }

    #[test]
    fn a_quarantine_state_that_is_not_a_regular_file_is_kept_aside() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        std::os::unix::fs::symlink("/dev/zero", state.path().join("quarantine.json")).unwrap();
        let kept = w.set_aside_corrupt_quarantine_state(5).unwrap().unwrap();
        assert!(fs::symlink_metadata(kept).unwrap().file_type().is_symlink());
        assert!(!state.path().join("quarantine.json").exists());
    }

    #[test]
    fn an_unreadable_quarantine_state_is_not_called_corrupt_and_not_moved() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let path = state.path().join("quarantine.json");
        fs::write(&path, "{\"boot_id\": \"b\", \"entries\": []}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(w.set_aside_corrupt_quarantine_state(9).is_err());
        assert!(path.exists());
        let kept = fs::read_dir(state.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(!kept);
    }

    #[test]
    fn moving_aside_never_replaces_an_existing_name() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("quarantine.json");
        let to = dir.path().join("quarantine.json.corrupt-1");
        fs::write(&from, "new").unwrap();
        fs::write(&to, "old").unwrap();
        let err = move_without_replacing(&from, &to).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&to).unwrap(), "old");
        assert_eq!(fs::read_to_string(&from).unwrap(), "new");
        let free = dir.path().join("quarantine.json.corrupt-2");
        move_without_replacing(&from, &free).unwrap();
        assert_eq!(fs::read_to_string(&free).unwrap(), "new");
        assert!(!from.exists());
    }

    #[test]
    fn a_lifted_recovery_quarantine_is_not_restored() {
        use crate::quarantine::{Quarantine, StateFile};
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut this_boot = incident("aa-1", IncidentStatus::Closed, 1, true);
        this_boot.quarantine = vec![
            qrec("gpu:0000:19:00.0", "until_recovery"),
            qrec("gpu:0000:3b:00.0", "boot"),
        ];
        w.write(&Parts::new(this_boot).update()).unwrap();
        let q = Quarantine::new();
        assert_eq!(w.restore_quarantine("a1b2c3d4-0000", &q), 1);
        w.write_quarantine_state(&StateFile {
            boot_id: "a1b2c3d4-0000".into(),
            entries: Vec::new(),
        })
        .unwrap();
        let q = Quarantine::new();
        assert_eq!(w.restore_quarantine("a1b2c3d4-0000", &q), 1);
        assert!(!q.contains(&crate::quarantine::Target::Gpu(
            Bdf::parse("0000:19:00.0").unwrap()
        )));
    }

    #[test]
    fn a_stalled_read_quarantine_without_a_bundle_is_restored() {
        use crate::classify::QuarantineScope;
        use crate::quarantine::{Quarantine, StateEntry, StateFile, Target};
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        w.write_quarantine_state(&StateFile {
            boot_id: "a1b2c3d4-0000".into(),
            entries: vec![StateEntry {
                target: "gpu:0000:3b:00.0".into(),
                until: "boot".into(),
                reason: "stalled_read".into(),
            }],
        })
        .unwrap();
        let q = Quarantine::new();
        assert_eq!(w.restore_quarantine("a1b2c3d4-0000", &q), 1);
        let gpu = Target::Gpu(Bdf::parse("0000:3b:00.0").unwrap());
        assert_eq!(q.scope_of(&gpu), Some(QuarantineScope::Boot));
        let other_boot = Quarantine::new();
        assert_eq!(w.restore_quarantine("ffffffff-0000", &other_boot), 0);
        assert!(other_boot.snapshot().is_empty());
    }

    #[test]
    fn unknown_boot_restores_no_quarantine() {
        use crate::quarantine::Quarantine;
        let state = tempfile::tempdir().unwrap();
        let w = writer(state.path(), Config::default());
        let mut i = boot_incident("aa-1", "unknown", 1, true);
        i.quarantine = vec![qrec("gpu:0000:3b:00.0", "boot")];
        w.write(&Parts::new(i).update()).unwrap();
        let q = Quarantine::new();
        assert_eq!(w.restore_quarantine("unknown", &q), 0);
        assert!(q.snapshot().is_empty());
    }

    #[test]
    fn pins_of_old_boots_rotate_and_do_not_starve_new_incidents() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 5,
                ..Config::default()
            },
        );
        for n in 1..=6u64 {
            let boot = format!("b{n}");
            let i = boot_incident(&format!("aa-{n}"), &boot, n, true);
            w.write(&Parts::new(i).update()).unwrap();
        }
        let fresh = boot_incident("aa-7", "b6", 7, false);
        w.write(&Parts::new(fresh).update()).unwrap();
        let sweep = w.rotate().unwrap();
        assert_eq!(sweep.ids, ["aa-1", "aa-2"]);
        assert!(!sweep.pinned_over_budget);
        assert!(w.exists("aa-7"));
    }

    #[test]
    fn pins_over_budget_keep_the_newest_incident_and_say_so() {
        let state = tempfile::tempdir().unwrap();
        let w = writer(
            state.path(),
            Config {
                max_incidents: 2,
                ..Config::default()
            },
        );
        for n in 1..=4u64 {
            let i = boot_incident(&format!("aa-{n}"), &format!("b{n}"), n, true);
            w.write(&Parts::new(i).update()).unwrap();
        }
        for n in 5..=6u64 {
            let i = boot_incident(&format!("aa-{n}"), "b4", n, false);
            w.write(&Parts::new(i).update()).unwrap();
        }
        let sweep = w.rotate().unwrap();
        assert_eq!(sweep.ids, ["aa-5"]);
        assert!(sweep.pinned_over_budget);
        assert!(w.exists("aa-6"));
        assert!((1..=4).all(|n| w.exists(&format!("aa-{n}"))));
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn assert_tree_private(dir: &Path) {
        assert_eq!(mode_of(dir) & 0o077, 0, "{}", dir.display());
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_tree_private(&path);
            } else {
                assert_eq!(mode_of(&path), 0o600, "{}", path.display());
            }
        }
    }

    fn run_with_umask(mask: libc::mode_t, f: impl FnOnce()) {
        let old = unsafe { libc::umask(mask) };
        f();
        unsafe { libc::umask(old) };
    }

    #[test]
    fn new_state_dir_and_files_are_private_under_any_umask() {
        for mask in [0o000, 0o022, 0o077] {
            let base = tempfile::tempdir().unwrap();
            let state = base.path().join("nested").join("state");
            run_with_umask(mask, || {
                let w = writer(&state, Config::default());
                let mut parts = Parts::new(incident("aa-1", IncidentStatus::Open, 1, false));
                parts.attachments = vec![dump("devcd1", 16)];
                w.write(&parts.update()).unwrap();
                w.write(&parts.update()).unwrap();
                w.append_followups("aa-1", &[json!({"a": 1})]).unwrap();
                w.append_suppressed(&[json!({"a": 1})]).unwrap();
            });
            assert_tree_private(&state);
            assert_eq!(mode_of(&state), 0o700, "umask {mask:o}");
            assert_eq!(mode_of(&bundle_dir(&state, "aa-1")), 0o700);
            assert_eq!(
                mode_of(&bundle_dir(&state, "aa-1").join("attachments")),
                0o700
            );
            assert_eq!(
                mode_of(&bundle_dir(&state, "aa-1").join("followups.jsonl")),
                0o600
            );
            assert_eq!(mode_of(&state.join("suppressed.jsonl")), 0o600);
        }
    }

    #[test]
    fn existing_state_dir_mode_is_kept() {
        let base = tempfile::tempdir().unwrap();
        let state = base.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        let w = writer(&state, Config::default());
        w.write(&Parts::new(incident("aa-1", IncidentStatus::Open, 1, false)).update())
            .unwrap();
        assert_eq!(mode_of(&state), 0o755);
        assert_eq!(mode_of(&state.join("incidents")), 0o700);
        assert_tree_private(&state.join("incidents"));
    }

    #[test]
    fn append_lines_never_blocks_on_a_fifo() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(append_lines(&worker_path, &[json!({"a": 1})]));
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("append_lines blocked on a FIFO");
        assert!(result.is_err());
    }

    #[test]
    fn append_lines_refuses_a_symlink_and_leaves_its_target_alone() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, "keep\n").unwrap();
        let link = dir.path().join("ledger.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(append_lines(&link, &[json!({"a": 1})]).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep\n");
    }

    #[test]
    fn append_lines_tightens_the_mode_of_an_existing_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        fs::write(&path, "{\"a\":0}\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        append_lines(&path, &[json!({"a": 1})]).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"a\":0}\n{\"a\":1}\n");
    }

    #[test]
    fn append_lines_closes_a_torn_last_line() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        fs::write(&path, "{\"a\":").unwrap();
        append_lines(&path, &[json!({"a": 1})]).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"a\":\n{\"a\":1}\n");
    }
}
