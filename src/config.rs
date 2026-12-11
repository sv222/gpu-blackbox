use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::classify::PolicyConfig;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/gpu-blackbox/config.toml";
pub const MAX_WINDOW_SECONDS: u64 = 31_536_000;
pub const DEFAULT_HOOK_TIMEOUT_SECONDS: u64 = 30;
pub const MAX_HOOK_TIMEOUT_SECONDS: u64 = 3600;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CmdlinePolicy {
    Argv0,
    Full,
    None,
}

#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    #[error(
        "cannot read {path}: {source}. Pass a readable file with --config, or remove --config to use the defaults"
    )]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot parse config{}: {source}", path_suffix(.path))]
    Parse {
        path: Option<PathBuf>,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

fn path_suffix(path: &Option<PathBuf>) -> String {
    match path {
        Some(p) => format!(" {}", p.display()),
        None => String::new(),
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub period_ms: u64,
    pub ring_seconds: u64,
    pub quiet_seconds: u64,
    pub max_incident_seconds: u64,
    pub chronic_seconds: u64,
    pub max_followups: u64,
    pub max_new_incidents_per_hour: u64,
    pub max_backfill_incidents: u64,
    pub kmsg_tail_records: usize,
    pub max_bundle_bytes: u64,
    pub max_incidents: usize,
    pub max_total_bytes: u64,
    pub max_devcd_bytes: u64,
    pub read_cap_bytes: u64,
    pub cmdline_policy: CmdlinePolicy,
    pub redact_home: bool,
    pub redact_extra: Vec<String>,
    pub nvml_lib: Option<PathBuf>,
    pub telemetry: bool,
    pub telemetry_period_ms: u64,
    pub kmsg_path: PathBuf,
    pub pmsg_path: PathBuf,
    pub stall_factor: u64,
    pub stall_min_ms: u64,
    pub max_leaked_threads: usize,
    pub policy: PolicyConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub env_allowlist: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics_textfile: Option<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub on_incident: Vec<String>,
    #[serde(skip_serializing_if = "is_default_hook_timeout")]
    pub on_incident_timeout_seconds: u64,
}

fn is_default_hook_timeout(seconds: &u64) -> bool {
    *seconds == DEFAULT_HOOK_TIMEOUT_SECONDS
}

impl Default for Config {
    fn default() -> Self {
        Config {
            period_ms: 5000,
            ring_seconds: 120,
            quiet_seconds: 10,
            max_incident_seconds: 60,
            chronic_seconds: 3600,
            max_followups: 1000,
            max_new_incidents_per_hour: 10,
            max_backfill_incidents: 5,
            kmsg_tail_records: 2000,
            max_bundle_bytes: 67_108_864,
            max_incidents: 50,
            max_total_bytes: 1_073_741_824,
            max_devcd_bytes: 16_777_216,
            read_cap_bytes: 65_536,
            cmdline_policy: CmdlinePolicy::Argv0,
            redact_home: true,
            redact_extra: Vec::new(),
            nvml_lib: None,
            telemetry: true,
            telemetry_period_ms: 5000,
            kmsg_path: PathBuf::from("/dev/kmsg"),
            pmsg_path: PathBuf::from("/dev/pmsg0"),
            stall_factor: 3,
            stall_min_ms: 5000,
            max_leaked_threads: 4,
            policy: PolicyConfig::default(),
            env_allowlist: Vec::new(),
            metrics_textfile: None,
            on_incident: Vec::new(),
            on_incident_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
        match path {
            Some(p) => Config::load_at(p, true),
            None => Config::load_at(Path::new(DEFAULT_CONFIG_PATH), false),
        }
    }

    fn load_at(path: &Path, required: bool) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text, Some(path)),
            Err(e) if !required && e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    pub fn from_toml_str(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, None)
    }

    fn parse(text: &str, path: Option<&Path>) -> Result<Config, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.map(Path::to_path_buf),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let windows = [
            ("quiet_seconds", self.quiet_seconds),
            ("max_incident_seconds", self.max_incident_seconds),
            ("chronic_seconds", self.chronic_seconds),
            ("ring_seconds", self.ring_seconds),
        ];
        for (name, value) in windows {
            if value > MAX_WINDOW_SECONDS {
                return Err(ConfigError::Invalid(format!(
                    "{name} must be at most {MAX_WINDOW_SECONDS}, got {value}"
                )));
            }
        }
        if self.telemetry_period_ms == 0 {
            return Err(ConfigError::Invalid(
                "telemetry_period_ms must be above 0".into(),
            ));
        }
        if self.period_ms == 0 {
            return Err(ConfigError::Invalid("period_ms must be above 0".into()));
        }
        for key in &self.env_allowlist {
            if !is_env_key(key) {
                return Err(ConfigError::Invalid(format!(
                    "env_allowlist key {key:?} must match [A-Za-z_][A-Za-z0-9_]*"
                )));
            }
        }
        self.validate_exports()
    }

    fn validate_exports(&self) -> Result<(), ConfigError> {
        if let Some(path) = &self.metrics_textfile
            && path.file_name().is_none()
        {
            return Err(ConfigError::Invalid(
                "metrics_textfile must be a path to a file".into(),
            ));
        }
        if self
            .on_incident
            .first()
            .is_some_and(|program| program.trim().is_empty())
        {
            return Err(ConfigError::Invalid(
                "on_incident must start with a program name, got an empty string".into(),
            ));
        }
        if self.on_incident.iter().any(|arg| arg.contains('\0')) {
            return Err(ConfigError::Invalid(
                "on_incident arguments must not contain a NUL byte".into(),
            ));
        }
        if !(1..=MAX_HOOK_TIMEOUT_SECONDS).contains(&self.on_incident_timeout_seconds) {
            return Err(ConfigError::Invalid(format!(
                "on_incident_timeout_seconds must be from 1 to {MAX_HOOK_TIMEOUT_SECONDS}, got {}",
                self.on_incident_timeout_seconds
            )));
        }
        Ok(())
    }

    pub fn hash(&self) -> String {
        let canonical = serde_json::to_vec(self).expect("config serializes to JSON");
        format!("{:016x}", fnv1a_64(&canonical))
    }
}

fn is_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::classify::QuarantineScope;

    #[test]
    fn default_config_values() {
        let c = Config::default();
        assert_eq!(c.period_ms, 5000);
        assert_eq!(c.quiet_seconds, 10);
        assert_eq!(c.max_leaked_threads, 4);
        assert_eq!(c.cmdline_policy, CmdlinePolicy::Argv0);
        assert_eq!(c.kmsg_path, PathBuf::from("/dev/kmsg"));
    }

    #[test]
    fn toml_overrides_one_field() {
        let c = Config::from_toml_str("period_ms = 2000").unwrap();
        assert_eq!(c.period_ms, 2000);
        assert_eq!(
            c,
            Config {
                period_ms: 2000,
                ..Config::default()
            }
        );
    }

    #[test]
    fn toml_sets_enum_and_path() {
        let c =
            Config::from_toml_str("cmdline_policy = \"full\"\nnvml_lib = \"/opt/libnvidia-ml.so\"")
                .unwrap();
        assert_eq!(c.cmdline_policy, CmdlinePolicy::Full);
        assert_eq!(c.nvml_lib, Some(PathBuf::from("/opt/libnvidia-ml.so")));
    }

    #[test]
    fn toml_policy_override_merges_into_the_default_table() {
        let c = Config::from_toml_str("[policy.xid_quarantine]\n79 = \"incident\"\n").unwrap();
        let mut expected = PolicyConfig::default().xid_quarantine;
        expected.insert(79, QuarantineScope::Incident);
        assert_eq!(c.policy.xid_quarantine, expected);
        assert_eq!(c.policy.xid_quarantine[&154], QuarantineScope::None);
        assert_eq!(
            c.policy.xid_quarantine[&119],
            QuarantineScope::UntilRecovery
        );
        assert_eq!(c.policy.xid_quarantine[&95], QuarantineScope::Incident);
        assert_eq!(c.policy.trigger_xids, PolicyConfig::default().trigger_xids);
    }

    #[test]
    fn toml_policy_override_can_add_a_code_and_set_none() {
        let c = Config::from_toml_str("[policy.xid_quarantine]\n999 = \"boot\"\n95 = \"none\"\n")
            .unwrap();
        assert_eq!(c.policy.xid_quarantine[&999], QuarantineScope::Boot);
        assert_eq!(c.policy.xid_quarantine[&95], QuarantineScope::None);
        assert_eq!(c.policy.xid_quarantine[&79], QuarantineScope::Boot);
    }

    #[test]
    fn overriding_one_code_keeps_quarantine_for_the_others() {
        use crate::classify::{TriggerKind, policy_for};
        let c = Config::from_toml_str("[policy.xid_quarantine]\n79 = \"incident\"\n").unwrap();
        let quarantine = |code| {
            policy_for(
                &TriggerKind::NvidiaXid {
                    code,
                    pid: None,
                    name: None,
                },
                &c.policy,
            )
            .quarantine
        };
        assert_eq!(quarantine(79), QuarantineScope::Incident);
        assert_eq!(quarantine(119), QuarantineScope::UntilRecovery);
        assert_eq!(quarantine(95), QuarantineScope::Incident);
    }

    #[test]
    fn serialized_config_round_trips_with_an_override() {
        let c = Config::from_toml_str("[policy.xid_quarantine]\n79 = \"incident\"\n").unwrap();
        let json = serde_json::to_string(&c).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn unknown_policy_key_is_error() {
        for text in [
            "[policy]\ntrigger_xid = [79]\n",
            "[policy]\nxid_quarantines = {}\n",
        ] {
            let err = Config::from_toml_str(text).unwrap_err();
            assert!(matches!(err, ConfigError::Parse { .. }), "{text}");
        }
    }

    #[test]
    fn toml_policy_trigger_xids_list() {
        let c = Config::from_toml_str("[policy]\ntrigger_xids = [79, 80]\n").unwrap();
        assert_eq!(c.policy.trigger_xids, BTreeSet::from([79, 80]));
        assert_eq!(
            c.policy.xid_quarantine,
            PolicyConfig::default().xid_quarantine
        );
    }

    #[test]
    fn toml_policy_extra_trigger_codes_extend_the_default_set() {
        let c = Config::from_toml_str("[policy]\ntrigger_xids_extra = [109, 110]\n").unwrap();
        assert!(c.policy.is_trigger_xid(109));
        assert!(c.policy.is_trigger_xid(79));
        assert_eq!(c.policy.trigger_xids, PolicyConfig::default().trigger_xids);
    }

    #[test]
    fn toml_policy_application_codes_replace_the_default_application_set() {
        let c = Config::from_toml_str("[policy]\napplication_xids = [13, 68]\n").unwrap();
        assert_eq!(
            c.policy.xid_class(68),
            crate::classify::FaultClass::Application
        );
        assert_eq!(
            c.policy.xid_class(31),
            crate::classify::FaultClass::Hardware
        );
    }

    #[test]
    fn toml_policy_bad_scope_is_error() {
        assert!(Config::from_toml_str("[policy.xid_quarantine]\n79 = \"never\"\n").is_err());
    }

    #[test]
    fn unknown_field_is_error() {
        let err = Config::from_toml_str("perod_ms = 1").unwrap_err();
        assert!(matches!(err, ConfigError::Parse { path: None, .. }));
    }

    #[test]
    fn config_hash_is_stable() {
        assert_eq!(Config::default().hash(), "6a09755b975e8c5c");
    }

    #[test]
    fn fnv1a_known_vectors() {
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn config_hash_changes_with_content() {
        let a = Config::default();
        let b = Config {
            period_ms: 2000,
            ..Config::default()
        };
        assert_ne!(a.hash(), b.hash());
        assert_eq!(a.hash().len(), 16);
    }

    #[test]
    fn oversized_window_is_error() {
        for field in [
            "quiet_seconds",
            "max_incident_seconds",
            "chronic_seconds",
            "ring_seconds",
        ] {
            let over = format!("{field} = 31536001");
            assert!(Config::from_toml_str(&over).is_err(), "{field}");
            let at_limit = format!("{field} = 31536000");
            assert!(Config::from_toml_str(&at_limit).is_ok(), "{field}");
        }
    }

    #[test]
    fn env_allowlist_defaults_to_empty() {
        assert!(Config::default().env_allowlist.is_empty());
        assert!(
            Config::from_toml_str("period_ms = 1")
                .unwrap()
                .env_allowlist
                .is_empty()
        );
    }

    #[test]
    fn env_allowlist_accepts_valid_keys() {
        let c =
            Config::from_toml_str("env_allowlist = [\"RANK\", \"_x\", \"SLURM_JOB_ID\", \"a1\"]")
                .unwrap();
        assert_eq!(c.env_allowlist, vec!["RANK", "_x", "SLURM_JOB_ID", "a1"]);
    }

    #[test]
    fn env_allowlist_rejects_bad_keys() {
        for key in ["", "1RANK", "A-B", "A B", "A=B", "RANK ", "Ä", "A.B", "*"] {
            let text = format!("env_allowlist = [\"{key}\"]");
            let err = Config::from_toml_str(&text).unwrap_err();
            assert!(matches!(err, ConfigError::Invalid(_)), "{key:?}");
        }
    }

    #[test]
    fn env_allowlist_is_hashed_only_when_set() {
        let set = Config {
            env_allowlist: vec!["RANK".into()],
            ..Config::default()
        };
        assert_ne!(set.hash(), Config::default().hash());
        assert!(
            !serde_json::to_string(&Config::default())
                .unwrap()
                .contains("env_allowlist")
        );
        let back: Config = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
        assert_eq!(back, set);
    }

    #[test]
    fn zero_period_is_error() {
        assert!(Config::from_toml_str("period_ms = 0").is_err());
    }

    #[test]
    fn zero_backfill_is_valid() {
        let c = Config::from_toml_str("max_backfill_incidents = 0").unwrap();
        assert_eq!(c.max_backfill_incidents, 0);
    }

    #[test]
    fn missing_default_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.toml");
        assert_eq!(Config::load_at(&path, false).unwrap(), Config::default());
    }

    #[test]
    fn missing_required_file_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.toml");
        assert!(matches!(
            Config::load_at(&path, true),
            Err(ConfigError::Read { .. })
        ));
    }

    #[test]
    fn load_reads_explicit_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.toml");
        std::fs::write(&path, "quiet_seconds = 3\n").unwrap();
        assert_eq!(Config::load(Some(&path)).unwrap().quiet_seconds, 3);
    }

    #[test]
    fn load_missing_explicit_file_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.toml");
        assert!(matches!(
            Config::load(Some(&path)),
            Err(ConfigError::Read { .. })
        ));
    }

    #[test]
    fn load_parse_error_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.toml");
        std::fs::write(&path, "period_ms = \"x\"").unwrap();
        let err = Config::load(Some(&path)).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        assert!(err.to_string().contains("c.toml"), "{err}");
    }

    #[test]
    fn exports_are_off_by_default() {
        let c = Config::default();
        assert_eq!(c.metrics_textfile, None);
        assert!(c.on_incident.is_empty());
        assert_eq!(c.on_incident_timeout_seconds, 30);
    }

    #[test]
    fn toml_sets_the_export_keys() {
        let c = Config::from_toml_str(
            "metrics_textfile = \"/var/lib/node_exporter/textfile_collector/gpu_blackbox.prom\"\n\
             on_incident = [\"/usr/local/bin/notify\", \"--urgent\"]\n\
             on_incident_timeout_seconds = 5\n",
        )
        .unwrap();
        assert_eq!(
            c.metrics_textfile,
            Some(PathBuf::from(
                "/var/lib/node_exporter/textfile_collector/gpu_blackbox.prom"
            ))
        );
        assert_eq!(c.on_incident, vec!["/usr/local/bin/notify", "--urgent"]);
        assert_eq!(c.on_incident_timeout_seconds, 5);
    }

    #[test]
    fn empty_hook_program_is_error() {
        for text in [
            "on_incident = [\"\"]",
            "on_incident = [\"  \"]",
            "on_incident = [\"\", \"arg\"]",
        ] {
            let err = Config::from_toml_str(text).unwrap_err();
            assert!(matches!(err, ConfigError::Invalid(_)), "{text}");
            assert!(err.to_string().contains("on_incident"), "{err}");
        }
    }

    #[test]
    fn an_empty_hook_list_is_valid_and_means_off() {
        let c = Config::from_toml_str("on_incident = []").unwrap();
        assert!(c.on_incident.is_empty());
    }

    #[test]
    fn hook_arguments_with_a_nul_byte_are_an_error() {
        let c = Config {
            on_incident: vec!["notify".into(), "a\0b".into()],
            ..Config::default()
        };
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("NUL"), "{err}");
    }

    #[test]
    fn hook_timeout_must_be_from_1_to_3600() {
        for bad in [0, 3601, 100_000] {
            let text = format!("on_incident_timeout_seconds = {bad}");
            assert!(Config::from_toml_str(&text).is_err(), "{bad}");
        }
        for good in [1, 30, 3600] {
            let text = format!("on_incident_timeout_seconds = {good}");
            let c = Config::from_toml_str(&text).unwrap();
            assert_eq!(c.on_incident_timeout_seconds, good);
        }
    }

    #[test]
    fn metrics_textfile_must_name_a_file() {
        for bad in ["\"\"", "\"/\"", "\"/var/lib/..\""] {
            let text = format!("metrics_textfile = {bad}");
            assert!(Config::from_toml_str(&text).is_err(), "{bad}");
        }
        assert!(Config::from_toml_str("metrics_textfile = \"gpu.prom\"").is_ok());
    }

    #[test]
    fn export_keys_do_not_change_the_default_hash_but_do_change_a_used_one() {
        let off = Config::default();
        assert!(!serde_json::to_string(&off).unwrap().contains("on_incident"));
        assert!(
            !serde_json::to_string(&off)
                .unwrap()
                .contains("metrics_textfile")
        );
        let hook = Config {
            on_incident: vec!["notify".into()],
            ..Config::default()
        };
        let file = Config {
            metrics_textfile: Some(PathBuf::from("/tmp/g.prom")),
            ..Config::default()
        };
        let slow = Config {
            on_incident_timeout_seconds: 31,
            ..Config::default()
        };
        for changed in [hook, file, slow] {
            assert_ne!(changed.hash(), off.hash());
            let json = serde_json::to_string(&changed).unwrap();
            let back: Config = serde_json::from_str(&json).unwrap();
            assert_eq!(back, changed);
        }
    }
}
