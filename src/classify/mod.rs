pub mod bdf;
pub mod policy;

use std::sync::LazyLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::kmsg::KmsgRecord;

pub use bdf::Bdf;
pub use policy::{
    FaultClass, Policy, PolicyConfig, QuarantineScope, RecoveryAction, Role, Severity,
    parse_recovery_action, policy_for, refine_recovery_action,
};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    Nvidia,
    Amd,
    Intel,
    Unknown,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerKind {
    NvidiaXid {
        code: u32,
        pid: Option<u32>,
        name: Option<String>,
    },
    AmdRingTimeout {
        ring: String,
    },
    AmdProcessInfo {
        pid: Option<u32>,
        comm: Option<String>,
    },
    AmdResetBegin,
    AmdResetDone,
    AmdRas {
        detail: String,
    },
    I915Hang {
        ecode: Option<String>,
    },
    XeHang,
    IntelResetDone,
    PcieAer {
        fatal: bool,
    },
    AmdRasCounter {
        block: String,
        ue_delta: u64,
    },
    Devcoredump,
    NvmlXid {
        code: u32,
    },
    NvmlDbe,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Classified {
    pub kind: TriggerKind,
    pub gpu: Option<Bdf>,
    pub vendor: Vendor,
}

struct Patterns {
    xid: Regex,
    xid_pid: Regex,
    xid_name: Regex,
    amd_ring: Regex,
    amd_process: Regex,
    amd_reset_begin: Regex,
    amd_reset_done: Regex,
    amd_ras: Regex,
    i915_hang: Regex,
    xe_hang: Regex,
    xe_reset_done: Regex,
    aer: Regex,
    bdf_text: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    Patterns {
    xid: Regex::new(r"NVRM: Xid \(PCI:([0-9A-Fa-f:.]+)\): (\d+)(?:, (.*))?$").unwrap(),
    xid_pid: Regex::new(r"\bpid=(\d+)").unwrap(),
    xid_name: Regex::new(r"\bname=([^,]+)").unwrap(),
    amd_ring: Regex::new(r"\bring (\S+) timeout, signaled seq=").unwrap(),
    amd_process: Regex::new(r"Process information: process (.*?) pid (\d+) thread ").unwrap(),
    amd_reset_begin: Regex::new(r"\bamdgpu\b.*\bGPU reset begin!").unwrap(),
    amd_reset_done: Regex::new(r"\bamdgpu\b.*\bGPU reset\(\d+\) succeeded!").unwrap(),
    amd_ras: Regex::new(
        r"^amdgpu \S+: (?:amdgpu: )?(\d+) uncorrectable hardware errors(?: and \d+ deferred hardware errors)? detected in (\S+) block",
    )
    .unwrap(),
    i915_hang: Regex::new(r"i915 \S+: (?:\[drm\] )?GPU HANG: ecode ([0-9A-Za-z:]+)").unwrap(),
    xe_hang: Regex::new(r"\bxe \S+: .*Timedout job: seqno=").unwrap(),
    xe_reset_done: Regex::new(r"\bxe \S+: .*GT\d+: reset done").unwrap(),
    aer: Regex::new(
        r"AER: (?:Multiple )?(Uncorrect(?:ed|able) \((?:Non-Fatal|Fatal)\)|Corrected) error (?:message )?received(?: from ([0-9A-Fa-f:.]+))?",
    )
    .unwrap(),
    bdf_text: Regex::new(r"\b[0-9A-Fa-f]{4}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}\.[0-7]\b").unwrap(),
}
});

fn device_bdf(rec: &KmsgRecord) -> Option<Bdf> {
    rec.props.get("DEVICE").and_then(|d| Bdf::parse(d))
}

fn text_bdf(message: &str) -> Option<Bdf> {
    PATTERNS
        .bdf_text
        .find(message)
        .and_then(|m| Bdf::parse(m.as_str()))
}

pub fn classify(rec: &KmsgRecord) -> Option<Classified> {
    let p = &*PATTERNS;
    let msg = rec.message.as_str();

    if let Some(c) = p.xid.captures(msg) {
        let code: u32 = c[2].parse().ok()?;
        let rest = c.get(3).map_or("", |m| m.as_str());
        let pid = p.xid_pid.captures(rest).and_then(|m| m[1].parse().ok());
        let name = p
            .xid_name
            .captures(rest)
            .map(|m| m[1].trim().to_string())
            .filter(|n| !n.is_empty() && !n.starts_with('<'));
        return Some(Classified {
            kind: TriggerKind::NvidiaXid { code, pid, name },
            gpu: Bdf::parse(&c[1]),
            vendor: Vendor::Nvidia,
        });
    }

    let amd = |kind: TriggerKind| Classified {
        kind,
        gpu: device_bdf(rec).or_else(|| text_bdf(msg)),
        vendor: Vendor::Amd,
    };
    let intel = |kind: TriggerKind| Classified {
        kind,
        gpu: device_bdf(rec).or_else(|| text_bdf(msg)),
        vendor: Vendor::Intel,
    };

    if let Some(c) = p.amd_ring.captures(msg) {
        return Some(amd(TriggerKind::AmdRingTimeout {
            ring: c[1].to_string(),
        }));
    }
    if let Some(c) = p.amd_process.captures(msg) {
        let pid: Option<u32> = c[2].parse().ok().filter(|&n| n != 0);
        let comm = Some(c[1].trim().to_string()).filter(|s| pid.is_some() && !s.is_empty());
        return Some(amd(TriggerKind::AmdProcessInfo { pid, comm }));
    }
    if p.amd_reset_begin.is_match(msg) {
        return Some(amd(TriggerKind::AmdResetBegin));
    }
    if p.amd_reset_done.is_match(msg) {
        return Some(amd(TriggerKind::AmdResetDone));
    }
    if let Some(c) = p.amd_ras.captures(msg) {
        let ue_delta: u64 = c[1].parse().ok().filter(|&n| n > 0)?;
        return Some(amd(TriggerKind::AmdRasCounter {
            block: c[2].to_ascii_lowercase(),
            ue_delta,
        }));
    }
    if let Some(c) = p.i915_hang.captures(msg) {
        return Some(intel(TriggerKind::I915Hang {
            ecode: Some(c[1].to_string()),
        }));
    }
    if p.xe_hang.is_match(msg) {
        return Some(intel(TriggerKind::XeHang));
    }
    if p.xe_reset_done.is_match(msg) {
        return Some(intel(TriggerKind::IntelResetDone));
    }
    if let Some(c) = p.aer.captures(msg) {
        let label = &c[1];
        if label == "Corrected" {
            return None;
        }
        let gpu = c
            .get(2)
            .and_then(|m| Bdf::parse(m.as_str()))
            .or_else(|| device_bdf(rec));
        return Some(Classified {
            kind: TriggerKind::PcieAer {
                fatal: !label.contains("Non-Fatal"),
            },
            gpu,
            vendor: Vendor::Unknown,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kmsg::{LineFramer, parse_record};
    use std::io::Cursor;

    fn load(name: &str) -> Vec<KmsgRecord> {
        let path = format!(
            "{}/tests/fixtures/kmsg/{name}.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(&path).unwrap();
        let mut stripped = Vec::new();
        for line in bytes.split_inclusive(|&b| b == b'\n') {
            if !line.starts_with(b"#") {
                stripped.extend_from_slice(line);
            }
        }
        LineFramer::new(Cursor::new(stripped))
            .map(|r| parse_record(&r.unwrap()).unwrap())
            .collect()
    }

    fn classify_all(name: &str) -> Vec<Classified> {
        load(name).iter().filter_map(classify).collect()
    }

    fn bdf(s: &str) -> Option<Bdf> {
        Bdf::parse(s)
    }

    #[test]
    fn xid79_line() {
        let got = classify_all("xid79");
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].kind,
            TriggerKind::NvidiaXid {
                code: 79,
                pid: None,
                name: None
            }
        );
        assert_eq!(got[0].gpu, bdf("0000:99:00.0"));
        assert_eq!(got[0].vendor, Vendor::Nvidia);
    }

    #[test]
    fn xid_with_pid_and_name() {
        let got = classify_all("xid45_74_storm");
        assert_eq!(
            got[1].kind,
            TriggerKind::NvidiaXid {
                code: 45,
                pid: Some(22884),
                name: Some("VLLM::Worker".into())
            }
        );
        assert_eq!(
            got[5].kind,
            TriggerKind::NvidiaXid {
                code: 74,
                pid: Some(22884),
                name: Some("VLLM::Worker_TP".into())
            }
        );
        assert_eq!(got.len(), 7);
        assert_eq!(classify_all("xid154")[0].gpu, bdf("0000:48:00.0"));
    }

    #[test]
    fn amd_timeout_uses_device_prop() {
        let got = classify_all("amd_timeout_kde");
        assert_eq!(
            got[0].kind,
            TriggerKind::AmdRingTimeout {
                ring: "gfx_0.0.0".into()
            }
        );
        assert_eq!(got[0].gpu, bdf("0000:44:00.0"));
        assert_eq!(got[0].vendor, Vendor::Amd);
    }

    #[test]
    fn amd_process_info_pid0_is_none() {
        let got = classify_all("amd_timeout_pid0");
        assert_eq!(
            got[1].kind,
            TriggerKind::AmdProcessInfo {
                pid: None,
                comm: None
            }
        );
        assert_eq!(
            got[0].kind,
            TriggerKind::AmdRingTimeout {
                ring: "sdma0".into()
            }
        );
    }

    #[test]
    fn amd_process_info_with_pid() {
        let got = classify_all("amd_timeout_kde");
        assert_eq!(
            got[1].kind,
            TriggerKind::AmdProcessInfo {
                pid: Some(33837),
                comm: Some("Tests".into())
            }
        );
        let got = classify_all("amd_timeout_fooocus");
        assert_eq!(
            got[1].kind,
            TriggerKind::AmdProcessInfo {
                pid: Some(321623),
                comm: Some("Xorg".into())
            }
        );
    }

    #[test]
    fn amd_reset_pair() {
        let got = classify_all("amd_reset_pair");
        assert_eq!(got[0].kind, TriggerKind::AmdResetBegin);
        assert_eq!(got[1].kind, TriggerKind::AmdResetDone);
        assert_eq!(got[1].gpu, bdf("0000:44:00.0"));
    }

    #[test]
    fn amd_reset_legacy_prefix() {
        let got = classify_all("amd_reset_legacy");
        assert_eq!(got[0].kind, TriggerKind::AmdResetBegin);
        assert_eq!(got[1].kind, TriggerKind::AmdResetDone);
        assert_eq!(got[1].gpu, bdf("0000:44:00.0"));
    }

    #[test]
    fn amd_ras_ue_counter() {
        let got = classify_all("amd_ras_ue");
        assert_eq!(
            got[0].kind,
            TriggerKind::AmdRasCounter {
                block: "umc".into(),
                ue_delta: 2
            }
        );
        assert_eq!(got[0].gpu, bdf("0000:44:00.0"));
    }

    #[test]
    fn amd_ras_double_prefix() {
        let got = classify_all("amd_ras_ue_double_prefix");
        assert_eq!(
            got[0].kind,
            TriggerKind::AmdRasCounter {
                block: "umc".into(),
                ue_delta: 2
            }
        );
        assert_eq!(got[0].gpu, bdf("0000:44:00.0"));
    }

    #[test]
    fn amd_ras_zero_ue_is_none() {
        assert!(classify_all("amd_ras_ue_zero").is_empty());
    }

    #[test]
    fn amd_ras_correctable_is_none() {
        assert!(classify_all("amd_ras_ce").is_empty());
    }

    #[test]
    fn i915_hang() {
        let got = classify_all("i915_hang");
        assert_eq!(
            got[0].kind,
            TriggerKind::I915Hang {
                ecode: Some("7:1:85ddfffd".into())
            }
        );
        assert_eq!(got[0].gpu, bdf("0000:00:02.0"));
        assert_eq!(got[0].vendor, Vendor::Intel);
    }

    #[test]
    fn pcie_aer_names_gpu() {
        let got = classify_all("pcie_aer_fatal");
        assert_eq!(got[0].kind, TriggerKind::PcieAer { fatal: true });
        assert_eq!(got[0].gpu, bdf("0000:01:00.0"));
    }

    #[test]
    fn unrelated_line_is_none() {
        let rec = parse_record("6,1,1,-;usb 1-1: new device\n").unwrap();
        assert_eq!(classify(&rec), None);
    }

    #[test]
    fn garbage_never_panics() {
        let path = format!(
            "{}/tests/fixtures/kmsg/garbage.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).unwrap();
        let mut stripped = Vec::new();
        for line in bytes.split_inclusive(|&b| b == b'\n') {
            if !line.starts_with(b"#") {
                stripped.extend_from_slice(line);
            }
        }
        let mut parsed = 0;
        for raw in LineFramer::new(Cursor::new(stripped)) {
            if let Ok(rec) = parse_record(&raw.unwrap()) {
                parsed += 1;
                let _ = classify(&rec);
            }
        }
        assert!(parsed > 0);
    }

    #[test]
    fn default_policy_table() {
        use QuarantineScope as Q;
        use Role as R;
        use Severity as S;
        let cfg = PolicyConfig::default();
        let xid = |code| TriggerKind::NvidiaXid {
            code,
            pid: None,
            name: None,
        };
        let p = |k: &TriggerKind| policy_for(k, &cfg);
        use FaultClass as C;
        let t = |s, q, r, c| Policy {
            severity: s,
            quarantine: q,
            role: r,
            class: c,
        };
        assert_eq!(p(&xid(79)), t(S::Trigger, Q::Boot, R::Trigger, C::Hardware));
        assert_eq!(
            p(&xid(45)),
            t(S::Trigger, Q::None, R::Trigger, C::Application)
        );
        assert_eq!(
            p(&xid(74)),
            t(S::Trigger, Q::Incident, R::Trigger, C::Hardware)
        );
        assert_eq!(
            p(&xid(999)),
            t(S::Info, Q::None, R::Ignore, C::Informational)
        );
        assert_eq!(
            p(&TriggerKind::AmdRingTimeout { ring: "x".into() }),
            t(S::Trigger, Q::UntilRecovery, R::Trigger, C::Hardware)
        );
        assert_eq!(
            p(&TriggerKind::AmdResetDone),
            t(S::Info, Q::None, R::Recovery, C::Informational)
        );
        assert_eq!(
            p(&TriggerKind::AmdProcessInfo {
                pid: None,
                comm: None
            }),
            t(S::Info, Q::None, R::Enrichment, C::Informational)
        );
        assert_eq!(
            p(&TriggerKind::PcieAer { fatal: true }),
            t(S::Trigger, Q::Boot, R::Trigger, C::Hardware)
        );
        assert_eq!(
            p(&TriggerKind::PcieAer { fatal: false }),
            t(S::Warn, Q::None, R::Ignore, C::Informational)
        );
        assert_eq!(
            p(&TriggerKind::AmdRasCounter {
                block: "umc".into(),
                ue_delta: 1
            }),
            t(S::Trigger, Q::Incident, R::Trigger, C::Hardware)
        );
        assert_eq!(
            p(&TriggerKind::Devcoredump),
            t(S::Trigger, Q::None, R::Trigger, C::Hardware)
        );
        assert_eq!(p(&TriggerKind::NvmlXid { code: 79 }), p(&xid(79)));
        assert_eq!(p(&TriggerKind::NvmlXid { code: 999 }), p(&xid(999)));
        assert_eq!(
            p(&TriggerKind::NvmlDbe),
            t(S::Trigger, Q::Incident, R::Trigger, C::Hardware)
        );
        assert_eq!(
            p(&TriggerKind::IntelResetDone),
            t(S::Info, Q::None, R::Recovery, C::Informational)
        );
    }

    #[test]
    fn hardware_xids_are_never_in_the_budgeted_classes() {
        let cfg = PolicyConfig::default();
        for code in [
            48, 62, 64, 74, 79, 92, 94, 95, 119, 120, 140, 143, 144, 150, 157, 158,
        ] {
            assert_eq!(cfg.xid_class(code), FaultClass::Hardware, "{code}");
            assert!(cfg.is_trigger_xid(code), "{code}");
        }
        for code in [13, 31, 43, 45, 61] {
            assert_eq!(cfg.xid_class(code), FaultClass::Application, "{code}");
        }
        for code in [63, 154] {
            assert_eq!(cfg.xid_class(code), FaultClass::Informational, "{code}");
        }
    }

    #[test]
    fn an_extra_trigger_code_is_added_without_replacing_the_set() {
        let cfg = PolicyConfig {
            trigger_xids_extra: [109].into_iter().collect(),
            ..PolicyConfig::default()
        };
        assert!(cfg.is_trigger_xid(109));
        assert!(cfg.is_trigger_xid(79));
        assert_eq!(cfg.xid_class(109), FaultClass::Hardware);
    }

    #[test]
    fn the_recovery_action_of_xid_154_sets_scope_and_class() {
        let cfg = PolicyConfig::default();
        let kind = TriggerKind::NvidiaXid {
            code: 154,
            pid: None,
            name: None,
        };
        let line =
            |action: &str| format!("GPU recovery action changed from 0x0 (None) to 0x1 ({action})");
        let refined =
            |action: &str| refine_recovery_action(policy_for(&kind, &cfg), &line(action), &cfg);
        let reset = refined("GPU Reset Required");
        assert_eq!(reset.quarantine, QuarantineScope::UntilRecovery);
        assert_eq!(reset.class, FaultClass::Hardware);
        let reboot = refined("Node Reboot Required");
        assert_eq!(reboot.quarantine, QuarantineScope::Boot);
        let drain = refined("Drain and Reset");
        assert_eq!(drain.quarantine, QuarantineScope::UntilRecovery);
        let p2p = refined("Drain P2P");
        assert_eq!(p2p.quarantine, QuarantineScope::Incident);
        let none = refine_recovery_action(
            policy_for(&kind, &cfg),
            "GPU recovery action changed from 0x1 (GPU Reset Required) to 0x0 (None)",
            &cfg,
        );
        assert_eq!(none.quarantine, QuarantineScope::None);
        assert_eq!(none.class, FaultClass::Informational);
        let unparsed = refine_recovery_action(policy_for(&kind, &cfg), "something else", &cfg);
        assert_eq!(unparsed, policy_for(&kind, &cfg));
    }

    #[test]
    fn an_explicit_scope_for_xid_154_wins_over_the_parsed_action() {
        let mut cfg = PolicyConfig::default();
        cfg.xid_quarantine.insert(154, QuarantineScope::Boot);
        let kind = TriggerKind::NvidiaXid {
            code: 154,
            pid: None,
            name: None,
        };
        let base = policy_for(&kind, &cfg);
        let refined = refine_recovery_action(
            base,
            "GPU recovery action changed from 0x1 (GPU Reset Required) to 0x0 (None)",
            &cfg,
        );
        assert_eq!(refined, base);
    }
}
