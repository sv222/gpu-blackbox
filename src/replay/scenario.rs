use std::path::Path;

use serde::Deserialize;

use super::ReplayError;

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub boot_id: String,
    pub start_wall_ms: i64,
    pub period_ms: u64,
    pub config: Option<String>,
    pub state_seed: Option<String>,
    #[serde(default)]
    pub backfill_until_drain: bool,
    #[serde(default, rename = "step")]
    pub steps: Vec<RawStep>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawStep {
    pub at_ms: u64,
    pub snapshot: Option<String>,
    pub kmsg: Option<String>,
    pub paced: Option<bool>,
    pub nvml: Option<NvmlStep>,
    pub drain_complete: Option<bool>,
    pub end: Option<bool>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NvmlStep {
    pub device: String,
    pub event: String,
    pub code: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Snapshot(String),
    Kmsg(String),
    KmsgPaced(String),
    Nvml(NvmlStep),
    DrainComplete,
    End,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub at_ms: u64,
    pub action: Action,
}

impl Scenario {
    pub fn load(dir: &Path) -> Result<Scenario, ReplayError> {
        let path = dir.join("scenario.toml");
        let text = std::fs::read_to_string(&path).map_err(|source| ReplayError::Io {
            path: path.clone(),
            source,
        })?;
        Scenario::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Scenario, ReplayError> {
        let scenario: Scenario = toml::from_str(text).map_err(ReplayError::Scenario)?;
        if scenario.period_ms == 0 {
            return Err(ReplayError::Invalid("period_ms must be above 0".into()));
        }
        Ok(scenario)
    }

    pub fn steps(&self) -> Result<Vec<Step>, ReplayError> {
        let mut steps = Vec::with_capacity(self.steps.len());
        let mut previous = 0;
        for (index, raw) in self.steps.iter().enumerate() {
            if raw.at_ms < previous {
                return Err(ReplayError::Invalid(format!(
                    "step {index}: at_ms {} is before the previous step",
                    raw.at_ms
                )));
            }
            previous = raw.at_ms;
            steps.push(Step {
                at_ms: raw.at_ms,
                action: raw.action(index)?,
            });
        }
        Ok(steps)
    }
}

impl RawStep {
    fn action(&self, index: usize) -> Result<Action, ReplayError> {
        let mut found = Vec::new();
        if let Some(root) = &self.snapshot {
            found.push(Action::Snapshot(root.clone()));
        }
        if self.paced == Some(true) && self.kmsg.is_none() {
            return Err(ReplayError::Invalid(format!(
                "step {index}: paced needs a kmsg file"
            )));
        }
        if let Some(file) = &self.kmsg {
            found.push(if self.paced == Some(true) {
                Action::KmsgPaced(file.clone())
            } else {
                Action::Kmsg(file.clone())
            });
        }
        if let Some(nvml) = &self.nvml {
            found.push(Action::Nvml(nvml.clone()));
        }
        if self.drain_complete == Some(true) {
            found.push(Action::DrainComplete);
        }
        if self.end == Some(true) {
            found.push(Action::End);
        }
        let mut found = found.into_iter();
        match (found.next(), found.next()) {
            (Some(action), None) => Ok(action),
            (None, _) => Err(ReplayError::Invalid(format!("step {index} has no action"))),
            (Some(_), Some(_)) => Err(ReplayError::Invalid(format!(
                "step {index} has more than one action"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "boot_id = \"b\"\nstart_wall_ms = 1000\nperiod_ms = 5000\n";

    fn parse(body: &str) -> Scenario {
        Scenario::parse(&format!("{HEAD}{body}")).unwrap()
    }

    #[test]
    fn parses_every_step_kind() {
        let s = parse(
            r#"
[[step]]
at_ms = 0
snapshot = "roots/healthy"
[[step]]
at_ms = 10
kmsg = "kmsg/x.txt"
[[step]]
at_ms = 20
nvml = { device = "0000:3b:00.0", event = "xid", code = 79 }
[[step]]
at_ms = 30
drain_complete = true
[[step]]
at_ms = 40
end = true
"#,
        );
        let steps = s.steps().unwrap();
        assert_eq!(steps.len(), 5);
        assert_eq!(steps[0].action, Action::Snapshot("roots/healthy".into()));
        assert_eq!(steps[1].action, Action::Kmsg("kmsg/x.txt".into()));
        assert!(matches!(&steps[2].action, Action::Nvml(n) if n.code == Some(79)));
        assert_eq!(steps[3].action, Action::DrainComplete);
        assert_eq!(steps[4].action, Action::End);
        assert!(!s.backfill_until_drain);
    }

    #[test]
    fn paced_kmsg_step_is_its_own_action() {
        let s = parse("[[step]]\nat_ms = 5\nkmsg = \"k.txt\"\npaced = true\n");
        let steps = s.steps().unwrap();
        assert_eq!(steps[0].action, Action::KmsgPaced("k.txt".into()));
    }

    #[test]
    fn paced_without_kmsg_is_rejected() {
        let s = parse("[[step]]\nat_ms = 5\nend = true\npaced = true\n");
        assert!(matches!(s.steps(), Err(ReplayError::Invalid(m)) if m.contains("paced")));
    }

    #[test]
    fn optional_fields_are_read() {
        let s = parse("config = \"c.toml\"\nstate_seed = \"state\"\nbackfill_until_drain = true\n");
        assert_eq!(s.config.as_deref(), Some("c.toml"));
        assert_eq!(s.state_seed.as_deref(), Some("state"));
        assert!(s.backfill_until_drain);
    }

    #[test]
    fn step_without_action_is_rejected() {
        let s = parse("[[step]]\nat_ms = 5\n");
        assert!(matches!(s.steps(), Err(ReplayError::Invalid(m)) if m.contains("no action")));
    }

    #[test]
    fn step_with_two_actions_is_rejected() {
        let s = parse("[[step]]\nat_ms = 5\nsnapshot = \"a\"\nkmsg = \"b\"\n");
        assert!(matches!(s.steps(), Err(ReplayError::Invalid(m)) if m.contains("more than one")));
    }

    #[test]
    fn steps_must_not_go_back_in_time() {
        let s = parse("[[step]]\nat_ms = 9\nend = true\n[[step]]\nat_ms = 5\nend = true\n");
        assert!(matches!(s.steps(), Err(ReplayError::Invalid(m)) if m.contains("before")));
    }

    #[test]
    fn unknown_field_is_rejected() {
        assert!(Scenario::parse(&format!("{HEAD}colour = 1\n")).is_err());
    }

    #[test]
    fn zero_period_is_rejected() {
        let text = "boot_id = \"b\"\nstart_wall_ms = 0\nperiod_ms = 0\n";
        assert!(matches!(
            Scenario::parse(text),
            Err(ReplayError::Invalid(_))
        ));
    }
}
