use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{NoExpand, Regex};

use crate::config::{CmdlinePolicy, Config};
use crate::schema::v1::RedactionCount;

const MASK: &str = "<redacted>";
const HOME_MASK: &str = "/home/<redacted>";

static HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^A-Za-z0-9_.\-/])(?:/home/[^/\s<][^/\s]*|/root)(/|$)").unwrap()
});

static SECRET_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(token|secret|password|passwd|key|credential)").unwrap());

static ENV_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap());

#[derive(Default)]
struct Counts {
    home: u64,
    extra: u64,
    secret: u64,
}

impl Counts {
    fn into_records(self) -> Vec<RedactionCount> {
        [
            ("extra", self.extra),
            ("home_path", self.home),
            ("secret_arg", self.secret),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(rule, count)| RedactionCount {
            rule: rule.to_string(),
            count,
        })
        .collect()
    }
}

pub struct Redactor {
    policy: CmdlinePolicy,
    redact_home: bool,
    extra: Vec<Regex>,
}

impl Redactor {
    pub fn new(cfg: &Config) -> Result<Redactor, regex::Error> {
        let extra = cfg
            .redact_extra
            .iter()
            .map(|p| Regex::new(p))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Redactor {
            policy: cfg.cmdline_policy,
            redact_home: cfg.redact_home,
            extra,
        })
    }

    pub fn redact_cmdline(&self, argv: &[String]) -> (Vec<String>, Vec<RedactionCount>) {
        let mut counts = Counts::default();
        let out = match self.policy {
            CmdlinePolicy::None => Vec::new(),
            CmdlinePolicy::Argv0 => argv
                .first()
                .map(|a| self.scrub(a, &mut counts))
                .into_iter()
                .collect(),
            CmdlinePolicy::Full => self.redact_full(argv, &mut counts),
        };
        (out, counts.into_records())
    }

    pub fn redact_path(&self, s: &str) -> (String, usize) {
        let mut counts = Counts::default();
        let out = self.scrub(s, &mut counts);
        (out, (counts.home + counts.extra) as usize)
    }

    fn redact_full(&self, argv: &[String], counts: &mut Counts) -> Vec<String> {
        let mut out = Vec::with_capacity(argv.len());
        let mut mask_next = false;
        for arg in argv {
            if mask_next && !arg.starts_with("--") {
                mask_next = false;
                counts.secret += 1;
                out.push(MASK.to_string());
                continue;
            }
            mask_next = false;
            let masked = if let Some(flag) = arg.strip_prefix('-') {
                let flag = flag.trim_start_matches('-');
                match flag.split_once('=') {
                    Some((name, _)) if SECRET_NAME.is_match(name) => {
                        let prefix = &arg[..arg.len() - flag.len() + name.len()];
                        counts.secret += 1;
                        Some(format!("{prefix}={MASK}"))
                    }
                    None if SECRET_NAME.is_match(flag) => {
                        mask_next = true;
                        None
                    }
                    _ => None,
                }
            } else {
                match arg.split_once('=') {
                    Some((name, _)) if ENV_NAME.is_match(name) && SECRET_NAME.is_match(name) => {
                        counts.secret += 1;
                        Some(format!("{name}={MASK}"))
                    }
                    _ => None,
                }
            };
            out.push(self.scrub(masked.as_deref().unwrap_or(arg), counts));
        }
        out
    }

    fn scrub(&self, s: &str, counts: &mut Counts) -> String {
        let mut text = Cow::Borrowed(s);
        if self.redact_home {
            let mut n = 0;
            let replaced = HOME.replace_all(&text, |caps: &regex::Captures<'_>| {
                n += 1;
                format!("{}{HOME_MASK}{}", &caps[1], &caps[2])
            });
            if n > 0 {
                counts.home += n;
                text = Cow::Owned(replaced.into_owned());
            }
        }
        for re in &self.extra {
            let n = re.find_iter(&text).count() as u64;
            if n > 0 {
                counts.extra += n;
                text = Cow::Owned(re.replace_all(&text, NoExpand(MASK)).into_owned());
            }
        }
        text.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn redactor(policy: CmdlinePolicy) -> Redactor {
        let cfg = Config {
            cmdline_policy: policy,
            ..Config::default()
        };
        Redactor::new(&cfg).unwrap()
    }

    fn count_of(counts: &[RedactionCount], rule: &str) -> u64 {
        counts
            .iter()
            .find(|c| c.rule == rule)
            .map_or(0, |c| c.count)
    }

    #[test]
    fn redact_argv0_default() {
        let r = redactor(CmdlinePolicy::Argv0);
        let (out, counts) = r.redact_cmdline(&argv(&[
            "/home/alice/venv/bin/python",
            "train.py",
            "--token",
            "abc",
        ]));
        assert_eq!(out, argv(&["/home/<redacted>/venv/bin/python"]));
        assert_eq!(count_of(&counts, "home_path"), 1);
    }

    #[test]
    fn redact_none_policy_is_empty() {
        let r = redactor(CmdlinePolicy::None);
        let (out, counts) = r.redact_cmdline(&argv(&["/home/alice/x", "--token", "abc"]));
        assert!(out.is_empty());
        assert!(counts.is_empty());
    }

    #[test]
    fn redact_empty_argv() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&[]);
        assert!(out.is_empty());
        assert!(counts.is_empty());
    }

    #[test]
    fn redact_full_masks_secrets() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&argv(&[
            "python",
            "train.py",
            "--token",
            "abc",
            "HF_TOKEN=xyz",
            "--api-key=q",
            "--epochs",
            "10",
        ]));
        assert_eq!(
            out,
            argv(&[
                "python",
                "train.py",
                "--token",
                "<redacted>",
                "HF_TOKEN=<redacted>",
                "--api-key=<redacted>",
                "--epochs",
                "10",
            ])
        );
        assert_eq!(count_of(&counts, "secret_arg"), 3);
    }

    #[test]
    fn redact_full_flag_name_variants() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, _) = r.redact_cmdline(&argv(&[
            "x",
            "--password",
            "p1",
            "--DB_PASSWD=p2",
            "--secret",
            "s",
            "--api_key",
            "k",
            "--apikey=k2",
            "--my-secret-thing",
            "v",
        ]));
        assert_eq!(
            out,
            argv(&[
                "x",
                "--password",
                "<redacted>",
                "--DB_PASSWD=<redacted>",
                "--secret",
                "<redacted>",
                "--api_key",
                "<redacted>",
                "--apikey=<redacted>",
                "--my-secret-thing",
                "<redacted>",
            ])
        );
    }

    #[test]
    fn redact_full_masks_key_and_credential_names() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&argv(&[
            "x",
            "SSH_KEY=x",
            "CREDENTIAL=x",
            "--credential",
            "v",
            "--key",
            "v2",
        ]));
        assert_eq!(
            out,
            argv(&[
                "x",
                "SSH_KEY=<redacted>",
                "CREDENTIAL=<redacted>",
                "--credential",
                "<redacted>",
                "--key",
                "<redacted>",
            ])
        );
        assert_eq!(count_of(&counts, "secret_arg"), 4);
    }

    #[test]
    fn redact_full_keeps_flag_without_value() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&argv(&["x", "--token", "--verbose", "--lr=3"]));
        assert_eq!(out, argv(&["x", "--token", "--verbose", "--lr=3"]));
        assert_eq!(count_of(&counts, "secret_arg"), 0);
    }

    #[test]
    fn redact_full_keeps_plain_equals_args() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, _) = r.redact_cmdline(&argv(&["env", "CUDA_VISIBLE_DEVICES=0", "a=b=c"]));
        assert_eq!(out, argv(&["env", "CUDA_VISIBLE_DEVICES=0", "a=b=c"]));
    }

    #[test]
    fn redact_full_also_redacts_home() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&argv(&["python", "--data=/home/bob/d", "/root/x"]));
        assert_eq!(
            out,
            argv(&["python", "--data=/home/<redacted>/d", "/home/<redacted>/x"])
        );
        assert_eq!(count_of(&counts, "home_path"), 2);
    }

    #[test]
    fn redact_home_disabled() {
        let cfg = Config {
            redact_home: false,
            ..Config::default()
        };
        let r = Redactor::new(&cfg).unwrap();
        let (out, counts) = r.redact_cmdline(&argv(&["/home/alice/py"]));
        assert_eq!(out, argv(&["/home/alice/py"]));
        assert!(counts.is_empty());
        assert_eq!(r.redact_path("/home/alice/a"), ("/home/alice/a".into(), 0));
    }

    #[test]
    fn redact_path_home_and_root() {
        let r = redactor(CmdlinePolicy::Argv0);
        assert_eq!(
            r.redact_path("/home/alice/data/x.bin"),
            ("/home/<redacted>/data/x.bin".to_string(), 1)
        );
        assert_eq!(
            r.redact_path("/root/.cache/y"),
            ("/home/<redacted>/.cache/y".to_string(), 1)
        );
        assert_eq!(
            r.redact_path("/var/lib/root/x"),
            ("/var/lib/root/x".to_string(), 0)
        );
        assert_eq!(
            r.redact_path("/home/<redacted>/x"),
            ("/home/<redacted>/x".to_string(), 0)
        );
    }

    #[test]
    fn redact_extra_regex() {
        let cfg = Config {
            redact_extra: vec!["s3://[^ ]+".to_string()],
            cmdline_policy: CmdlinePolicy::Full,
            ..Config::default()
        };
        let r = Redactor::new(&cfg).unwrap();
        let (out, counts) = r.redact_cmdline(&argv(&["aws", "cp", "s3://bucket/key", "x"]));
        assert_eq!(out, argv(&["aws", "cp", "<redacted>", "x"]));
        assert_eq!(count_of(&counts, "extra"), 1);
        assert_eq!(
            r.redact_path("copy s3://bucket/key now"),
            ("copy <redacted> now".to_string(), 1)
        );
    }

    #[test]
    fn invalid_extra_regex_is_an_error() {
        let cfg = Config {
            redact_extra: vec!["(".to_string()],
            ..Config::default()
        };
        assert!(Redactor::new(&cfg).is_err());
    }
}
