use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::{Captures, NoExpand, Regex};

use crate::config::{CmdlinePolicy, Config};
use crate::core::ring::RingEntry;
use crate::event::Part;
use crate::schema::v1::RedactionCount;

const MASK: &str = "<redacted>";
const HOME_MASK: &str = "/home/<redacted>";

static HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^A-Za-z0-9_.\-/])(?:/home/[^/\s<][^/\s]*|/root)(/|$)").unwrap()
});

static SECRET_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(token|secret|password|passwd|key|credential)").unwrap());

const SECRET_WORDS: &str = "token|secret|password|passwd|key|credential";

const AUTH_SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "token",
    "digest",
    "negotiate",
    "ntlm",
    "apikey",
    "api-key",
    "bot",
    "hmac",
    "mac",
    "oauth",
    "hawk",
    "dpop",
    "aws4-hmac-sha256",
];

static SECRET_FLAG_EQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?P<flag>--?[\w.-]*(?:{SECRET_WORDS})[\w.-]*)(?P<sep>=)(?P<val>"[^"]*"|'[^']*'|\S+)"#
    ))
    .unwrap()
});

static SECRET_FLAG_SPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?P<flag>--?[\w.-]*(?:{SECRET_WORDS})[\w.-]*)(?P<sep>\s+)(?P<val>"[^"]*"|'[^']*'|[^\s-]\S*)"#
    ))
    .unwrap()
});

static SECRET_NAME_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?P<name>[A-Za-z0-9_]*(?:{SECRET_WORDS})[A-Za-z0-9_]*)=(?P<val>"[^"]*"|'[^']*'|\S+)"#
    ))
    .unwrap()
});

static SECRET_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(?:\b(?:proxy-)?authorization|\bx-(?:[\w-]*(?:{SECRET_WORDS})[\w-]*|auth[\w-]*))\s*:\s*"
    ))
    .unwrap()
});

static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)(?P<user>[^/\s:@]*):(?P<val>\S+)@").unwrap()
});

static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)(?P<val>[^/\s:@]+)@").unwrap()
});

fn split_closing_quote(val: &str) -> (&str, &str) {
    let is_quote = |c: char| c == '"' || c == '\'';
    match val.strip_suffix(is_quote) {
        Some(body) if !body.contains(is_quote) => (body, &val[body.len()..]),
        _ => (val, ""),
    }
}

fn mask_matches(
    re: &Regex,
    text: &str,
    secrets: &mut u64,
    rewrite: impl Fn(&Captures<'_>, &str) -> String,
) -> String {
    re.replace_all(text, |caps: &Captures<'_>| {
        let (body, closer) = split_closing_quote(&caps["val"]);
        if body == MASK {
            return caps[0].to_string();
        }
        *secrets += 1;
        rewrite(caps, closer)
    })
    .into_owned()
}

fn is_auth_scheme(word: &str) -> bool {
    AUTH_SCHEMES.contains(&word.to_ascii_lowercase().as_str())
}

fn quote_state_after(mut state: Option<char>, text: &str) -> Option<char> {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
            continue;
        }
        state = match state {
            Some(quote) if c == quote => None,
            None if c == '"' || c == '\'' => Some(c),
            other => other,
        };
    }
    state
}

fn closing_quote(text: &str, from: usize, quote: char) -> usize {
    let mut chars = text[from..].char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == quote {
            return from + i;
        }
    }
    text.len()
}

fn header_secret_offset(value: &str) -> usize {
    let word_len = value
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(value.len());
    let word = &value[..word_len];
    let rest = &value[word_len..];
    let gap = rest.len() - rest.trim_start().len();
    let starts_like_a_scheme = word.starts_with(|c: char| c.is_ascii_alphabetic());
    if starts_like_a_scheme && gap > 0 && is_auth_scheme(word) {
        word_len + gap
    } else {
        0
    }
}

fn mask_headers(text: &str, secrets: &mut u64) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut scanned = 0;
    let mut pos = 0;
    let mut quote = None;
    while let Some(head) = SECRET_HEADER.find_at(text, pos) {
        quote = quote_state_after(quote, &text[scanned..head.start()]);
        let end = match quote {
            Some(q) => closing_quote(text, head.end(), q),
            None => text.len(),
        };
        scanned = end;
        pos = end;
        let value = &text[head.end()..end];
        let start = head.end() + header_secret_offset(value);
        let secret = &text[start..end];
        if secret.trim().is_empty() || secret == MASK {
            continue;
        }
        out.push_str(&text[copied..start]);
        out.push_str(MASK);
        copied = end;
        *secrets += 1;
    }
    out.push_str(&text[copied..]);
    out
}

fn mask_secrets(text: &str, secrets: &mut u64) -> String {
    let text = mask_headers(text, secrets);
    let text = mask_matches(&SECRET_FLAG_EQ, &text, secrets, |c, closer| {
        format!("{}{}{MASK}{closer}", &c["flag"], &c["sep"])
    });
    let text = mask_matches(&SECRET_FLAG_SPACE, &text, secrets, |c, closer| {
        format!("{}{}{MASK}{closer}", &c["flag"], &c["sep"])
    });
    let text = mask_matches(&SECRET_NAME_VALUE, &text, secrets, |c, closer| {
        format!("{}={MASK}{closer}", &c["name"])
    });
    let text = mask_matches(&URL_PASSWORD, &text, secrets, |c, _| {
        format!("{}{}:{MASK}@", &c["scheme"], &c["user"])
    });
    mask_matches(&URL_USERINFO, &text, secrets, |c, _| {
        format!("{}{MASK}@", &c["scheme"])
    })
}

fn takes_separate_secret(arg: &str) -> bool {
    arg.strip_prefix('-').is_some_and(|flag| {
        let flag = flag.trim_start_matches('-');
        !flag.contains('=') && !flag.contains(char::is_whitespace) && SECRET_NAME.is_match(flag)
    })
}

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
                .map(|a| self.clean(a, &mut counts))
                .into_iter()
                .collect(),
            CmdlinePolicy::Full => self.redact_full(argv, &mut counts),
        };
        (out, counts.into_records())
    }

    pub fn redact_env(
        &self,
        env: &BTreeMap<String, String>,
    ) -> (BTreeMap<String, String>, Vec<RedactionCount>) {
        let mut counts = Counts::default();
        let out = env
            .iter()
            .map(|(key, value)| {
                let value = if SECRET_NAME.is_match(key) {
                    counts.secret += 1;
                    MASK.to_string()
                } else {
                    self.clean(value, &mut counts)
                };
                (key.clone(), value)
            })
            .collect();
        (out, counts.into_records())
    }

    pub fn redact_entry(&self, entry: &RingEntry, totals: &mut BTreeMap<String, u64>) -> RingEntry {
        let mut out = entry.clone();
        if let Part::Fresh { data, .. } = &mut out.procs {
            for process in &mut data.processes {
                if let Some(argv) = &process.cmdline {
                    let (argv, counts) = self.redact_cmdline(argv);
                    process.cmdline = Some(argv);
                    for r in counts {
                        *totals.entry(r.rule).or_insert(0) += r.count;
                    }
                }
                if let Some(env) = &process.env {
                    let (env, counts) = self.redact_env(env);
                    process.env = Some(env);
                    for r in counts {
                        *totals.entry(r.rule).or_insert(0) += r.count;
                    }
                }
            }
        }
        out
    }

    pub fn redact_line(&self, s: &str) -> (String, Vec<RedactionCount>) {
        let mut counts = Counts::default();
        let out = self.scrub(s, &mut counts);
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
            mask_next = takes_separate_secret(arg);
            out.push(self.clean(arg, counts));
        }
        out
    }

    fn clean(&self, s: &str, counts: &mut Counts) -> String {
        let masked = mask_secrets(s, &mut counts.secret);
        self.scrub(&masked, counts)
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

    struct Row {
        name: &'static str,
        policy: CmdlinePolicy,
        input: &'static [&'static str],
        expected: &'static [&'static str],
    }

    const SECRET_SHAPES: &[Row] = &[
        Row {
            name: "sh -c holds a whole command with a secret flag",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "python train.py --token abc --epochs 3"],
            expected: &["sh", "-c", "python train.py --token <redacted> --epochs 3"],
        },
        Row {
            name: "sh -c holds a secret flag with an equals sign",
            policy: CmdlinePolicy::Full,
            input: &["bash", "-c", "run --api-key=abc && next"],
            expected: &["bash", "-c", "run --api-key=<redacted> && next"],
        },
        Row {
            name: "sh -c holds a quoted secret value",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "x --token 'a b' --lr 3"],
            expected: &["sh", "-c", "x --token <redacted> --lr 3"],
        },
        Row {
            name: "sh -c holds an env assignment prefix",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "HF_TOKEN=abc python train.py"],
            expected: &["sh", "-c", "HF_TOKEN=<redacted> python train.py"],
        },
        Row {
            name: "argv0 holds a whole command line",
            policy: CmdlinePolicy::Argv0,
            input: &["python train.py --token abc --lr 3", "ignored"],
            expected: &["python train.py --token <redacted> --lr 3"],
        },
        Row {
            name: "argv0 holds an env assignment",
            policy: CmdlinePolicy::Argv0,
            input: &["HF_TOKEN=abc python train.py"],
            expected: &["HF_TOKEN=<redacted> python train.py"],
        },
        Row {
            name: "argv0 holds a url with a password",
            policy: CmdlinePolicy::Argv0,
            input: &["/usr/bin/x postgres://u:pw@db/app"],
            expected: &["/usr/bin/x postgres://u:<redacted>@db/app"],
        },
        Row {
            name: "nested pair after an equals flag",
            policy: CmdlinePolicy::Full,
            input: &["docker", "run", "--env=HF_TOKEN=abc", "img"],
            expected: &["docker", "run", "--env=HF_TOKEN=<redacted>", "img"],
        },
        Row {
            name: "nested pair in the next argument",
            policy: CmdlinePolicy::Full,
            input: &[
                "docker",
                "run",
                "-e",
                "HF_TOKEN=abc",
                "--env",
                "DB_PASSWORD=p",
                "img",
            ],
            expected: &[
                "docker",
                "run",
                "-e",
                "HF_TOKEN=<redacted>",
                "--env",
                "DB_PASSWORD=<redacted>",
                "img",
            ],
        },
        Row {
            name: "nested pair glued to a short flag",
            policy: CmdlinePolicy::Full,
            input: &["docker", "run", "-eAWS_SECRET_ACCESS_KEY=abc", "img"],
            expected: &["docker", "run", "-eAWS_SECRET_ACCESS_KEY=<redacted>", "img"],
        },
        Row {
            name: "url userinfo password",
            policy: CmdlinePolicy::Full,
            input: &["psql", "postgres://user:s3cret@db.local:5432/app"],
            expected: &["psql", "postgres://user:<redacted>@db.local:5432/app"],
        },
        Row {
            name: "url with empty user",
            policy: CmdlinePolicy::Full,
            input: &["redis-cli", "-u", "redis://:pass@host:6379/0"],
            expected: &["redis-cli", "-u", "redis://:<redacted>@host:6379/0"],
        },
        Row {
            name: "url password containing an at sign",
            policy: CmdlinePolicy::Full,
            input: &["x", "https://u:p@ss@host/path"],
            expected: &["x", "https://u:<redacted>@host/path"],
        },
        Row {
            name: "url inside a whole command",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "curl https://u:pw@host/x -o out"],
            expected: &["sh", "-c", "curl https://u:<redacted>@host/x -o out"],
        },
        Row {
            name: "plain arguments stay as they are",
            policy: CmdlinePolicy::Full,
            input: &[
                "python",
                "train.py",
                "--epochs",
                "10",
                "--lr=3",
                "--batch-size",
                "32",
            ],
            expected: &[
                "python",
                "train.py",
                "--epochs",
                "10",
                "--lr=3",
                "--batch-size",
                "32",
            ],
        },
        Row {
            name: "plain whole command stays as it is",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "python train.py --epochs 10 --lr 3"],
            expected: &["sh", "-c", "python train.py --epochs 10 --lr 3"],
        },
        Row {
            name: "urls without userinfo stay as they are",
            policy: CmdlinePolicy::Full,
            input: &[
                "git",
                "clone",
                "git@github.com:org/repo.git",
                "http://example.com:8080/a",
                "https://github.com/o/r",
            ],
            expected: &[
                "git",
                "clone",
                "git@github.com:org/repo.git",
                "http://example.com:8080/a",
                "https://github.com/o/r",
            ],
        },
        Row {
            name: "url userinfo without a colon is masked whole",
            policy: CmdlinePolicy::Full,
            input: &["git", "clone", "https://ghp_abc123@github.com/o/r.git"],
            expected: &["git", "clone", "https://<redacted>@github.com/o/r.git"],
        },
        Row {
            name: "url userinfo without a colon is masked even for ssh git",
            policy: CmdlinePolicy::Full,
            input: &["git", "clone", "ssh://git@host/repo.git"],
            expected: &["git", "clone", "ssh://<redacted>@host/repo.git"],
        },
        Row {
            name: "url userinfo without a colon inside a whole command",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "curl https://tok@host/x -o out"],
            expected: &["sh", "-c", "curl https://<redacted>@host/x -o out"],
        },
        Row {
            name: "url userinfo without a colon in argv0",
            policy: CmdlinePolicy::Argv0,
            input: &["git clone https://ghp_abc123@github.com/o/r.git"],
            expected: &["git clone https://<redacted>@github.com/o/r.git"],
        },
        Row {
            name: "two urls in one command each get their own mask",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "x https://u:p@h1/a https://tok@h2/b"],
            expected: &[
                "sh",
                "-c",
                "x https://u:<redacted>@h1/a https://<redacted>@h2/b",
            ],
        },
        Row {
            name: "a value after a secret flag does not start with a dash",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "run --use-key-auth --password abc"],
            expected: &["sh", "-c", "run --use-key-auth --password <redacted>"],
        },
        Row {
            name: "a value after a secret flag does not start with a dash in argv0",
            policy: CmdlinePolicy::Argv0,
            input: &["run --use-key-auth --password abc"],
            expected: &["run --use-key-auth --password <redacted>"],
        },
        Row {
            name: "separate elements after a flag that takes no value",
            policy: CmdlinePolicy::Full,
            input: &["run", "--use-key-auth", "--password", "abc"],
            expected: &["run", "--use-key-auth", "--password", "<redacted>"],
        },
        Row {
            name: "a secret flag followed by another flag keeps both flags",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "x --token --verbose --lr 3"],
            expected: &["sh", "-c", "x --token --verbose --lr 3"],
        },
        Row {
            name: "a dash value after an equals sign is still masked",
            policy: CmdlinePolicy::Full,
            input: &["x", "--api-key=-abc", "sh -c 'y --password=-q'"],
            expected: &[
                "x",
                "--api-key=<redacted>",
                "sh -c 'y --password=<redacted>'",
            ],
        },
        Row {
            name: "authorization header with bearer as one element",
            policy: CmdlinePolicy::Full,
            input: &["curl", "-H", "Authorization: Bearer abc", "https://h/x"],
            expected: &[
                "curl",
                "-H",
                "Authorization: Bearer <redacted>",
                "https://h/x",
            ],
        },
        Row {
            name: "authorization header schemes and case",
            policy: CmdlinePolicy::Full,
            input: &[
                "Authorization: Basic dXNlcjpwYXNz",
                "authorization: token ghp_abc",
                "AUTHORIZATION: bearer abc",
                "Proxy-Authorization: Bearer abc",
                "Authorization:Bearer abc",
            ],
            expected: &[
                "Authorization: Basic <redacted>",
                "authorization: token <redacted>",
                "AUTHORIZATION: bearer <redacted>",
                "Proxy-Authorization: Bearer <redacted>",
                "Authorization:Bearer <redacted>",
            ],
        },
        Row {
            name: "authorization header without a known scheme is masked whole",
            policy: CmdlinePolicy::Full,
            input: &["Authorization: abc", "Authorization: Foo abc"],
            expected: &["Authorization: <redacted>", "Authorization: <redacted>"],
        },
        Row {
            name: "x token and key headers as one element",
            policy: CmdlinePolicy::Full,
            input: &[
                "X-Auth-Token: abc",
                "X-Api-Key: abc",
                "x-api-key:abc",
                "X-Amz-Security-Token: abc",
                "X-Auth-User: bob",
                "X-Vault-Token: abc",
            ],
            expected: &[
                "X-Auth-Token: <redacted>",
                "X-Api-Key: <redacted>",
                "x-api-key:<redacted>",
                "X-Amz-Security-Token: <redacted>",
                "X-Auth-User: <redacted>",
                "X-Vault-Token: <redacted>",
            ],
        },
        Row {
            name: "headers inside a whole command with quotes",
            policy: CmdlinePolicy::Full,
            input: &[
                "sh",
                "-c",
                "curl -H \"Authorization: Bearer abc\" -H 'X-Api-Key: def' https://h/x",
            ],
            expected: &[
                "sh",
                "-c",
                "curl -H \"Authorization: Bearer <redacted>\" -H 'X-Api-Key: <redacted>' https://h/x",
            ],
        },
        Row {
            name: "headers inside a whole command without quotes",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "curl -H X-Api-Key:abc -o out"],
            expected: &["sh", "-c", "curl -H X-Api-Key:<redacted>"],
        },
        Row {
            name: "authorization header value with spaces",
            policy: CmdlinePolicy::Full,
            input: &[
                "Authorization: Bearer abc def",
                "Authorization: Basic abc def ghi",
            ],
            expected: &[
                "Authorization: Bearer <redacted>",
                "Authorization: Basic <redacted>",
            ],
        },
        Row {
            name: "aws4 authorization header",
            policy: CmdlinePolicy::Full,
            input: &[
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20250101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef",
            ],
            expected: &["Authorization: AWS4-HMAC-SHA256 <redacted>"],
        },
        Row {
            name: "digest and hawk authorization headers",
            policy: CmdlinePolicy::Full,
            input: &[
                "Authorization: Digest username=\"u\", realm=\"r\", response=\"deadbeef\"",
                "Authorization: Hawk id=\"abc\", ts=\"1\", mac=\"xyz\"",
            ],
            expected: &[
                "Authorization: Digest <redacted>",
                "Authorization: Hawk <redacted>",
            ],
        },
        Row {
            name: "x header value with spaces",
            policy: CmdlinePolicy::Full,
            input: &["X-Api-Key: a b c", "X-Auth-Token: p q"],
            expected: &["X-Api-Key: <redacted>", "X-Auth-Token: <redacted>"],
        },
        Row {
            name: "header value that starts with a dash",
            policy: CmdlinePolicy::Full,
            input: &[
                "Authorization: Bearer -abc",
                "X-Api-Key: -abc",
                "Authorization: -abc",
            ],
            expected: &[
                "Authorization: Bearer <redacted>",
                "X-Api-Key: <redacted>",
                "Authorization: <redacted>",
            ],
        },
        Row {
            name: "unknown scheme with a spaced value is masked whole",
            policy: CmdlinePolicy::Full,
            input: &["Authorization: Foo abc def"],
            expected: &["Authorization: <redacted>"],
        },
        Row {
            name: "spaced header values inside quotes in a whole command",
            policy: CmdlinePolicy::Full,
            input: &[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer abc def' -H \"X-Api-Key: a b c\" https://h/x",
            ],
            expected: &[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer <redacted>' -H \"X-Api-Key: <redacted>\" https://h/x",
            ],
        },
        Row {
            name: "digest header with inner quotes inside single quotes",
            policy: CmdlinePolicy::Full,
            input: &[
                "sh",
                "-c",
                "curl -H 'Authorization: Digest username=\"u\", response=\"x\"' url",
            ],
            expected: &["sh", "-c", "curl -H 'Authorization: Digest <redacted>' url"],
        },
        Row {
            name: "digest header with escaped inner quotes inside double quotes",
            policy: CmdlinePolicy::Full,
            input: &[
                "sh",
                "-c",
                "curl -H \"Authorization: Digest username=\\\"u\\\", response=\\\"x\\\"\" url",
            ],
            expected: &[
                "sh",
                "-c",
                "curl -H \"Authorization: Digest <redacted>\" url",
            ],
        },
        Row {
            name: "unquoted header in a whole command is masked to the end",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "curl -H X-Api-Key:abc def -o out"],
            expected: &["sh", "-c", "curl -H X-Api-Key:<redacted>"],
        },
        Row {
            name: "header in an unclosed quote is masked to the end",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "curl -H 'X-Api-Key: abc def"],
            expected: &["sh", "-c", "curl -H 'X-Api-Key: <redacted>"],
        },
        Row {
            name: "two headers in one quoted string",
            policy: CmdlinePolicy::Full,
            input: &[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer abc\nX-Api-Key: d e' url",
            ],
            expected: &["sh", "-c", "curl -H 'Authorization: Bearer <redacted>' url"],
        },
        Row {
            name: "spaced header value in argv0",
            policy: CmdlinePolicy::Argv0,
            input: &["curl -H 'Authorization: Bearer abc def' url"],
            expected: &["curl -H 'Authorization: Bearer <redacted>' url"],
        },
        Row {
            name: "a header with nothing after the scheme is left alone",
            policy: CmdlinePolicy::Full,
            input: &["Authorization: Bearer ", "sh -c 'x-api-key: '"],
            expected: &["Authorization: Bearer ", "sh -c 'x-api-key: '"],
        },
        Row {
            name: "headers in argv0",
            policy: CmdlinePolicy::Argv0,
            input: &["curl -H 'Authorization: Bearer abc' -H \"X-Auth-Token: def\" url"],
            expected: &[
                "curl -H 'Authorization: Bearer <redacted>' -H \"X-Auth-Token: <redacted>\" url",
            ],
        },
        Row {
            name: "ordinary headers stay as they are",
            policy: CmdlinePolicy::Full,
            input: &[
                "Content-Type: application/json",
                "Accept: */*",
                "X-Request-Id: 42",
                "User-Agent: curl/8",
            ],
            expected: &[
                "Content-Type: application/json",
                "Accept: */*",
                "X-Request-Id: 42",
                "User-Agent: curl/8",
            ],
        },
        Row {
            name: "a non-secret flag that contains key is masked on purpose",
            policy: CmdlinePolicy::Full,
            input: &["x", "--keyboard-layout", "us"],
            expected: &["x", "--keyboard-layout", "<redacted>"],
        },
        Row {
            name: "a non-secret flag that contains key is masked inside a command",
            policy: CmdlinePolicy::Full,
            input: &["sh", "-c", "x --keyboard-layout us --lr 3"],
            expected: &["sh", "-c", "x --keyboard-layout <redacted> --lr 3"],
        },
    ];

    #[test]
    fn secret_shapes_table() {
        let failures: Vec<String> = SECRET_SHAPES
            .iter()
            .filter_map(|row| {
                let (out, _) = redactor(row.policy).redact_cmdline(&argv(row.input));
                (out != argv(row.expected))
                    .then(|| format!("{}: got {out:?}, want {:?}", row.name, row.expected))
            })
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn masking_a_value_twice_counts_it_once() {
        let r = redactor(CmdlinePolicy::Full);
        let (_, counts) = r.redact_cmdline(&argv(&["x", "--api-key=q", "HF_TOKEN=z"]));
        assert_eq!(count_of(&counts, "secret_arg"), 2);
        let (_, counts) = r.redact_cmdline(&argv(&["sh", "-c", "x --token a --password=b"]));
        assert_eq!(count_of(&counts, "secret_arg"), 2);
    }

    #[test]
    fn headers_and_urls_count_once_each() {
        let r = redactor(CmdlinePolicy::Full);
        let (_, counts) = r.redact_cmdline(&argv(&[
            "curl",
            "-H",
            "Authorization: Bearer abc",
            "-H",
            "X-Api-Key: def",
            "https://tok@h/x",
        ]));
        assert_eq!(count_of(&counts, "secret_arg"), 3);
    }

    #[test]
    fn masking_twice_changes_nothing() {
        let r = redactor(CmdlinePolicy::Full);
        let once = r
            .redact_cmdline(&argv(&[
                "sh",
                "-c",
                "curl -H 'Authorization: Bearer abc' https://tok@h/x https://u:p@h/y --token t",
            ]))
            .0;
        let (twice, counts) = r.redact_cmdline(&once);
        assert_eq!(twice, once);
        assert_eq!(count_of(&counts, "secret_arg"), 0);
    }

    #[test]
    fn secret_value_with_home_path_is_masked_before_home_rule() {
        let r = redactor(CmdlinePolicy::Full);
        let (out, counts) = r.redact_cmdline(&argv(&["x", "--token-file=/home/bob/t"]));
        assert_eq!(out, argv(&["x", "--token-file=<redacted>"]));
        assert_eq!(count_of(&counts, "home_path"), 0);
    }

    #[test]
    fn invalid_extra_regex_is_an_error() {
        let cfg = Config {
            redact_extra: vec!["(".to_string()],
            ..Config::default()
        };
        assert!(Redactor::new(&cfg).is_err());
    }

    fn env(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn env_plain_values_are_kept() {
        let r = redactor(CmdlinePolicy::Argv0);
        let input = env(&[("RANK", "3"), ("CUDA_VISIBLE_DEVICES", "0,1")]);
        let (out, counts) = r.redact_env(&input);
        assert_eq!(out, input);
        assert!(counts.is_empty());
    }

    #[test]
    fn env_secret_named_keys_are_masked() {
        let r = redactor(CmdlinePolicy::Argv0);
        let (out, counts) = r.redact_env(&env(&[
            ("HF_TOKEN", "hf_abc"),
            ("AWS_SECRET_ACCESS_KEY", "x"),
            ("RANK", "1"),
        ]));
        assert_eq!(out["HF_TOKEN"], MASK);
        assert_eq!(out["AWS_SECRET_ACCESS_KEY"], MASK);
        assert_eq!(out["RANK"], "1");
        assert_eq!(count_of(&counts, "secret_arg"), 2);
    }

    #[test]
    fn env_values_go_through_the_same_rules_as_cmdline() {
        let r = redactor(CmdlinePolicy::Argv0);
        let (out, counts) = r.redact_env(&env(&[
            ("NCCL_DEBUG_FILE", "/home/alice/nccl.%h.%p"),
            ("MASTER_URL", "https://user:pw@host/x"),
            ("LAUNCH", "run --api-key=abc"),
        ]));
        assert_eq!(out["NCCL_DEBUG_FILE"], "/home/<redacted>/nccl.%h.%p");
        assert!(!out["MASTER_URL"].contains("pw"));
        assert!(!out["LAUNCH"].contains("abc"));
        assert_eq!(count_of(&counts, "home_path"), 1);
        assert!(count_of(&counts, "secret_arg") >= 2);
    }

    #[test]
    fn env_values_follow_redact_extra() {
        let cfg = Config {
            redact_extra: vec!["corp-[a-z]+".to_string()],
            ..Config::default()
        };
        let r = Redactor::new(&cfg).unwrap();
        let (out, counts) = r.redact_env(&env(&[("NODE", "corp-alpha")]));
        assert_eq!(out["NODE"], MASK);
        assert_eq!(count_of(&counts, "extra"), 1);
    }

    #[test]
    fn env_is_redacted_in_ring_entries() {
        use crate::core::ring::Phase;
        use crate::scan::cgroup::ContainerRef;
        use crate::scan::proc::{GpuProcess, ProcSnapshot};
        let at = crate::clock::Stamp {
            mono_us: 1,
            wall_ms: 1,
        };
        let process = GpuProcess {
            pid: 1,
            start_time: 1,
            comm: "p".into(),
            cmdline: None,
            ppid: None,
            nspid: Vec::new(),
            env: Some(env(&[("HF_TOKEN", "abc"), ("RANK", "2")])),
            container: ContainerRef::default(),
            handles: Vec::new(),
            mps_server: false,
            state: 'S',
        };
        let entry = RingEntry {
            seq: 0,
            at,
            phase: Phase::Pre,
            procs: Part::Fresh {
                data: ProcSnapshot {
                    processes: vec![process],
                    skipped: Vec::new(),
                    errors: Vec::new(),
                },
                age_ms: 0,
            },
            nvidia: Part::Missing,
            ras: Part::Missing,
            telemetry: Part::Missing,
        };
        let mut totals = BTreeMap::new();
        let out = redactor(CmdlinePolicy::Argv0).redact_entry(&entry, &mut totals);
        let Part::Fresh { data, .. } = &out.procs else {
            panic!("procs not fresh");
        };
        let got = data.processes[0].env.as_ref().unwrap();
        assert_eq!(got["HF_TOKEN"], MASK);
        assert_eq!(got["RANK"], "2");
        assert_eq!(totals["secret_arg"], 1);
    }
}
