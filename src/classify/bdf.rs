use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(
    Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[schemars(with = "String")]
pub struct Bdf(String);

impl Bdf {
    pub fn parse(s: &str) -> Option<Bdf> {
        let s = s.trim().to_ascii_lowercase();
        let s = s.strip_prefix("+pci:").unwrap_or(&s);
        let (domain, rest) = match s.split(':').count() {
            3 => {
                let (d, r) = s.split_once(':')?;
                (d, r)
            }
            2 => ("0000", s),
            _ => return None,
        };
        let (bus, devfn) = rest.split_once(':')?;
        let (dev, func) = match devfn.split_once('.') {
            Some((d, f)) => (d, f),
            None => (devfn, "0"),
        };
        let hex = |x: &str, len: usize| x.len() == len && x.bytes().all(|b| b.is_ascii_hexdigit());
        if !(hex(domain, 4)
            && hex(bus, 2)
            && hex(dev, 2)
            && func.len() == 1
            && matches!(func.as_bytes()[0], b'0'..=b'7'))
        {
            return None;
        }
        Some(Bdf(format!("{domain}:{bus}:{dev}.{func}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bdf_forms() {
        assert_eq!(Bdf::parse("0000:3B:00"), Some(Bdf("0000:3b:00.0".into())));
        assert_eq!(
            Bdf::parse("+pci:0000:03:00.0"),
            Some(Bdf("0000:03:00.0".into()))
        );
        assert_eq!(Bdf::parse("3b:00.0"), Some(Bdf("0000:3b:00.0".into())));
        assert_eq!(Bdf::parse("zz"), None);
    }
}
