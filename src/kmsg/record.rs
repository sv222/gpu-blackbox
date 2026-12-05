use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
pub struct KmsgRecord {
    pub level: u8,
    pub facility: u8,
    pub seq: u64,
    pub ts_usec: u64,
    pub cont: char,
    pub message: String,
    pub props: BTreeMap<String, String>,
    pub raw: String,
    pub backfilled: bool,
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ParseError {
    #[error("malformed kmsg header")]
    Header,
    #[error("invalid number in field {0}")]
    Number(&'static str),
    #[error("parser panicked")]
    Panic,
}

pub fn parse_record(raw: &str) -> Result<KmsgRecord, ParseError> {
    match catch_unwind(AssertUnwindSafe(|| parse_inner(raw))) {
        Ok(result) => result,
        Err(_) => Err(ParseError::Panic),
    }
}

fn parse_inner(raw: &str) -> Result<KmsgRecord, ParseError> {
    let mut lines = raw.split('\n');
    let first = lines.next().unwrap_or("");
    let (header, message) = first.split_once(';').ok_or(ParseError::Header)?;
    let fields: Vec<&str> = header.split(',').collect();
    if fields.len() < 4 {
        return Err(ParseError::Header);
    }
    let prio: u32 = fields[0]
        .parse()
        .map_err(|_| ParseError::Number("priority"))?;
    let seq: u64 = fields[1].parse().map_err(|_| ParseError::Number("seq"))?;
    let ts_usec: u64 = fields[2]
        .parse()
        .map_err(|_| ParseError::Number("timestamp"))?;
    let cont = fields[3].chars().next().ok_or(ParseError::Header)?;
    let mut props = BTreeMap::new();
    for line in lines {
        let Some(body) = line.strip_prefix(' ') else {
            continue;
        };
        if let Some((key, value)) = body.split_once('=') {
            props.insert(key.to_string(), unescape(value));
        }
    }
    Ok(KmsgRecord {
        level: (prio & 7) as u8,
        facility: ((prio >> 3) & 0xff) as u8,
        seq,
        ts_usec,
        cont,
        message: unescape(message),
        props,
        raw: raw.to_string(),
        backfilled: false,
    })
}

pub fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && let (Some(h), Some(l)) = (hex(bytes[i + 2]), hex(bytes[i + 3]))
        {
            out.push(h << 4 | l);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_and_message() {
        let r = parse_record("6,1234,5678901,-;hello\n").unwrap();
        assert_eq!(r.level, 6);
        assert_eq!(r.facility, 0);
        assert_eq!(r.seq, 1234);
        assert_eq!(r.ts_usec, 5678901);
        assert_eq!(r.cont, '-');
        assert_eq!(r.message, "hello");
        assert_eq!(r.raw, "6,1234,5678901,-;hello\n");
        assert!(!r.backfilled);
    }

    #[test]
    fn parses_facility_from_prio() {
        let r = parse_record("30,1,1,-;x\n").unwrap();
        assert_eq!(r.facility, 3);
        assert_eq!(r.level, 6);
    }

    #[test]
    fn parses_continuation_props() {
        let r = parse_record(
            "3,9,10,-;amdgpu: ring gfx timeout\n SUBSYSTEM=pci\n DEVICE=+pci:0000:03:00.0\n",
        )
        .unwrap();
        assert_eq!(r.message, "amdgpu: ring gfx timeout");
        assert_eq!(r.props["DEVICE"], "+pci:0000:03:00.0");
        assert_eq!(r.props["SUBSYSTEM"], "pci");
    }

    #[test]
    fn ignores_extra_header_fields() {
        let r = parse_record("6,1,2,-,caller=T12;msg\n").unwrap();
        assert_eq!(r.message, "msg");
    }

    #[test]
    fn unescapes_message() {
        let r = parse_record("6,1,2,-;a\\x0ab\n").unwrap();
        assert_eq!(r.message, "a\nb");
    }

    #[test]
    fn unescape_keeps_invalid_sequences() {
        assert_eq!(unescape("a\\xZZb\\x4"), "a\\xZZb\\x4");
        assert_eq!(unescape("\\x41\\x42"), "AB");
    }

    #[test]
    fn bad_header_is_error_not_panic() {
        for input in ["", ";", "x,y,z;", "6,1;"] {
            assert!(parse_record(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn non_numeric_field_is_number_error() {
        assert_eq!(
            parse_record("a,1,2,-;m"),
            Err(ParseError::Number("priority"))
        );
    }

    #[test]
    fn serde_round_trip() {
        let r = parse_record("6,1,2,-;m\n K=v\n").unwrap();
        let json = serde_json::to_string(&r).unwrap();
        let back: KmsgRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(r, back);
    }
}
