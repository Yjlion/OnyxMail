//! IMAP SEARCH criteria.

use super::fetch::header_value;
use super::proto::{SeqSet, Token, parse_date};
use crate::cache::Msg;

#[derive(Debug, Clone)]
pub enum Key {
    All,
    Seq(String),
    Uid(String),
    Flag(String, bool),
    Before(i64),
    On(i64),
    Since(i64),
    SentBefore(i64),
    SentOn(i64),
    SentSince(i64),
    Larger(u64),
    Smaller(u64),
    Header(String, String),
    Body(String),
    Text(String),
    Not(Box<Key>),
    Or(Box<Key>, Box<Key>),
    And(Vec<Key>),
}

fn s(t: Option<&Token>) -> Result<String, String> {
    t.and_then(|t| t.as_str())
        .ok_or_else(|| "missing search argument".into())
}

pub fn parse(tokens: &[Token]) -> Result<Key, String> {
    let mut i = 0;
    let mut keys = Vec::new();
    // Optional CHARSET x
    if tokens.first().is_some_and(|t| t.is_atom("CHARSET")) {
        i = 2;
    }
    while i < tokens.len() {
        keys.push(parse_one(tokens, &mut i)?);
    }
    Ok(if keys.len() == 1 {
        keys.pop().unwrap()
    } else {
        Key::And(keys)
    })
}

fn parse_one(t: &[Token], i: &mut usize) -> Result<Key, String> {
    let tok = t.get(*i).ok_or("missing search key")?;
    *i += 1;
    if let Token::List(l) = tok {
        return parse(l);
    }
    let a = tok.as_str().ok_or("bad search key")?;
    let u = a.to_ascii_uppercase();
    let mut arg = || {
        let v = s(t.get(*i));
        *i += 1;
        v
    };
    let date = |v: String| parse_date(&v).ok_or_else(|| format!("bad date {v}"));
    Ok(match u.as_str() {
        "ALL" => Key::All,
        "ANSWERED" => Key::Flag("\\Answered".into(), true),
        "UNANSWERED" => Key::Flag("\\Answered".into(), false),
        "DELETED" => Key::Flag("\\Deleted".into(), true),
        "UNDELETED" => Key::Flag("\\Deleted".into(), false),
        "DRAFT" => Key::Flag("\\Draft".into(), true),
        "UNDRAFT" => Key::Flag("\\Draft".into(), false),
        "FLAGGED" => Key::Flag("\\Flagged".into(), true),
        "UNFLAGGED" => Key::Flag("\\Flagged".into(), false),
        "SEEN" | "OLD" => Key::Flag("\\Seen".into(), true),
        "UNSEEN" | "NEW" => Key::Flag("\\Seen".into(), false),
        "RECENT" => Key::Not(Box::new(Key::All)),
        "KEYWORD" => Key::Flag(arg()?, true),
        "UNKEYWORD" => Key::Flag(arg()?, false),
        "BEFORE" => Key::Before(date(arg()?)?),
        "ON" => Key::On(date(arg()?)?),
        "SINCE" => Key::Since(date(arg()?)?),
        "SENTBEFORE" => Key::SentBefore(date(arg()?)?),
        "SENTON" => Key::SentOn(date(arg()?)?),
        "SENTSINCE" => Key::SentSince(date(arg()?)?),
        "LARGER" => Key::Larger(arg()?.parse().map_err(|_| "bad number")?),
        "SMALLER" => Key::Smaller(arg()?.parse().map_err(|_| "bad number")?),
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => Key::Header(u.clone(), arg()?),
        "HEADER" => {
            let h = arg()?;
            Key::Header(h.to_ascii_uppercase(), arg()?)
        }
        "BODY" => Key::Body(arg()?),
        "TEXT" => Key::Text(arg()?),
        "UID" => Key::Uid(arg()?),
        "NOT" => Key::Not(Box::new(parse_one(t, i)?)),
        "OR" => {
            let a = parse_one(t, i)?;
            let b = parse_one(t, i)?;
            Key::Or(Box::new(a), Box::new(b))
        }
        "MODSEQ" => {
            arg()?;
            Key::All
        }
        _ if u
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '*') =>
        {
            Key::Seq(a)
        }
        _ => return Err(format!("unsupported search key {a}")),
    })
}

impl Key {
    pub fn needs_raw(&self) -> bool {
        match self {
            Key::Body(_) | Key::Text(_) => true,
            Key::Header(h, _) => !matches!(h.as_str(), "FROM" | "TO" | "CC" | "SUBJECT"),
            Key::Not(k) => k.needs_raw(),
            Key::Or(a, b) => a.needs_raw() || b.needs_raw(),
            Key::And(v) => v.iter().any(|k| k.needs_raw()),
            _ => false,
        }
    }
}

fn contains(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

pub struct Ctx<'a> {
    pub seq: u32,
    pub max_seq: u32,
    pub max_uid: u32,
    pub msg: &'a Msg,
    pub raw: Option<&'a [u8]>,
}

fn day(ts: i64) -> i64 {
    ts.div_euclid(86400) * 86400
}

pub fn eval(k: &Key, c: &Ctx<'_>) -> bool {
    let m = c.msg;
    match k {
        Key::All => true,
        Key::Seq(s) => SeqSet::parse(s, c.max_seq).is_some_and(|set| set.contains(c.seq)),
        Key::Uid(s) => SeqSet::parse(s, c.max_uid).is_some_and(|set| set.contains(m.uid)),
        Key::Flag(f, want) => m.has_flag(f) == *want,
        Key::Before(d) => day(m.received_at) < *d,
        Key::On(d) => day(m.received_at) == *d,
        Key::Since(d) => day(m.received_at) >= *d,
        Key::SentBefore(d) => day(m.summary.date) < *d,
        Key::SentOn(d) => day(m.summary.date) == *d,
        Key::SentSince(d) => day(m.summary.date) >= *d,
        Key::Larger(n) => m.raw_size.unwrap_or(m.enc_size) > *n,
        Key::Smaller(n) => m.raw_size.unwrap_or(m.enc_size) < *n,
        Key::Header(h, v) => match h.as_str() {
            "FROM" => contains(&m.summary.from, v),
            "TO" => m.summary.to.iter().any(|x| contains(x, v)),
            "CC" => m.summary.cc.iter().any(|x| contains(x, v)),
            "SUBJECT" => contains(&m.summary.subject, v),
            other => {
                let head = m.header.as_deref().or(c.raw);
                head.and_then(|h| header_value(h, other))
                    .is_some_and(|x| v.is_empty() || contains(&x, v))
            }
        },
        Key::Body(v) => c.raw.is_some_and(|r| {
            let start = onyx_crypto::mime::find_header_end(r);
            contains(&body_text(&r[start..], r), v)
        }),
        Key::Text(v) => {
            contains(&m.summary.subject, v)
                || contains(&m.summary.from, v)
                || c.raw.is_some_and(|r| contains(&body_text(r, r), v))
        }
        Key::Not(k) => !eval(k, c),
        Key::Or(a, b) => eval(a, c) || eval(b, c),
        Key::And(v) => v.iter().all(|k| eval(k, c)),
    }
}

/// Decoded text of a message for searching (falls back to raw bytes).
fn body_text(part: &[u8], whole: &[u8]) -> String {
    if let Some(m) = mail_parser::MessageParser::new().parse(whole) {
        let mut s = String::new();
        for t in m.text_bodies() {
            s.push_str(&t);
            s.push('\n');
        }
        if !s.is_empty() {
            return s;
        }
    }
    String::from_utf8_lossy(part).into_owned()
}
