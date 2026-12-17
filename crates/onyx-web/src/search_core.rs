//! Message content search, the browser-independent part: what the index
//! keeps per message, the query language and matching. `search.rs` stores
//! the documents (encrypted, in IndexedDB) and runs the queries.
//!
//! Query language (all case- and accent-insensitive):
//! `word`, `"exact phrase"`, `-exclude`, `from:`, `to:` (also Cc),
//! `subject:`, `in:folder`, `has:attachment`, `before:YYYY-MM-DD`
//! (exclusive) and `after:YYYY-MM-DD` (inclusive). Values may be quoted:
//! `from:"Ann Lee"`.

use serde::{Deserialize, Serialize};

use crate::pure::fold;

/// Longest body text kept per message.
pub const MAX_BODY: usize = 32 * 1024;

/// What the index keeps about one message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Doc {
    #[serde(rename = "s", default)]
    pub subject: String,
    #[serde(rename = "f", default)]
    pub from: String,
    #[serde(rename = "t", default)]
    pub to: Vec<String>,
    #[serde(rename = "c", default)]
    pub cc: Vec<String>,
    #[serde(rename = "b", default)]
    pub body: String,
    #[serde(rename = "a", default)]
    pub attachments: Vec<String>,
}

/// Whitespace runs collapsed to one space, cut at [`MAX_BODY`] bytes.
pub fn clean_body(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_BODY));
    for w in text.split_whitespace() {
        if out.len() + w.len() + 1 > MAX_BODY {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}

/// A [`Doc`] folded once, so queries only compare.
#[derive(Clone, Debug, Default)]
pub struct Folded {
    subject: String,
    from: String,
    to: String,
    body: String,
    attachments: String,
}

impl Folded {
    pub fn new(d: &Doc) -> Self {
        let to: Vec<&str> = d.to.iter().chain(&d.cc).map(String::as_str).collect();
        Self {
            subject: fold(&d.subject),
            from: fold(&d.from),
            to: fold(&to.join("\n")),
            body: fold(&d.body),
            attachments: fold(&d.attachments.join("\n")),
        }
    }

    fn any(&self, needle: &str) -> bool {
        [
            &self.subject,
            &self.from,
            &self.to,
            &self.body,
            &self.attachments,
        ]
        .iter()
        .any(|f| f.contains(needle))
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Query {
    /// Words and phrases that must all appear somewhere.
    pub terms: Vec<String>,
    pub exclude: Vec<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub subject: Vec<String>,
    pub folder: Option<String>,
    pub has_attachment: bool,
    /// Unix time: only mail received before / at or after.
    pub before: Option<i64>,
    pub after: Option<i64>,
}

impl Query {
    pub fn is_empty(&self) -> bool {
        *self == Query::default()
    }

    /// Words worth highlighting in a snippet.
    pub fn highlights(&self) -> Vec<String> {
        self.terms.iter().chain(&self.subject).cloned().collect()
    }
}

/// Split on whitespace outside double quotes. The flag says the token
/// started with a quote (so `"from:x"` is a phrase, not a filter).
fn tokens(q: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted_start = false;
    let mut in_quote = false;
    let mut started = false;
    for c in q.chars() {
        match c {
            '"' => {
                if !started {
                    quoted_start = true;
                }
                started = true;
                in_quote = !in_quote;
            }
            c if c.is_whitespace() && !in_quote => {
                if started {
                    out.push((std::mem::take(&mut cur), quoted_start));
                }
                started = false;
                quoted_start = false;
            }
            c => {
                started = true;
                cur.push(c);
            }
        }
    }
    if started {
        out.push((cur, quoted_start));
    }
    out
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` (or with `/`) to the Unix time of 00:00 UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split(['-', '/']);
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) || y < 1970 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

pub fn parse_query(q: &str) -> Query {
    let mut out = Query::default();
    for (tok, quoted) in tokens(q) {
        let tok = tok.trim().to_string();
        if tok.is_empty() {
            continue;
        }
        if !quoted && let Some((k, v)) = tok.split_once(':') {
            let v = v.trim();
            let handled = match k.to_ascii_lowercase().as_str() {
                "from" if !v.is_empty() => {
                    out.from.push(fold(v));
                    true
                }
                "to" | "cc" if !v.is_empty() => {
                    out.to.push(fold(v));
                    true
                }
                "subject" if !v.is_empty() => {
                    out.subject.push(fold(v));
                    true
                }
                "in" if !v.is_empty() => {
                    out.folder = Some(fold(v));
                    true
                }
                "has"
                    if v.eq_ignore_ascii_case("attachment")
                        || v.eq_ignore_ascii_case("attachments") =>
                {
                    out.has_attachment = true;
                    true
                }
                "before" => {
                    out.before = parse_date(v).or(out.before);
                    true
                }
                "after" => {
                    out.after = parse_date(v).or(out.after);
                    true
                }
                _ => false,
            };
            if handled {
                continue;
            }
        }
        match tok.strip_prefix('-') {
            Some(rest) if !quoted && !rest.is_empty() => out.exclude.push(fold(rest)),
            _ => out.terms.push(fold(&tok)),
        }
    }
    out
}

/// Where a message is, for `in:` and the date filters.
pub struct Place<'a> {
    pub date: i64,
    /// Folded mailbox name and role (e.g. `["inbox", "inbox"]`).
    pub folder: &'a [String],
}

pub fn matches(q: &Query, f: &Folded, has_attachment: bool, at: &Place) -> bool {
    if q.has_attachment && !has_attachment {
        return false;
    }
    if q.before.is_some_and(|b| at.date >= b) || q.after.is_some_and(|a| at.date < a) {
        return false;
    }
    if let Some(want) = &q.folder
        && !at.folder.iter().any(|n| n == want)
    {
        return false;
    }
    q.from.iter().all(|x| f.from.contains(x.as_str()))
        && q.to.iter().all(|x| f.to.contains(x.as_str()))
        && q.subject.iter().all(|x| f.subject.contains(x.as_str()))
        && q.terms.iter().all(|t| f.any(t))
        && !q.exclude.iter().any(|t| f.any(t))
}

/// A piece of the body around the first match: (text, highlighted).
pub fn snippet(body: &str, words: &[String], width: usize) -> Vec<(String, bool)> {
    let chars: Vec<char> = body.chars().collect();
    // Fold char by char, remembering which original char each folded byte
    // came from (folding can change lengths).
    let mut folded = String::new();
    let mut origin: Vec<usize> = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        let f = fold(&c.to_string());
        for _ in 0..f.len() {
            origin.push(i);
        }
        folded.push_str(&f);
    }
    let words: Vec<&String> = words.iter().filter(|w| !w.is_empty()).collect();
    let first = words
        .iter()
        .filter_map(|w| folded.find(w.as_str()))
        .min()
        .map_or(0, |b| origin[b]);
    let start = first.saturating_sub(width / 3);
    let end = (start + width).min(chars.len());
    let mut marked = vec![false; chars.len()];
    for w in &words {
        let mut from = 0;
        while let Some(p) = folded[from..].find(w.as_str()) {
            let b = from + p;
            let (a, z) = (origin[b], origin[b + w.len() - 1]);
            for m in &mut marked[a..=z] {
                *m = true;
            }
            from = b + w.len();
        }
    }
    let mut out: Vec<(String, bool)> = Vec::new();
    if start > 0 {
        out.push(("…".into(), false));
    }
    for i in start..end {
        match out.last_mut() {
            Some((s, m)) if *m == marked[i] && !(s == "…" && i == start) => s.push(chars[i]),
            _ => out.push((chars[i].to_string(), marked[i])),
        }
    }
    if end < chars.len() {
        out.push(("…".into(), false));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Doc {
        Doc {
            subject: "Café opening on Friday".into(),
            from: "Zoë Müller <zoe@example.com>".into(),
            to: vec!["me@onyx.test".into()],
            cc: vec!["Team <team@onyx.test>".into()],
            body: "Hi all, the new café opens Friday at 9. Bring the invoice from Acme Corp."
                .into(),
            attachments: vec!["menu-2026.pdf".into()],
        }
    }

    fn place(date: i64, folder: &[String]) -> Place<'_> {
        Place { date, folder }
    }

    #[test]
    fn query_parsing() {
        let q = parse_query(
            r#"from:zoe to:"Team" "new café" -spam invoice in:Inbox has:attachment before:2026-12-01 after:2026/11/01"#,
        );
        assert_eq!(q.from, ["zoe"]);
        assert_eq!(q.to, ["team"]);
        assert_eq!(q.terms, ["new cafe", "invoice"]);
        assert_eq!(q.exclude, ["spam"]);
        assert_eq!(q.folder.as_deref(), Some("inbox"));
        assert!(q.has_attachment);
        assert_eq!(q.before, Some(1_796_083_200));
        assert_eq!(q.after, Some(1_793_491_200));
        // A quoted filter is a phrase; unknown keys and bad dates are words.
        let q = parse_query(r#""from:x" http://a.b subject:"a b" before:soon"#);
        assert_eq!(q.terms, ["from:x", "http://a.b"]);
        assert_eq!(q.subject, ["a b"]);
        assert_eq!(q.before, None);
        assert!(parse_query("   ").is_empty());
        assert!(!parse_query("-").is_empty());
    }

    #[test]
    fn dates() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-03-01"), Some(951_868_800));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("2026-12"), None);
    }

    #[test]
    fn matching() {
        let f = Folded::new(&doc());
        let inbox = ["inbox".to_string(), "inbox".to_string()];
        let at = place(1_765_000_000, &inbox);
        let m = |q: &str| matches(&parse_query(q), &f, true, &at);
        assert!(m("cafe"));
        assert!(m("ACME invoice"));
        assert!(m("\"opens friday\""));
        assert!(!m("\"friday opens\""));
        assert!(m("from:muller"));
        assert!(m("to:team"), "Cc counts as to:");
        assert!(!m("from:team"));
        assert!(m("subject:opening"));
        assert!(!m("subject:invoice"));
        assert!(m("menu-2026"), "attachment names are searched");
        assert!(m("cafe -lunch"));
        assert!(!m("cafe -acme"));
        assert!(m("in:inbox"));
        assert!(!m("in:archive"));
        assert!(m("before:2026-12-31 after:2025-01-01"));
        assert!(!m("before:2025-01-01"));
        assert!(!matches(&parse_query("has:attachment"), &f, false, &at));
    }

    #[test]
    fn snippets() {
        let s = snippet(&doc().body, &["acme".into()], 30);
        let marked: Vec<&str> = s.iter().filter(|x| x.1).map(|x| x.0.as_str()).collect();
        assert_eq!(marked, ["Acme"]);
        assert_eq!(s.first().unwrap().0, "…");
        let s = snippet("Plain Ünïcode text", &["unicode".into()], 100);
        // The highlight maps folded matches back to the original chars.
        assert_eq!(s[1], ("Ünïcode".to_string(), true));
        let s = snippet("plain body", &["zzz".into()], 5);
        assert_eq!(s, [("plain".to_string(), false), ("…".to_string(), false)]);
    }

    #[test]
    fn body_cleaning() {
        assert_eq!(clean_body("  a\n\n b\tc "), "a b c");
        assert!(clean_body(&"word ".repeat(20_000)).len() <= MAX_BODY);
    }
}
