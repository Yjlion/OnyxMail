//! Helpers for raw RFC 5322 messages shared by server and clients.

use mail_parser::{Mailbox, MessageParser};

use crate::message::Summary;

fn fmt_mailbox(m: &Mailbox<'_>) -> String {
    match (m.name(), m.address()) {
        (Some(n), Some(a)) if !n.is_empty() => format!("{n} <{a}>"),
        (_, Some(a)) => a.to_string(),
        (Some(n), None) => n.to_string(),
        (None, None) => String::new(),
    }
}

/// Build the list summary for a raw message.
pub fn summarize(raw: &[u8], received_at: i64) -> Summary {
    let Some(msg) = MessageParser::new().parse(raw) else {
        return Summary {
            subject: "(unparseable message)".into(),
            date: received_at,
            ..Default::default()
        };
    };
    let from = msg
        .from()
        .and_then(|f| f.first())
        .map(|m| fmt_mailbox(&m))
        .unwrap_or_default();
    let to = msg
        .to()
        .map(|l| l.mailboxes().map(|m| fmt_mailbox(&m)).collect())
        .unwrap_or_default();
    let cc = msg
        .cc()
        .map(|l| l.mailboxes().map(|m| fmt_mailbox(&m)).collect())
        .unwrap_or_default();
    let snippet = msg
        .body_preview(200)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    let snippet: String = snippet.chars().take(160).collect();
    Summary {
        from,
        to,
        cc,
        subject: msg.subject().unwrap_or_default().to_string(),
        date: msg
            .date()
            .map(|d| d.to_timestamp())
            .filter(|t| *t > 0)
            .unwrap_or(received_at),
        snippet,
        has_attachments: msg.attachments().len() > 0,
        message_id: msg.message_id().map(str::to_string),
        in_reply_to: msg
            .in_reply_to()
            .and_then(|l| l.first().map(str::to_string)),
        auth_results: None,
        list_id: msg
            .headers()
            .get("list-id")
            .map(|h| list_id(&String::from_utf8_lossy(h.raw_value()))),
    }
}

/// Lower-cased addresses from the `From:` header.
pub fn from_addresses(raw: &[u8]) -> Vec<String> {
    MessageParser::new()
        .parse(raw)
        .and_then(|m| {
            m.from().map(|l| {
                l.mailboxes()
                    .filter_map(|m| m.address().map(|a| a.to_lowercase()))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Lower-cased addresses from the `To:` and `Cc:` headers.
pub fn visible_recipients(raw: &[u8]) -> Vec<String> {
    let Some(m) = MessageParser::new().parse(raw) else {
        return Vec::new();
    };
    [m.to(), m.cc()]
        .into_iter()
        .flatten()
        .flat_map(|l| {
            l.mailboxes()
                .filter_map(|m| m.address().map(|a| a.to_lowercase()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Remove `Bcc:` header fields (including folded continuation lines) from a raw message.
pub fn strip_bcc(raw: &[u8]) -> Vec<u8> {
    let header_end = find_header_end(raw);
    let (head, body) = raw.split_at(header_end);
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let continuation = matches!(line.first(), Some(b' ' | b'\t'));
        if continuation {
            if !skipping {
                out.extend_from_slice(line);
            }
            continue;
        }
        skipping = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"bcc:");
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

/// The identifier of a `List-Id` value: `Name <id.example>` -> `id.example`.
fn list_id(v: &str) -> String {
    let v = v.trim();
    match (v.rfind('<'), v.rfind('>')) {
        (Some(a), Some(b)) if a < b => v[a + 1..b].trim().to_string(),
        _ => v.to_string(),
    }
}

/// Replace the `Date:` header with `ts` (unix seconds), or add one.
pub fn set_date(raw: &[u8], ts: i64) -> Vec<u8> {
    let header_end = find_header_end(raw);
    let (head, body) = raw.split_at(header_end);
    let date = format!("Date: {}\r\n", rfc2822_date(ts));
    let mut out = Vec::with_capacity(raw.len() + date.len());
    out.extend_from_slice(date.as_bytes());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let continuation = matches!(line.first(), Some(b' ' | b'\t'));
        if continuation {
            if !skipping {
                out.extend_from_slice(line);
            }
            continue;
        }
        skipping = line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"date:");
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

/// `Tue, 1 Jul 2003 10:52:37 +0000`
fn rfc2822_date(ts: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{}, {d} {} {y} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize],
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// The unfolded value of the first `name:` header, if any.
pub fn header(raw: &[u8], name: &str) -> Option<String> {
    let head = &raw[..find_header_end(raw)];
    let text = String::from_utf8_lossy(head);
    let mut found: Option<String> = None;
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if matches!(line.as_bytes().first(), Some(b' ' | b'\t')) {
            if let Some(v) = found.as_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if found.is_some() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            found = Some(v.trim().to_string());
        }
    }
    found
}

/// Put a `name: value` header first in the message (the value must be a
/// single line).
pub fn add_header(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let line = format!("{name}: {}\r\n", value.replace(['\r', '\n'], " "));
    let mut out = Vec::with_capacity(raw.len() + line.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(raw);
    out
}

/// Only the addressing and threading headers of a message (From, Sender,
/// Reply-To, To, Cc, Subject, Date, Message-ID, In-Reply-To, References),
/// with folding kept and the closing empty line left out.
pub fn envelope_headers(raw: &[u8]) -> Vec<u8> {
    select_headers(raw, |k| ENVELOPE.contains(&k))
}

/// The `MIME-Version` and `Content-*` headers of a message.
pub fn content_headers(raw: &[u8]) -> Vec<u8> {
    select_headers(raw, |k| k == "mime-version" || k.starts_with("content-"))
}

const ENVELOPE: [&str; 10] = [
    "from",
    "sender",
    "reply-to",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "in-reply-to",
    "references",
];

/// The header fields whose lowercase name passes `keep`, with folding kept
/// and the closing empty line left out.
pub fn select_headers(raw: &[u8], keep: impl Fn(&str) -> bool) -> Vec<u8> {
    let head = &raw[..find_header_end(raw)];
    let mut out = Vec::new();
    let mut keeping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if keeping {
                out.extend_from_slice(line);
            }
            continue;
        }
        keeping = line
            .iter()
            .position(|&b| b == b':')
            .map(|i| {
                String::from_utf8_lossy(&line[..i])
                    .trim()
                    .to_ascii_lowercase()
            })
            .is_some_and(|k| keep(&k));
        if keeping {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Offset of the first byte after the header block (after the empty line),
/// or the message length if there is no body.
pub fn find_header_end(raw: &[u8]) -> usize {
    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return p + 4;
    }
    if let Some(p) = raw.windows(2).position(|w| w == b"\n\n") {
        return p + 2;
    }
    raw.len()
}

/// Normalise bare LF line endings to CRLF.
pub fn to_crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 40);
    let mut prev = 0u8;
    for &b in raw {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_helpers() {
        let raw = b"From: Ann <ann@x.test>\r\nSubject: long\r\n subject\r\nMIME-Version: 1.0\r\n\
                    Content-Type: text/plain\r\nTo: b@y.test,\r\n\tc@y.test\r\nX-Onyx-External: 7\r\n\r\nbody\r\n";
        assert_eq!(header(raw, "subject").as_deref(), Some("long subject"));
        assert_eq!(header(raw, "X-ONYX-EXTERNAL").as_deref(), Some("7"));
        assert_eq!(header(raw, "cc"), None);
        assert_eq!(
            header(b"Subject: x\r\n\r\nSubject: y\r\n", "subject").as_deref(),
            Some("x")
        );
        let env = envelope_headers(raw);
        assert_eq!(
            env,
            b"From: Ann <ann@x.test>\r\nSubject: long\r\n subject\r\nTo: b@y.test,\r\n\tc@y.test\r\n"
        );
        let added = add_header(raw, "X-Test", "a\r\nb");
        assert!(added.starts_with(b"X-Test: a  b\r\nFrom: Ann"));
        assert_eq!(header(&added, "x-test").as_deref(), Some("a  b"));
    }

    #[test]
    fn set_date_replaces_or_adds() {
        assert_eq!(rfc2822_date(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc2822_date(1_766_052_000),
            "Thu, 18 Dec 2025 10:00:00 +0000"
        );
        assert_eq!(rfc2822_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
        let raw = b"From: a@x\r\nDate: Mon, 1 Jan 2024\r\n 00:00:00 +0000\r\nSubject: s\r\n\r\nDate: body\r\n";
        let out = String::from_utf8(set_date(raw, 0)).unwrap();
        assert_eq!(
            out,
            "Date: Thu, 1 Jan 1970 00:00:00 +0000\r\nFrom: a@x\r\nSubject: s\r\n\r\nDate: body\r\n"
        );
        let out = String::from_utf8(set_date(b"Subject: s\r\n\r\nhi", 0)).unwrap();
        assert!(out.starts_with("Date: Thu, 1 Jan 1970"));
        assert!(out.ends_with("Subject: s\r\n\r\nhi"));
    }

    const MSG: &[u8] = b"From: Alice <Alice@Example.com>\r\nTo: bob@x.test, Carol <c@x.test>\r\nBcc: secret@x.test,\r\n  other@x.test\r\nSubject: Hello there\r\nDate: Sat, 20 Nov 2021 14:22:01 -0800\r\nMessage-ID: <1@example.com>\r\n\r\nHi Bob,\r\n\r\n  how   are you?\r\n";

    #[test]
    fn summary() {
        let s = summarize(MSG, 1);
        assert_eq!(s.from, "Alice <Alice@Example.com>");
        assert_eq!(s.to, vec!["bob@x.test", "Carol <c@x.test>"]);
        assert_eq!(s.subject, "Hello there");
        assert_eq!(s.date, 1637446921);
        assert_eq!(s.snippet, "Hi Bob, how are you?");
        assert_eq!(s.message_id.as_deref(), Some("1@example.com"));
        assert_eq!(from_addresses(MSG), vec!["alice@example.com"]);
    }

    #[test]
    fn bcc_and_crlf() {
        let out = strip_bcc(MSG);
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("secret") && !s.contains("other@"));
        assert!(s.contains("Subject: Hello there"));
        assert_eq!(to_crlf(b"a\nb\r\nc"), b"a\r\nb\r\nc");
    }
}
