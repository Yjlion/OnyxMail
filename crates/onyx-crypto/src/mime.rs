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
