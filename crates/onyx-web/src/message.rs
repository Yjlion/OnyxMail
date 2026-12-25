//! Turning a decrypted message into something the reader can display.

use std::sync::Arc;

use base64::Engine;
use mail_parser::{MessageParser, PartKind};
use onyx_crypto::message::Verdict;
use onyx_crypto::mime;
use onyx_crypto::pgpmail::{self, Opened};

#[derive(Clone)]
pub struct Attachment {
    pub name: String,
    pub ctype: String,
    pub data: Arc<Vec<u8>>,
}

#[derive(Clone)]
pub struct Parsed {
    pub subject: String,
    pub from: String,
    pub reply_to: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub date: i64,
    pub message_id: Option<String>,
    pub html: Option<String>,
    pub text: String,
    pub attachments: Vec<Attachment>,
    /// The sender encrypted this message to us with OpenPGP.
    pub pgp_mime: bool,
    /// What the check of the sender's OpenPGP signature found.
    pub verdict: Verdict,
    pub raw: Arc<Vec<u8>>,
    /// The decrypted inner message of a PGP/MIME message.
    pub inner_raw: Option<Arc<Vec<u8>>>,
}

/// Parse a decrypted RFC 5322 message for display. `opened` is what
/// [`pgpmail::open`] made of it (the default for mail without OpenPGP).
pub fn parse(raw: Vec<u8>, received_at: i64, opened: Opened) -> Parsed {
    let mut sum = mime::summarize(&raw, received_at);
    // The subject inside the encryption is the one the sender wrote.
    if let Some(s) = pgpmail::protected_subject(&raw, &opened) {
        sum.subject = s;
    }
    let parser = MessageParser::new();
    let outer = parser.parse(&raw);
    let inner_raw = opened.inner;
    let body_src: &[u8] = inner_raw.as_deref().unwrap_or(&raw);
    let body_msg = parser.parse(body_src);

    let mut html = None;
    let text;
    let mut attachments = Vec::new();
    let mut reply_to = None;
    if let Some(m) = &outer {
        reply_to = m
            .reply_to()
            .and_then(|l| l.first())
            .and_then(|mb| mb.address().map(str::to_string));
    }
    if let Some(m) = &body_msg {
        let has_html = m
            .parts()
            .any(|p| matches!(p.kind(), PartKind::Html) && p.in_html_body());
        if has_html && let Some(h) = m.body_html(0) {
            let mut h = h.into_owned();
            // Inline images referenced as cid:...
            for p in m.parts() {
                if let (Some(cid), false) = (p.content_id(), p.is_text()) {
                    let cid = cid.trim_matches(['<', '>']);
                    let needle = format!("cid:{cid}");
                    if h.contains(&needle) {
                        let ct = p
                            .content_type()
                            .map(|c| {
                                format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream"))
                            })
                            .unwrap_or_else(|| "application/octet-stream".into());
                        if ct.starts_with("image/") {
                            let data =
                                base64::engine::general_purpose::STANDARD.encode(p.decoded());
                            h = h.replace(&needle, &format!("data:{ct};base64,{data}"));
                        }
                    }
                }
            }
            html = Some(h);
        }
        text = m.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
        for a in m.attachments() {
            let ctype = a
                .content_type()
                .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
                .unwrap_or_else(|| "application/octet-stream".into());
            let name = a.attachment_name().map(str::to_string).unwrap_or_else(|| {
                if ctype == "message/rfc822" {
                    "message.eml".into()
                } else if ctype == "text/calendar" {
                    "invite.ics".into()
                } else {
                    "attachment".into()
                }
            });
            let data = if a.is_message() {
                a.raw_body().to_vec()
            } else {
                a.decoded().into_owned()
            };
            // Invitations are often there twice, for different programs.
            let same = |a: &Attachment| a.name == name && *a.data == data;
            if name.ends_with(".ics") && attachments.iter().any(same) {
                continue;
            }
            attachments.push(Attachment {
                name,
                ctype,
                data: Arc::new(data),
            });
        }
    } else {
        text = String::from_utf8_lossy(body_src).into_owned();
    }

    Parsed {
        subject: sum.subject,
        from: sum.from,
        reply_to,
        to: sum.to,
        cc: sum.cc,
        date: sum.date,
        message_id: sum.message_id,
        html,
        text,
        attachments,
        pgp_mime: opened.encrypted,
        verdict: opened.verdict,
        inner_raw: inner_raw.map(Arc::new),
        raw: Arc::new(raw),
    }
}

/// The header fields of a message in order, as (name, value) with folded
/// lines joined. Values are shown as sent (encoded words are not decoded).
pub fn header_fields(raw: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break; // end of the header section
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = out.last_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

/// One check in an `Authentication-Results` header (RFC 8601).
#[derive(Clone, Debug, PartialEq)]
pub struct AuthCheck {
    /// The server that did the check.
    pub server: String,
    /// spf, dkim, dmarc, arc, ...
    pub method: String,
    /// pass, fail, softfail, neutral, none, temperror, permerror, ...
    pub result: String,
    /// The rest: reason and properties such as `header.d=example.com`.
    pub detail: String,
}

impl AuthCheck {
    pub fn passed(&self) -> bool {
        self.result.eq_ignore_ascii_case("pass")
    }
    pub fn failed(&self) -> bool {
        matches!(
            self.result.to_ascii_lowercase().as_str(),
            "fail" | "softfail" | "permerror"
        )
    }
}

/// Remove RFC 5322 comments `( ... )`, which may nest.
fn strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' if depth == 0 => {
                quoted = !quoted;
                out.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Every check in the message's `Authentication-Results` headers.
pub fn auth_checks(raw: &[u8]) -> Vec<AuthCheck> {
    let mut out = Vec::new();
    for (name, value) in header_fields(raw) {
        if !name.eq_ignore_ascii_case("Authentication-Results") {
            continue;
        }
        let value = strip_comments(&value);
        let mut parts = value.split(';').map(str::trim);
        let server = parts
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        for part in parts {
            let Some((method, rest)) = part.split_once('=') else {
                continue; // "none"
            };
            let rest = rest.trim();
            let (result, detail) = match rest.split_once(char::is_whitespace) {
                Some((r, d)) => (r, d.trim()),
                None => (rest, ""),
            };
            out.push(AuthCheck {
                server: server.clone(),
                method: method.trim().to_ascii_lowercase(),
                result: result.to_ascii_lowercase(),
                detail: detail.split_whitespace().collect::<Vec<_>>().join(" "),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_crypto::PrivateKey;

    const HTML: &[u8] = b"From: News <news@sender.test>\r\nTo: a@x.test\r\nReply-To: replies@sender.test\r\nSubject: Weekly\r\nMessage-ID: <n1@sender.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\nContent-Type: multipart/related; boundary=\"r\"\r\n\r\n--r\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>Hi</h1><img src=\"cid:logo@x\">\r\n--r\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--r--\r\n--m\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQ=\r\n--m--\r\n";

    #[test]
    fn html_with_inline_image_and_attachment() {
        let p = parse(HTML.to_vec(), 7, Opened::default());
        assert_eq!(p.subject, "Weekly");
        assert_eq!(p.reply_to.as_deref(), Some("replies@sender.test"));
        assert_eq!(p.message_id.as_deref(), Some("n1@sender.test"));
        let html = p.html.expect("html body");
        assert!(html.contains("<h1>Hi</h1>"));
        assert!(
            html.contains("src=\"data:image/png;base64,iVBORw0KGgo=\""),
            "{html}"
        );
        let pdf = p
            .attachments
            .iter()
            .find(|a| a.name == "r.pdf")
            .expect("pdf");
        assert_eq!(pdf.ctype, "application/pdf");
        assert_eq!(pdf.data.as_slice(), b"%PDF-1.4");
        assert!(!p.pgp_mime);
    }

    #[test]
    fn headers_are_unfolded_in_order() {
        let raw = b"Received: from a\r\n\tby b; Mon, 1 Jan 2024\r\nSubject: Hi\r\nX-Empty:\r\n\r\nBody: not a header\r\n";
        let h = header_fields(raw);
        assert_eq!(
            h,
            vec![
                ("Received".into(), "from a by b; Mon, 1 Jan 2024".into()),
                ("Subject".into(), "Hi".into()),
                ("X-Empty".into(), String::new()),
            ]
        );
    }

    #[test]
    fn authentication_results() {
        let raw = b"Authentication-Results: mx.onyx.test;\r\n dkim=pass (2048-bit key) header.d=ex.com header.s=s1;\r\n spf=softfail (sender IP is 1.2.3.4) smtp.mailfrom=ex.com;\r\n dmarc=fail header.from=ex.com\r\nAuthentication-Results: other.test; none\r\nSubject: x\r\n\r\n";
        let c = auth_checks(raw);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!(c[0].server, "mx.onyx.test");
        assert_eq!(c[0].method, "dkim");
        assert!(c[0].passed());
        assert_eq!(c[0].detail, "header.d=ex.com header.s=s1");
        assert_eq!(c[1].method, "spf");
        assert!(c[1].failed());
        assert_eq!(c[1].detail, "smtp.mailfrom=ex.com");
        assert_eq!(c[2].method, "dmarc");
        assert_eq!(c[2].result, "fail");
    }

    #[test]
    fn plain_text() {
        let raw = b"From: a@x\r\nTo: b@y\r\nSubject: S\r\n\r\nline one\r\nline two\r\n".to_vec();
        let p = parse(raw, 7, Opened::default());
        assert!(p.html.is_none());
        assert!(p.text.contains("line one\nline two") || p.text.contains("line one\r\nline two"));
        assert!(p.attachments.is_empty());
    }

    #[test]
    fn pgp_mime_is_decrypted() {
        let key = PrivateKey::generate("a@x.test").unwrap();
        let inner = b"From: s@ext.test\r\nTo: a@x.test\r\nSubject: Secret\r\nContent-Type: text/plain\r\n\r\nthe secret body\r\n";
        let bob = PrivateKey::generate("s@ext.test").unwrap();
        let wrapped =
            onyx_client::pgpmime::encrypt(inner, &[&key.public_key()], &[], Some(&bob)).unwrap();
        // Somebody on the way changed the visible subject.
        let wrapped = String::from_utf8(wrapped)
            .unwrap()
            .replacen("Subject: Secret", "Subject: Changed", 1)
            .into_bytes();
        let o = pgpmail::open(&wrapped, Some(&key), &[bob.public_key()]);
        let p = parse(wrapped.clone(), 7, o);
        assert!(p.pgp_mime);
        assert_eq!(p.verdict, Verdict::Valid(bob.fingerprint()));
        assert_eq!(p.subject, "Secret");
        assert!(p.text.contains("the secret body"), "{}", p.text);
        assert!(
            p.attachments.is_empty(),
            "{:?}",
            p.attachments.iter().map(|a| &a.name).collect::<Vec<_>>()
        );

        // Without the key the encrypted parts stay opaque.
        let p = parse(wrapped, 7, Opened::default());
        assert!(!p.pgp_mime);
    }
}
