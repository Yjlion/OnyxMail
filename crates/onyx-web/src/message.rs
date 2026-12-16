//! Turning a decrypted message into something the reader can display.

use std::sync::Arc;

use base64::Engine;
use mail_parser::{MessageParser, PartKind};
use onyx_crypto::mime;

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
    /// The sender encrypted this message to us with PGP/MIME.
    pub pgp_mime: bool,
    pub raw: Arc<Vec<u8>>,
}

/// Parse a decrypted RFC 5322 message for display. `decrypt` opens an
/// OpenPGP message with the user's key (for PGP/MIME mail).
pub fn parse(raw: Vec<u8>, received_at: i64, decrypt: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Parsed {
    let sum = mime::summarize(&raw, received_at);
    let parser = MessageParser::new();
    let outer = parser.parse(&raw);

    // PGP/MIME (RFC 3156): decrypt the inner message with our key.
    let mut inner_raw: Option<Vec<u8>> = None;
    if let Some(m) = &outer {
        let is_encrypted = m.content_type().is_some_and(|ct| {
            ct.ctype().eq_ignore_ascii_case("multipart")
                && ct
                    .subtype()
                    .is_some_and(|s| s.eq_ignore_ascii_case("encrypted"))
        });
        if is_encrypted {
            for p in m.parts() {
                let body = p.decoded();
                let trimmed = body.trim_ascii_start();
                if trimmed.starts_with(b"-----BEGIN PGP MESSAGE")
                    && let Some(pt) = decrypt(trimmed)
                {
                    inner_raw = Some(pt);
                    break;
                }
            }
        }
    }
    let pgp_mime = inner_raw.is_some();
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
                } else {
                    "attachment".into()
                }
            });
            let data = if a.is_message() {
                a.raw_body().to_vec()
            } else {
                a.decoded().into_owned()
            };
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
        pgp_mime,
        raw: Arc::new(raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_crypto::PrivateKey;

    const HTML: &[u8] = b"From: News <news@sender.test>\r\nTo: a@x.test\r\nReply-To: replies@sender.test\r\nSubject: Weekly\r\nMessage-ID: <n1@sender.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\nContent-Type: multipart/related; boundary=\"r\"\r\n\r\n--r\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<h1>Hi</h1><img src=\"cid:logo@x\">\r\n--r\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--r--\r\n--m\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQ=\r\n--m--\r\n";

    #[test]
    fn html_with_inline_image_and_attachment() {
        let p = parse(HTML.to_vec(), 7, &|_| None);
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
    fn plain_text() {
        let raw = b"From: a@x\r\nTo: b@y\r\nSubject: S\r\n\r\nline one\r\nline two\r\n".to_vec();
        let p = parse(raw, 7, &|_| None);
        assert!(p.html.is_none());
        assert!(p.text.contains("line one\nline two") || p.text.contains("line one\r\nline two"));
        assert!(p.attachments.is_empty());
    }

    #[test]
    fn pgp_mime_is_decrypted() {
        let key = PrivateKey::generate("a@x.test").unwrap();
        let inner = b"From: s@ext.test\r\nTo: a@x.test\r\nSubject: Secret\r\nContent-Type: text/plain\r\n\r\nthe secret body\r\n";
        let wrapped = onyx_client::pgpmime::encrypt(inner, &[&key.public_key()]).unwrap();
        let decrypt = |ct: &[u8]| onyx_crypto::message::decrypt(&key, ct).ok();
        let p = parse(wrapped, 7, &decrypt);
        assert!(p.pgp_mime);
        assert!(p.text.contains("the secret body"), "{}", p.text);
        assert!(
            p.attachments.is_empty(),
            "{:?}",
            p.attachments.iter().map(|a| &a.name).collect::<Vec<_>>()
        );

        // Without the key the encrypted parts stay opaque.
        let p = parse(
            onyx_client::pgpmime::encrypt(inner, &[&key.public_key()]).unwrap(),
            7,
            &|_| None,
        );
        assert!(!p.pgp_mime);
    }
}
