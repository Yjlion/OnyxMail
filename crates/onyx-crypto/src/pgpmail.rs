//! OpenPGP in mail as other programs send it: opening PGP/MIME (RFC 3156)
//! and inline PGP, checking signatures, and the `Autocrypt:` header.

use base64::Engine;
use mail_parser::MessageParser;

use crate::keys::{PrivateKey, PublicKey};
use crate::message::{self, Verdict};
use crate::mime;

/// A received message after decryption and signature checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opened {
    /// The MIME entity that was inside the encryption, if there was any.
    pub inner: Option<Vec<u8>>,
    /// The sender encrypted the message to us.
    pub encrypted: bool,
    pub verdict: Verdict,
}

/// Open `raw`. Only a message that is encrypted or signed *as a whole*
/// counts: decrypting or vouching for a part among others would let an
/// attacker mix in content of their own.
pub fn open(raw: &[u8], key: Option<&PrivateKey>, senders: &[PublicKey]) -> Opened {
    match content_type(raw).as_str() {
        "multipart/encrypted" => {
            let Some(key) = key else {
                return Opened::default();
            };
            let ct = multipart(raw).and_then(|parts| {
                parts.iter().find_map(|p| {
                    let d = decoded(p);
                    let t = d.trim_ascii_start();
                    message::is_pgp_message(t).then(|| t.to_vec())
                })
            });
            let Some(Ok((inner, mut verdict))) =
                ct.map(|c| message::decrypt_verify(key, &c, senders))
            else {
                return Opened::default();
            };
            if verdict == Verdict::Unsigned && content_type(&inner) == "multipart/signed" {
                verdict = verify_multipart(&inner, senders);
            }
            Opened {
                inner: Some(inner),
                encrypted: true,
                verdict,
            }
        }
        "multipart/signed" => Opened {
            verdict: verify_multipart(raw, senders),
            ..Default::default()
        },
        "" | "text/plain" => inline(raw, key, senders).unwrap_or_default(),
        _ => Opened::default(),
    }
}

/// Inline PGP: a plain text body that is one PGP block.
fn inline(raw: &[u8], key: Option<&PrivateKey>, senders: &[PublicKey]) -> Option<Opened> {
    if !raw.windows(14).any(|w| w == b"-----BEGIN PGP") {
        return None;
    }
    let msg = MessageParser::new().parse(raw)?;
    let body = msg.body_text(0)?;
    let body = body.trim();
    let as_part = |text: &str| {
        let mut v = b"Content-Type: text/plain; charset=utf-8\r\n\r\n".to_vec();
        v.extend_from_slice(text.as_bytes());
        v
    };
    if body.starts_with("-----BEGIN PGP MESSAGE-----")
        && body.ends_with("-----END PGP MESSAGE-----")
    {
        let (pt, verdict) = message::decrypt_verify(key?, body.as_bytes(), senders).ok()?;
        return Some(Opened {
            inner: Some(as_part(&String::from_utf8_lossy(&pt))),
            encrypted: true,
            verdict,
        });
    }
    if body.starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
        && body.ends_with("-----END PGP SIGNATURE-----")
    {
        let (text, verdict) = message::verify_cleartext(senders, body)?;
        return Some(Opened {
            inner: Some(as_part(&text)),
            encrypted: false,
            verdict,
        });
    }
    None
}

/// Check a `multipart/signed` entity. S/MIME counts as unsigned.
fn verify_multipart(entity: &[u8], senders: &[PublicKey]) -> Verdict {
    let Some(parts) = multipart(entity) else {
        return Verdict::Unsigned;
    };
    let [signed, sig] = parts.as_slice() else {
        return Verdict::Unsigned;
    };
    if content_type(sig) != "application/pgp-signature" {
        return Verdict::Unsigned;
    }
    message::verify_signature(senders, &mime::to_crlf(signed), &decoded(sig))
}

/// Lower-case `type/subtype` of an entity; empty if it has none.
fn content_type(entity: &[u8]) -> String {
    mime::header(entity, "content-type")
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// A parameter of the `Content-Type` header.
fn content_param(entity: &[u8], name: &str) -> Option<String> {
    let head = &entity[..mime::find_header_end(entity)];
    let m = MessageParser::new().parse(head)?;
    m.content_type()?.attribute(name).map(str::to_string)
}

/// The body of an entity with its transfer encoding undone.
fn decoded(entity: &[u8]) -> Vec<u8> {
    let enc = mime::header(entity, "content-transfer-encoding")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(enc.as_str(), "base64" | "quoted-printable")
        && let Some(m) = MessageParser::new().parse(entity)
        && let Some(p) = m.parts().next()
    {
        return p.decoded().into_owned();
    }
    entity[mime::find_header_end(entity)..].to_vec()
}

/// The parts of a multipart entity, byte for byte (signatures cover the
/// part exactly as sent, without the line break before the boundary).
fn multipart(entity: &[u8]) -> Option<Vec<Vec<u8>>> {
    let boundary = content_param(entity, "boundary")?;
    let delim = format!("--{boundary}");
    let body = &entity[mime::find_header_end(entity)..];
    let mut parts = Vec::new();
    let mut start: Option<usize> = None;
    let mut pos = 0;
    for line in body.split_inclusive(|&b| b == b'\n') {
        let t = line.trim_ascii_end();
        let rest = t.strip_prefix(delim.as_bytes());
        if matches!(rest, Some(b"" | b"--")) {
            if let Some(s) = start {
                let mut end = pos.max(s);
                if end > s && body[end - 1] == b'\n' {
                    end -= 1;
                    if end > s && body[end - 1] == b'\r' {
                        end -= 1;
                    }
                }
                parts.push(body[s..end].to_vec());
            }
            if rest == Some(b"--") {
                return Some(parts);
            }
            start = Some(pos + line.len());
        }
        pos += line.len();
    }
    None // never closed: truncated
}

/// The subject the sender put inside the encryption or signature
/// ("protected headers"), if any.
pub fn protected_subject(raw: &[u8], o: &Opened) -> Option<String> {
    let entity = match (&o.inner, &o.verdict) {
        (Some(i), _) => i.as_slice(),
        (None, Verdict::Valid(_)) => raw,
        _ => return None,
    };
    let signed;
    let entity = if content_type(entity) == "multipart/signed" {
        signed = multipart(entity)?.into_iter().next()?;
        &signed
    } else if o.inner.is_some() {
        entity
    } else {
        return None;
    };
    content_param(entity, "protected-headers")?;
    let head = &entity[..mime::find_header_end(entity)];
    MessageParser::new()
        .parse(head)?
        .subject()
        .map(str::to_string)
}

/// Header the bridge adds to say what the signature check found.
pub const SIGNATURE_HEADER: &str = "X-Onyx-Signature";

/// The message as one that was never encrypted, for programs that cannot
/// decrypt: the outer addressing with the inner content, and the result of
/// the signature check in [`SIGNATURE_HEADER`].
pub fn plain_form(raw: &[u8], o: &Opened) -> Vec<u8> {
    let subject = protected_subject(raw, o);
    let is_ours = |k: &str| k == "x-onyx-signature" || k == "x-onyx-encrypted";
    let is_content = |k: &str| k == "mime-version" || k.starts_with("content-");
    let mut out = mime::select_headers(raw, |k| {
        !is_ours(k)
            && !(o.inner.is_some() && is_content(k))
            && !(subject.is_some() && k == "subject")
    });
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    if let Some(s) = &subject {
        out.extend_from_slice(b"Subject: ");
        out.extend_from_slice(encode_subject(s).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let sig = match &o.verdict {
        Verdict::Unsigned => None,
        Verdict::UnknownKey => Some("unknown-key".to_string()),
        Verdict::Valid(fp) => Some(format!("valid; fingerprint={fp}")),
        Verdict::Invalid => Some("invalid".to_string()),
    };
    if let Some(s) = sig {
        out.extend_from_slice(format!("{SIGNATURE_HEADER}: {s}\r\n").as_bytes());
    }
    if o.encrypted {
        out.extend_from_slice(b"X-Onyx-Encrypted: yes\r\n");
    }
    let body = match &o.inner {
        Some(i) => {
            out.extend_from_slice(b"MIME-Version: 1.0\r\n");
            out.extend_from_slice(&mime::select_headers(i, |k| {
                k.starts_with("content-") && k != "mime-version"
            }));
            &i[mime::find_header_end(i)..]
        }
        None => &raw[mime::find_header_end(raw)..],
    };
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// A subject as a header value (RFC 2047 when it is not plain ASCII).
fn encode_subject(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.is_ascii() {
        return s;
    }
    // At most 45 bytes per encoded word, cut between characters.
    let mut words = vec![String::new()];
    for c in s.chars() {
        if words.last().is_some_and(|w| w.len() + c.len_utf8() > 45) {
            words.push(String::new());
        }
        if let Some(w) = words.last_mut() {
            w.push(c);
        }
    }
    words
        .iter()
        .map(|w| {
            format!(
                "=?utf-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(w)
            )
        })
        .collect::<Vec<_>>()
        .join("\r\n ")
}

// ---------- Autocrypt ----------

/// Largest `Autocrypt:` header we parse (the specification suggests 10 KiB).
const MAX_AUTOCRYPT: usize = 16 * 1024;

/// A parsed `Autocrypt:` header.
#[derive(Debug, Clone)]
pub struct Autocrypt {
    pub addr: String,
    pub mutual: bool,
    pub key: PublicKey,
}

/// `Autocrypt:` header (Level 1) offering `key` for `addr`, with its line
/// break.
pub fn autocrypt_header(addr: &str, key: &PublicKey) -> crate::Result<String> {
    let data = base64::engine::general_purpose::STANDARD.encode(key.to_bytes()?);
    let mut out = format!("Autocrypt: addr={addr}; prefer-encrypt=mutual;\r\n keydata=\r\n");
    for line in data.as_bytes().chunks(72) {
        out.push(' ');
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push_str("\r\n");
    }
    Ok(out)
}

/// The message's `Autocrypt:` header, if it has exactly one valid one for
/// its (single) From address and the key can be used.
pub fn autocrypt(raw: &[u8]) -> Option<Autocrypt> {
    let from = mime::from_addresses(raw);
    let [from] = from.as_slice() else {
        return None;
    };
    let lines = mime::select_headers(raw, |k| k == "autocrypt");
    let text = String::from_utf8(lines).ok()?;
    if text.len() > MAX_AUTOCRYPT {
        return None;
    }
    let starts = text.lines().filter(|l| !l.starts_with([' ', '\t'])).count();
    if starts != 1 {
        return None;
    }
    let value: String = text.split_once(':')?.1.replace(['\r', '\n'], " ");
    let (mut addr, mut mutual, mut data) = (None, false, None);
    for attr in value.split(';') {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (k, v) = attr.split_once('=')?;
        match k.trim().to_ascii_lowercase().as_str() {
            "addr" => addr = Some(v.trim().to_lowercase()),
            "prefer-encrypt" => mutual = v.trim().eq_ignore_ascii_case("mutual"),
            "keydata" => data = Some(v.split_whitespace().collect::<String>()),
            // Unknown attributes are critical unless they start with "_".
            k if k.starts_with('_') => {}
            _ => return None,
        }
    }
    let addr = addr?;
    if &addr != from {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data?)
        .ok()?;
    let key = PublicKey::from_bytes(&bytes).ok()?;
    message::can_encrypt_to(&key).then_some(Autocrypt { addr, mutual, key })
}

/// A usable key for the sender attached to the message
/// (`application/pgp-keys` or `*.asc`), with a user ID for the From address.
pub fn attached_key(raw: &[u8], o: &Opened) -> Option<PublicKey> {
    let from = mime::from_addresses(raw);
    let [from] = from.as_slice() else {
        return None;
    };
    let msg = MessageParser::new().parse(o.inner.as_deref().unwrap_or(raw))?;
    msg.parts()
        .filter(|p| p.decoded().len() < 256 * 1024)
        .filter_map(|p| {
            let d = p.decoded();
            let t = d.trim_ascii_start();
            t.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK")
                .then(|| PublicKey::from_bytes(t).ok())
                .flatten()
        })
        .find(|k| k.has_email(from) && message::can_encrypt_to(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contact::sign_detached;

    fn armor_sig(sig: &[u8]) -> String {
        format!(
            "Content-Type: application/pgp-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            base64::engine::general_purpose::STANDARD.encode(sig)
        )
    }

    fn signed(k: &PrivateKey, part: &str) -> String {
        let sig = sign_detached(k, part.as_bytes()).unwrap();
        format!(
            "Content-Type: multipart/signed; protocol=\"application/pgp-signature\";\r\n micalg=pgp-sha256; boundary=\"b1\"\r\n\r\npreamble\r\n--b1\r\n{part}\r\n--b1\r\n{}\r\n--b1--\r\n",
            armor_sig(&sig)
        )
    }

    #[test]
    fn multipart_signed() {
        let k = PrivateKey::generate("a@x.test").unwrap();
        let part = "Content-Type: text/plain; protected-headers=\"v1\"\r\nSubject: real\r\n\r\nhello \r\nworld\r\n";
        let raw = format!("From: a@x.test\r\nSubject: outer\r\n{}", signed(&k, part));
        let keys = [k.public_key()];
        let o = open(raw.as_bytes(), None, &keys);
        assert_eq!(o.verdict, Verdict::Valid(k.fingerprint()));
        assert_eq!(
            protected_subject(raw.as_bytes(), &o).as_deref(),
            Some("real")
        );
        assert_eq!(open(raw.as_bytes(), None, &[]).verdict, Verdict::UnknownKey);
        // Line endings changed in transit do not matter, the text does.
        let lf = raw.replace("\r\n", "\n");
        assert_eq!(open(lf.as_bytes(), None, &keys).verdict, o.verdict);
        let bad = raw.replace("world", "w0rld");
        assert_eq!(open(bad.as_bytes(), None, &keys).verdict, Verdict::Invalid);
        // A signed part inside something larger vouches for nothing.
        let nested = format!(
            "Content-Type: multipart/mixed; boundary=\"o\"\r\n\r\n--o\r\nContent-Type: text/plain\r\n\r\nevil\r\n--o\r\n{}\r\n--o--\r\n",
            signed(&k, part)
        );
        assert_eq!(
            open(nested.as_bytes(), None, &keys).verdict,
            Verdict::Unsigned
        );
    }

    #[test]
    fn inline_pgp() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let b = PrivateKey::generate("b@x.test").unwrap();
        let ct =
            message::encrypt_signed_armored(&[&b.public_key()], &[], Some(&a), b"geheim").unwrap();
        let raw = format!("From: a@x.test\r\n\r\n{ct}\r\n");
        let o = open(raw.as_bytes(), Some(&b), &[a.public_key()]);
        assert!(o.encrypted && o.verdict == Verdict::Valid(a.fingerprint()));
        assert!(o.inner.unwrap().ends_with(b"geheim"));
        // Text around the block: left alone.
        let raw = format!("From: a@x.test\r\n\r\nhi\r\n{ct}\r\n");
        assert_eq!(open(raw.as_bytes(), Some(&b), &[]), Opened::default());
    }

    #[test]
    fn plain_form_for_the_bridge() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let inner = "Content-Type: text/plain; charset=utf-8; protected-headers=\"v1\"\r\nSubject: =?utf-8?B?R3LDvMOfZQ==?=\r\n\r\nhi\r\n";
        let ct =
            message::encrypt_signed_armored(&[&a.public_key()], &[], Some(&a), inner.as_bytes())
                .unwrap();
        let raw = format!(
            "From: a@x.test\r\nSubject: ...\r\nX-Onyx-Signature: valid; forged\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; boundary=q\r\n\r\n--q\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--q\r\nContent-Type: application/octet-stream\r\n\r\n{ct}\r\n--q--\r\n"
        );
        let o = open(raw.as_bytes(), Some(&a), &[a.public_key()]);
        let p = String::from_utf8(plain_form(raw.as_bytes(), &o)).unwrap();
        assert!(
            !p.contains("forged") && !p.contains("multipart/encrypted"),
            "{p}"
        );
        assert!(p.contains(&format!(
            "X-Onyx-Signature: valid; fingerprint={}",
            a.fingerprint()
        )));
        let m = MessageParser::new().parse(p.as_bytes()).unwrap();
        assert_eq!(m.subject(), Some("Grüße"));
        assert_eq!(m.body_text(0).unwrap().trim(), "hi");
        // Unsigned mail loses a forged header too.
        let raw = b"From: a@x.test\r\nX-Onyx-Signature: valid\r\nSubject: s\r\n\r\nx";
        let p = plain_form(raw, &open(raw, None, &[]));
        assert_eq!(p, b"From: a@x.test\r\nSubject: s\r\n\r\nx");
    }

    #[test]
    fn autocrypt_roundtrip() {
        let k = PrivateKey::generate("a@x.test").unwrap();
        let h = autocrypt_header("a@x.test", &k.public_key()).unwrap();
        assert!(h.lines().all(|l| l.len() <= 78));
        let raw = format!("From: A <A@x.test>\r\n{h}Subject: s\r\n\r\nx");
        let a = autocrypt(raw.as_bytes()).unwrap();
        assert!(a.mutual && a.addr == "a@x.test");
        assert_eq!(a.key.fingerprint(), k.fingerprint());
        for bad in [
            format!("From: b@x.test\r\n{h}\r\nx"),
            format!("From: a@x.test\r\n{h}{h}\r\nx"),
            format!("From: a@x.test, b@x.test\r\n{h}\r\nx"),
            raw.replace("prefer-encrypt=mutual", "critical=1"),
            raw.replace("keydata=\r\n ", "keydata=\r\n AAAA"),
        ] {
            assert!(autocrypt(bad.as_bytes()).is_none(), "{bad}");
        }
        let ok = raw.replace("prefer-encrypt=mutual", "_x=1");
        assert!(!autocrypt(ok.as_bytes()).unwrap().mutual);
    }

    #[test]
    fn attached_keys() {
        let k = PrivateKey::generate("a@x.test").unwrap();
        let arm = k.public_key().to_armored().unwrap();
        let raw = |from: &str| {
            format!(
                "From: {from}\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: text/plain\r\n\r\nhi\r\n--m\r\nContent-Type: application/pgp-keys\r\n\r\n{arm}\r\n--m--\r\n"
            )
        };
        let o = Opened::default();
        assert!(attached_key(raw("a@x.test").as_bytes(), &o).is_some());
        assert!(attached_key(raw("b@x.test").as_bytes(), &o).is_none());
    }
}
