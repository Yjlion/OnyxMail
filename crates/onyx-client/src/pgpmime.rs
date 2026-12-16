//! PGP/MIME (RFC 3156) encryption for external recipients with published keys.

use onyx_crypto::{PublicKey, message, mime};

/// Headers that stay on the outer (unencrypted) message.
fn is_content_header(name: &[u8]) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(b"content-") || n == b"mime-version"
}

/// Encrypt `raw` to `keys`, returning a `multipart/encrypted` message whose
/// routing headers (From, To, Subject, ...) remain visible.
pub fn encrypt(raw: &[u8], keys: &[&PublicKey]) -> onyx_crypto::Result<Vec<u8>> {
    let split = mime::find_header_end(raw);
    let (head, body) = raw.split_at(split);

    // Group header lines into fields (handling folded continuation lines).
    let mut fields: Vec<Vec<u8>> = Vec::new();
    for line in head.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(last) = fields.last_mut() {
                last.extend_from_slice(line);
                continue;
            }
        }
        fields.push(line.to_vec());
    }
    let mut outer = Vec::new();
    let mut inner = Vec::new();
    for f in fields {
        let name = f.split(|&b| b == b':').next().unwrap_or(&[]);
        if is_content_header(name) {
            if !name.eq_ignore_ascii_case(b"mime-version") {
                inner.extend_from_slice(&f);
            }
        } else {
            outer.extend_from_slice(&f);
        }
    }
    if inner.is_empty() {
        inner.extend_from_slice(b"Content-Type: text/plain; charset=utf-8\r\n");
    }
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(body);

    let armored = message::encrypt_armored(keys, &inner)?;
    let boundary = format!("onyx-{:016x}", rand::random::<u64>());
    let mut out = outer;
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(format!("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n").as_bytes());
    out.extend_from_slice(b"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n");
    out.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n").as_bytes());
    out.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n").as_bytes());
    out.extend_from_slice(mime::to_crlf(armored.as_bytes()).as_slice());
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_crypto::PrivateKey;

    #[test]
    fn roundtrip() {
        let k = PrivateKey::generate("x@y.z").unwrap();
        let raw = b"From: a@b.c\r\nTo: x@y.z\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nsecret body\r\n";
        let out = encrypt(raw, &[&k.public_key()]).unwrap();
        let s = String::from_utf8(out.clone()).unwrap();
        assert!(s.contains("Subject: hi") && !s.contains("secret body"));
        assert!(s.contains("multipart/encrypted"));
        let start = s.find("-----BEGIN PGP MESSAGE").unwrap();
        let end = s.find("-----END PGP MESSAGE-----").unwrap() + 25;
        let inner = message::decrypt(&k, s[start..end].as_bytes()).unwrap();
        assert_eq!(inner, b"Content-Type: text/plain\r\n\r\nsecret body\r\n");
    }
}
