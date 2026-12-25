//! PGP/MIME (RFC 3156) for external recipients whose keys are known.

use onyx_crypto::{PrivateKey, PublicKey, message, mime};

/// Headers that belong to the content rather than the outer message.
fn is_content_header(name: &str) -> bool {
    name.starts_with("content-") || name == "mime-version"
}

/// Headers repeated inside the encryption, where nobody on the way can
/// change them unnoticed ("protected headers").
fn is_protected(name: &str) -> bool {
    matches!(
        name,
        "from" | "to" | "cc" | "reply-to" | "subject" | "date" | "message-id"
    )
}

/// The message's own content as a MIME entity (without routing headers).
fn content(raw: &[u8]) -> (Vec<u8>, &[u8]) {
    let mut head = mime::select_headers(raw, |k| k.starts_with("content-"));
    if mime::header(raw, "content-type").is_none() {
        head.splice(0..0, *b"Content-Type: text/plain; charset=utf-8\r\n");
    }
    (head, &raw[mime::find_header_end(raw)..])
}

fn boundary() -> String {
    format!("onyx-{:032x}", rand::random::<u128>())
}

/// Encrypt `raw` and return a `multipart/encrypted` message whose routing
/// headers (From, To, Subject, ...) remain visible. Signed when `signer` is
/// given. Nobody can tell from the result who the `hidden` keys belong to.
pub fn encrypt(
    raw: &[u8],
    to: &[&PublicKey],
    hidden: &[&PublicKey],
    signer: Option<&PrivateKey>,
) -> onyx_crypto::Result<Vec<u8>> {
    let (head, body) = content(raw);
    // Mark the headers inside as the authoritative ones.
    let mut inner = mime::select_headers(&head, |k| k == "content-type")
        .trim_ascii_end()
        .to_vec();
    if inner.ends_with(b";") {
        inner.pop();
    }
    inner.extend_from_slice(b";\r\n protected-headers=\"v1\"\r\n");
    inner.extend_from_slice(&mime::select_headers(raw, is_protected));
    inner.extend_from_slice(&mime::select_headers(&head, |k| k != "content-type"));
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(body);

    let armored = message::encrypt_signed_armored(to, hidden, signer, &inner)?;
    let boundary = boundary();
    let mut out = mime::select_headers(raw, |k| !is_content_header(k));
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(format!("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n").as_bytes());
    out.extend_from_slice(b"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n");
    out.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n").as_bytes());
    out.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n").as_bytes());
    out.extend_from_slice(mime::to_crlf(armored.as_bytes()).as_slice());
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(out)
}

/// `raw` with `key` attached as `application/pgp-keys`.
pub fn attach_key(raw: &[u8], key: &PublicKey) -> onyx_crypto::Result<Vec<u8>> {
    let (head, body) = content(raw);
    let boundary = boundary();
    let fp = key.fingerprint();
    let name = format!("OpenPGP_0x{}.asc", &fp[fp.len().saturating_sub(16)..]);
    let mut out = mime::select_headers(raw, |k| !is_content_header(k));
    out.extend_from_slice(
        format!("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n").as_bytes(),
    );
    out.extend_from_slice(&head);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: application/pgp-keys; name=\"{name}\"\r\nContent-Description: OpenPGP public key\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n").as_bytes());
    out.extend_from_slice(&mime::to_crlf(key.to_armored()?.as_bytes()));
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_crypto::message::Verdict;
    use onyx_crypto::pgpmail;

    const RAW: &[u8] = b"From: a@b.c\r\nTo: x@y.z\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 7bit\r\n\r\nsecret body\r\n";

    #[test]
    fn roundtrip() {
        let k = PrivateKey::generate("x@y.z").unwrap();
        let me = PrivateKey::generate("a@b.c").unwrap();
        let out = encrypt(RAW, &[&k.public_key()], &[], Some(&me)).unwrap();
        let s = String::from_utf8(out.clone()).unwrap();
        assert!(s.contains("Subject: hi") && !s.contains("secret body"));
        assert_eq!(s.matches("MIME-Version").count(), 1);
        let o = pgpmail::open(&out, Some(&k), &[me.public_key()]);
        assert_eq!(o.verdict, Verdict::Valid(me.fingerprint()));
        assert_eq!(pgpmail::protected_subject(&out, &o).as_deref(), Some("hi"));
        let inner = String::from_utf8(o.inner.unwrap()).unwrap();
        assert!(inner.starts_with("Content-Type: text/plain;\r\n protected-headers=\"v1\"\r\n"));
        assert!(inner.ends_with("Content-Transfer-Encoding: 7bit\r\n\r\nsecret body\r\n"));
        // The sender's own key is not among the recipients.
        assert!(pgpmail::open(&out, Some(&me), &[]).inner.is_none());
    }

    #[test]
    fn attached_key_is_found() {
        let k = PrivateKey::generate("a@b.c").unwrap();
        for raw in [RAW, b"From: a@b.c\r\n\r\nno headers".as_slice()] {
            let out = attach_key(raw, &k.public_key()).unwrap();
            let o = pgpmail::open(&out, None, &[]);
            let found = pgpmail::attached_key(&out, &o).unwrap();
            assert_eq!(found.fingerprint(), k.fingerprint());
        }
    }
}
