//! Address-book contacts, stored the way Proton does it ("hybrid" encryption).
//!
//! A contact is two vCard 4.0 cards:
//!
//! 1. **Signed, not encrypted:** `UID`, `FN` and the `EMAIL` addresses. The
//!    server can read these, which is what lets it treat a user's contacts
//!    as trusted senders, and lets other clients (the bridge) find them. The
//!    detached signature by the owner's key shows the server did not change
//!    them.
//! 2. **Encrypted and signed:** everything else (phones, postal address,
//!    organisation, birthday, notes, a sender's OpenPGP key, ...). The card
//!    is signed, then encrypted to the owner's own key; the server never
//!    sees it.

use pgp::composed::{Deserializable, DetachedSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::ser::Serialize as _;
use pgp::types::Password;
use serde::{Deserialize, Serialize};

use crate::keys::{PrivateKey, PublicKey};
use crate::{Error, Result};

/// Sign `data` with the primary key of `key`; returns a binary detached signature.
pub fn sign_detached(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    let sig = DetachedSignature::sign_binary_data(
        rand::thread_rng(),
        &key.0.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        data,
    )?;
    Ok(sig.to_bytes()?)
}

/// Check a detached signature over `data` made by the primary key of `key`.
pub fn verify_detached(key: &PublicKey, data: &[u8], sig: &[u8]) -> Result<()> {
    let sig = DetachedSignature::from_bytes(sig)?;
    sig.verify(&key.0.primary_key, data)?;
    Ok(())
}

/// One contact, as the client edits it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// Stable id inside the vCards, `urn:uuid:...`.
    pub uid: String,
    /// Display name (`FN`).
    pub name: String,
    /// Email addresses, the preferred one first.
    pub emails: Vec<String>,
    // ----- encrypted part -----
    pub phones: Vec<String>,
    pub organization: String,
    pub title: String,
    /// Postal address as free text (lines separated by `\n`).
    pub address: String,
    /// `YYYY-MM-DD` or free text.
    pub birthday: String,
    pub urls: Vec<String>,
    pub note: String,
    /// The contact's OpenPGP public key (ASCII armored), used to encrypt mail
    /// to them in preference to a WKD lookup.
    pub pgp_key: String,
}

/// A contact ready to store: the two cards and their signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedContact {
    pub signed_card: String,
    pub signed_sig: Vec<u8>,
    pub encrypted_card: Vec<u8>,
    pub encrypted_sig: Vec<u8>,
}

/// What opening a stored contact found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub contact: Contact,
    /// Both signatures are valid for the owner's key.
    pub verified: bool,
}

impl Contact {
    /// A new contact with a random UID.
    pub fn new(name: &str, emails: Vec<String>) -> Self {
        Self {
            uid: new_uid(),
            name: name.trim().to_string(),
            emails,
            ..Default::default()
        }
    }

    /// The signed, readable card.
    pub fn signed_vcard(&self) -> String {
        let mut c = Card::new();
        c.prop("UID", &[], &self.uid);
        c.prop("FN", &[], &self.name);
        for (i, e) in self.emails.iter().enumerate() {
            let pref = (i + 1).to_string();
            c.prop("EMAIL", &[("PREF", &pref)], e.trim());
        }
        c.finish()
    }

    /// The card with every other field, to be encrypted.
    pub fn private_vcard(&self) -> String {
        let mut c = Card::new();
        c.prop("UID", &[], &self.uid);
        for p in &self.phones {
            c.prop("TEL", &[], p);
        }
        c.opt("ORG", &self.organization);
        c.opt("TITLE", &self.title);
        if !self.address.trim().is_empty() {
            // ADR: PO box; extended; street; locality; region; code; country.
            // Free text goes in the street field, lines joined by newlines.
            c.raw(
                "ADR",
                &[],
                &format!(";;{};;;;", escape(self.address.trim())),
            );
        }
        c.opt("BDAY", &self.birthday);
        for u in &self.urls {
            c.prop("URL", &[], u);
        }
        c.opt("NOTE", &self.note);
        if !self.pgp_key.trim().is_empty() {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD.encode(self.pgp_key.trim());
            c.raw(
                "KEY",
                &[("MEDIATYPE", "application/pgp-keys")],
                &format!("data:application/pgp-keys;base64,{b64}"),
            );
        }
        c.finish()
    }

    /// Sign both cards with `key` and encrypt the private one to `key`'s own
    /// public key.
    pub fn seal(&self, key: &PrivateKey) -> Result<SealedContact> {
        let signed_card = self.signed_vcard();
        let private = self.private_vcard();
        Ok(SealedContact {
            signed_sig: sign_detached(key, signed_card.as_bytes())?,
            encrypted_sig: sign_detached(key, private.as_bytes())?,
            encrypted_card: crate::message::encrypt(&[&key.public_key()], private.as_bytes())?,
            signed_card,
        })
    }

    /// Open a stored contact: decrypt the private card and check both
    /// signatures. Fails only if the private card cannot be decrypted or
    /// parsed; bad signatures are reported in [`Opened::verified`].
    pub fn open(key: &PrivateKey, sealed: &SealedContact) -> Result<Opened> {
        let pubkey = key.public_key();
        let private = crate::message::decrypt(key, &sealed.encrypted_card)?;
        let verified = verify_detached(&pubkey, sealed.signed_card.as_bytes(), &sealed.signed_sig)
            .is_ok()
            && verify_detached(&pubkey, &private, &sealed.encrypted_sig).is_ok();
        let private = String::from_utf8(private)
            .map_err(|_| Error::Invalid("contact card is not UTF-8".into()))?;
        let mut c = Contact::default();
        c.apply_public(&parse_vcard(&sealed.signed_card));
        c.apply_private(&parse_vcard(&private));
        Ok(Opened {
            contact: c,
            verified,
        })
    }

    fn apply_public(&mut self, props: &[Prop]) {
        let mut emails: Vec<(u32, String)> = Vec::new();
        for p in props {
            match p.name.as_str() {
                "UID" => self.uid = p.value.clone(),
                "FN" => self.name = p.value.clone(),
                "EMAIL" => {
                    let pref = p.param("PREF").and_then(|v| v.parse().ok()).unwrap_or(100);
                    emails.push((pref, p.value.clone()));
                }
                _ => {}
            }
        }
        emails.sort_by_key(|e| e.0);
        self.emails = emails.into_iter().map(|e| e.1).collect();
    }

    fn apply_private(&mut self, props: &[Prop]) {
        for p in props {
            match p.name.as_str() {
                "TEL" => self.phones.push(p.value.clone()),
                "ORG" => self.organization = p.raw_parts.join(" ").trim().to_string(),
                "TITLE" => self.title = p.value.clone(),
                "ADR" => {
                    let parts: Vec<&str> = p.raw_parts.iter().map(String::as_str).collect();
                    self.address = parts
                        .iter()
                        .filter(|s| !s.trim().is_empty())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                "BDAY" => self.birthday = p.value.clone(),
                "URL" => self.urls.push(p.value.clone()),
                "NOTE" => self.note = p.value.clone(),
                "KEY" => {
                    if let Some(k) = decode_key_uri(&p.value) {
                        self.pgp_key = k;
                    }
                }
                _ => {}
            }
        }
    }

    /// Contacts from a `.vcf` file (one or more vCard 3.0/4.0 cards), all
    /// fields in one card. Cards without a name or email are skipped.
    pub fn from_vcf(text: &str) -> Vec<Contact> {
        let mut out = Vec::new();
        for card in split_cards(text) {
            let props = parse_vcard(&card);
            let mut c = Contact::default();
            c.apply_public(&props);
            c.apply_private(&props);
            if c.name.is_empty() {
                // N: family;given;...
                if let Some(n) = props.iter().find(|p| p.name == "N") {
                    let parts = &n.raw_parts;
                    let given = parts.get(1).map(String::as_str).unwrap_or("");
                    let family = parts.first().map(String::as_str).unwrap_or("");
                    c.name = format!("{given} {family}").trim().to_string();
                }
            }
            if c.name.is_empty() {
                c.name = c.emails.first().cloned().unwrap_or_default();
            }
            if c.name.is_empty() && c.emails.is_empty() {
                continue;
            }
            if c.uid.is_empty() {
                c.uid = new_uid();
            }
            out.push(c);
        }
        out
    }

    /// One vCard 4.0 with every field, for export.
    pub fn to_vcf(&self) -> String {
        let public = self.signed_vcard();
        let private = self.private_vcard();
        // Merge: the public card minus END, the private card minus BEGIN/VERSION/UID.
        let mut out = public.trim_end_matches("END:VCARD\r\n").to_string();
        for line in private.split("\r\n") {
            if line.is_empty()
                || line == "BEGIN:VCARD"
                || line == "VERSION:4.0"
                || line.starts_with("UID:")
            {
                continue;
            }
            out.push_str(line);
            out.push_str("\r\n");
        }
        out
    }
}

/// Email addresses in a signed card (what the server indexes), lower-cased.
pub fn card_emails(signed_card: &str) -> Vec<String> {
    parse_vcard(signed_card)
        .into_iter()
        .filter(|p| p.name == "EMAIL")
        .map(|p| p.value.trim().to_lowercase())
        .filter(|e| e.contains('@'))
        .collect()
}

/// The `UID` of a card.
pub fn card_uid(card: &str) -> Option<String> {
    parse_vcard(card)
        .into_iter()
        .find(|p| p.name == "UID")
        .map(|p| p.value)
        .filter(|u| !u.is_empty())
}

fn new_uid() -> String {
    let b: [u8; 16] = rand::random();
    let h = hex::encode(b);
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn decode_key_uri(v: &str) -> Option<String> {
    use base64::Engine;
    let b64 = v.split_once(";base64,").map(|x| x.1)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    String::from_utf8(bytes).ok()
}

// ---------- vCard text ----------

/// vCard value escaping (RFC 6350 §3.4).
fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => {}
            ',' => o.push_str("\\,"),
            ';' => o.push_str("\\;"),
            _ => o.push(c),
        }
    }
    o
}

fn unescape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') | Some('N') => o.push('\n'),
                Some(x) => o.push(x),
                None => {}
            }
        } else {
            o.push(c);
        }
    }
    o
}

/// Split on unescaped `sep`.
fn split_unescaped(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in s.chars() {
        if esc {
            out.last_mut().unwrap().push('\\');
            out.last_mut().unwrap().push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == sep {
            out.push(String::new());
        } else {
            out.last_mut().unwrap().push(c);
        }
    }
    out
}

struct Card(String);

impl Card {
    fn new() -> Self {
        Card("BEGIN:VCARD\r\nVERSION:4.0\r\n".into())
    }
    fn raw(&mut self, name: &str, params: &[(&str, &str)], value: &str) {
        let mut line = name.to_string();
        for (k, v) in params {
            line.push_str(&format!(";{k}={v}"));
        }
        line.push(':');
        line.push_str(value);
        // Fold at 75 octets (on character boundaries).
        let mut folded = String::new();
        let mut len = 0;
        for c in line.chars() {
            let n = c.len_utf8();
            if len + n > 75 {
                folded.push_str("\r\n ");
                len = 1;
            }
            folded.push(c);
            len += n;
        }
        self.0.push_str(&folded);
        self.0.push_str("\r\n");
    }
    fn prop(&mut self, name: &str, params: &[(&str, &str)], value: &str) {
        self.raw(name, params, &escape(value));
    }
    fn opt(&mut self, name: &str, value: &str) {
        if !value.trim().is_empty() {
            self.prop(name, &[], value.trim());
        }
    }
    fn finish(mut self) -> String {
        self.0.push_str("END:VCARD\r\n");
        self.0
    }
}

#[derive(Debug, Clone)]
struct Prop {
    /// Upper-cased, without a group prefix (`item1.EMAIL` -> `EMAIL`).
    name: String,
    params: Vec<(String, String)>,
    /// Unescaped value.
    value: String,
    /// Structured value split on `;`, each part unescaped.
    raw_parts: Vec<String>,
}

impl Prop {
    fn param(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }
}

/// Unfold and split a vCard into properties.
fn parse_vcard(text: &str) -> Vec<Prop> {
    let mut lines: Vec<String> = Vec::new();
    for l in text.split('\n') {
        let l = l.strip_suffix('\r').unwrap_or(l);
        if let Some(rest) = l.strip_prefix([' ', '\t']) {
            if let Some(last) = lines.last_mut() {
                last.push_str(rest);
            }
        } else if !l.is_empty() {
            lines.push(l.to_string());
        }
    }
    let mut out = Vec::new();
    for l in lines {
        // The value starts at the first colon outside a quoted parameter.
        let mut quoted = false;
        let mut split = None;
        for (i, c) in l.char_indices() {
            match c {
                '"' => quoted = !quoted,
                ':' if !quoted => {
                    split = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(i) = split else { continue };
        let (head, value) = (&l[..i], &l[i + 1..]);
        let mut hp = head.split(';');
        let name = hp.next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or(name).to_ascii_uppercase();
        if matches!(name.as_str(), "BEGIN" | "END" | "VERSION") {
            continue;
        }
        let params = hp
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (k.to_ascii_uppercase(), v.trim_matches('"').to_string()),
                // vCard 3.0 bare parameters such as `EMAIL;INTERNET;PREF:`.
                None => ("TYPE".to_string(), p.to_string()),
            })
            .collect::<Vec<_>>();
        // vCard 3.0 marks the preferred value with TYPE=PREF.
        let mut params = params;
        if params
            .iter()
            .any(|(k, v)| k == "TYPE" && v.split(',').any(|t| t.eq_ignore_ascii_case("pref")))
            && !params.iter().any(|(k, _)| k == "PREF")
        {
            params.push(("PREF".into(), "1".into()));
        }
        out.push(Prop {
            raw_parts: split_unescaped(value, ';')
                .iter()
                .map(|s| unescape(s))
                .collect(),
            value: unescape(value),
            name,
            params,
        });
    }
    out
}

fn split_cards(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for l in text.split('\n') {
        let t = l.trim_end_matches('\r');
        if t.eq_ignore_ascii_case("BEGIN:VCARD") {
            cur = Some(String::new());
        } else if t.eq_ignore_ascii_case("END:VCARD") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
        } else if let Some(c) = cur.as_mut() {
            c.push_str(l);
            c.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Contact {
        Contact {
            phones: vec!["+31 6 1234 5678".into()],
            organization: "Acme; Inc.".into(),
            title: "Engineer".into(),
            address: "Main street 1\n1234 AB Town".into(),
            birthday: "1990-04-01".into(),
            urls: vec!["https://example.com".into()],
            note: "Met at the conference, likes tea, coffee and long notes that need folding"
                .into(),
            pgp_key:
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nabc\n-----END PGP PUBLIC KEY BLOCK-----"
                    .into(),
            ..Contact::new(
                "Zoë d'Arc",
                vec!["zoe@example.com".into(), "Z@Work.Example".into()],
            )
        }
    }

    #[test]
    fn seal_and_open() {
        let key = PrivateKey::generate("me@x.test").unwrap();
        let c = sample();
        let s = c.seal(&key).unwrap();
        // The readable card holds only UID, name and emails.
        assert!(s.signed_card.contains("FN:Zoë d'Arc"));
        assert!(s.signed_card.contains("EMAIL;PREF=1:zoe@example.com"));
        assert!(!s.signed_card.contains("1234 5678"));
        assert!(!s.signed_card.contains("Engineer"));
        assert_eq!(
            card_emails(&s.signed_card),
            vec!["zoe@example.com", "z@work.example"]
        );
        assert_eq!(card_uid(&s.signed_card).as_deref(), Some(c.uid.as_str()));
        // Nothing private in the ciphertext.
        assert!(
            !String::from_utf8_lossy(&s.encrypted_card).contains("Engineer"),
            "encrypted"
        );

        let o = Contact::open(&key, &s).unwrap();
        assert!(o.verified);
        assert_eq!(o.contact, c);
    }

    #[test]
    fn tampered_card_is_not_verified() {
        let key = PrivateKey::generate("me@x.test").unwrap();
        let mut s = sample().seal(&key).unwrap();
        s.signed_card = s.signed_card.replace("zoe@example.com", "evil@example.com");
        let o = Contact::open(&key, &s).unwrap();
        assert!(!o.verified);
        // A signature by another key does not verify either.
        let other = PrivateKey::generate("o@x.test").unwrap();
        let mut s = sample().seal(&key).unwrap();
        s.signed_sig = sign_detached(&other, s.signed_card.as_bytes()).unwrap();
        assert!(!Contact::open(&key, &s).unwrap().verified);
    }

    #[test]
    fn long_lines_are_folded_and_unfolded() {
        let c = sample();
        let v = c.private_vcard();
        assert!(v.split("\r\n").all(|l| l.len() <= 75), "{v}");
        let mut back = Contact::default();
        back.apply_private(&parse_vcard(&v));
        assert_eq!(back.note, c.note);
        assert_eq!(back.pgp_key, c.pgp_key);
        assert_eq!(back.address, c.address);
        assert_eq!(back.organization, c.organization);
    }

    #[test]
    fn vcf_import_and_export() {
        let vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;John;;;\r\nitem1.EMAIL;TYPE=INTERNET:john@doe.test\r\nEMAIL;TYPE=INTERNET,PREF:jd@work.test\r\nTEL;TYPE=CELL:555-1234\r\nNOTE:line one\\nline two\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:4.0\r\nFN:Only Name\r\nEND:VCARD\r\nBEGIN:VCARD\r\nEND:VCARD\r\n";
        let cs = Contact::from_vcf(vcf);
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].name, "John Doe");
        assert_eq!(cs[0].emails, vec!["jd@work.test", "john@doe.test"]);
        assert_eq!(cs[0].phones, vec!["555-1234"]);
        assert_eq!(cs[0].note, "line one\nline two");
        assert!(cs[0].uid.starts_with("urn:uuid:"));
        assert_eq!(cs[1].name, "Only Name");

        let c = sample();
        let again = Contact::from_vcf(&c.to_vcf());
        assert_eq!(again, vec![c]);
    }
}
