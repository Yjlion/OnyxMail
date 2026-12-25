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
    /// Lines of a card made elsewhere that say more than the fields above:
    /// a photo, the parts of a name, what kind of number it is. A line
    /// belonging to a field is used for as long as the field has its value.
    #[serde(default)]
    pub extra: Vec<String>,
    /// What an address book app calls this contact's file.
    #[serde(default)]
    pub href: String,
}

/// Which version of vCard to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// What phones and most programs expect.
    V3,
    V4,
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
        let mut c = Card::new(Version::V4);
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
        let mut c = Card::new(Version::V4);
        c.prop("UID", &[], &self.uid);
        // Names and addresses are in the readable card; what else a line
        // says about them is not.
        let of_public = |l: &Line| matches!(l.p.name.as_str(), "FN" | "EMAIL");
        for l in self.lines() {
            if l.kept || !of_public(&l) {
                c.line(&l.p);
            }
        }
        if !self.href.is_empty() {
            c.prop(HREF, &[], &self.href);
        }
        c.finish()
    }

    /// Every property but the UID, in order: lines that were kept, or else
    /// ones made from the fields.
    fn lines(&self) -> Vec<Line> {
        let mut kept: Vec<Prop> = self.extra.iter().filter_map(|l| parse_line(l)).collect();
        let mut out: Vec<Line> = Vec::new();
        // Use the kept line that says `same` as the field, if there is one.
        let mut put = |kept: &mut Vec<Prop>, same: &dyn Fn(&Prop) -> bool, made: Prop| {
            let i = kept.iter().position(|p| p.name == made.name && same(p));
            out.push(match i {
                Some(i) => Line {
                    p: kept.remove(i),
                    kept: true,
                },
                None => Line {
                    p: made,
                    kept: false,
                },
            });
            i.is_some()
        };
        let text = |name: &str, v: &str| Prop::new(name, &[], escape(v));

        let named = put(&mut kept, &|p| p.value == self.name, text("FN", &self.name));
        if !named {
            // The parts are of another name.
            kept.retain(|p| p.name != "N");
        }
        for e in &self.emails {
            let same = |p: &Prop| p.value.trim().eq_ignore_ascii_case(e.trim());
            put(&mut kept, &same, text("EMAIL", e.trim()));
        }
        for v in &self.phones {
            put(&mut kept, &|p| p.value == *v, text("TEL", v));
        }
        for v in &self.urls {
            put(&mut kept, &|p| p.value == *v, text("URL", v));
        }
        for (name, value) in [
            ("ORG", &self.organization),
            ("TITLE", &self.title),
            ("ADR", &self.address),
            ("BDAY", &self.birthday),
            ("NOTE", &self.note),
            ("KEY", &self.pgp_key),
        ] {
            let v = value.trim();
            if v.is_empty() {
                continue;
            }
            let made = match name {
                // ADR: PO box; extended; street; locality; region; code;
                // country. Free text goes in the street field, lines
                // joined by newlines.
                "ADR" => Prop::new(name, &[], format!(";;{};;;;", escape(v))),
                "KEY" => {
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(v);
                    let ty = "application/pgp-keys";
                    Prop::new(
                        name,
                        &[("MEDIATYPE", ty)],
                        format!("data:{ty};base64,{b64}"),
                    )
                }
                _ => text(name, v),
            };
            let same = |p: &Prop| field_text(p).is_some_and(|t| t.trim() == v);
            put(&mut kept, &same, made);
        }
        // Lines whose field was changed or emptied say something that is
        // no longer so.
        let mut seen: Vec<String> = Vec::new();
        for p in &self.extra {
            let Some(p) = parse_line(p) else { continue };
            let first = !seen.contains(&p.name);
            seen.push(p.name.clone());
            let gone = match p.name.as_str() {
                "FN" | "EMAIL" | "TEL" | "URL" => true,
                // Of these, the first is the one shown as the field.
                "ORG" | "TITLE" | "ADR" | "BDAY" | "NOTE" => first,
                "KEY" => field_text(&p).is_some(),
                _ => false,
            };
            if gone && let Some(i) = kept.iter().position(|k| *k == p) {
                kept.remove(i);
            }
        }
        out.extend(kept.into_iter().map(|p| Line { p, kept: true }));
        // A label (`item1.X-ABLabel`) goes with the line it is on.
        let labels: Vec<String> = out
            .iter()
            .filter(|l| !l.p.name.starts_with("X-AB"))
            .map(|l| l.p.group.clone())
            .collect();
        out.retain(|l| {
            !l.p.name.starts_with("X-AB") || l.p.group.is_empty() || labels.contains(&l.p.group)
        });
        out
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
        let props = parse_vcard(&private);
        c.apply_private(&props);
        c.keep(&props);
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
            let field = match p.name.as_str() {
                "TEL" => {
                    self.phones.push(p.value.clone());
                    continue;
                }
                "URL" => {
                    self.urls.push(p.value.clone());
                    continue;
                }
                HREF => &mut self.href,
                "ORG" => &mut self.organization,
                "TITLE" => &mut self.title,
                "ADR" => &mut self.address,
                "BDAY" => &mut self.birthday,
                "NOTE" => &mut self.note,
                "KEY" => &mut self.pgp_key,
                _ => continue,
            };
            // The first of each; more of them are kept as they are.
            if field.is_empty()
                && let Some(v) = field_text(p)
            {
                *field = v;
            }
        }
    }

    /// Remember the lines that say more than the fields can.
    fn keep(&mut self, props: &[Prop]) {
        let count = |n: &str| props.iter().filter(|p| p.name == n).count();
        for p in props {
            let plain = match p.name.as_str() {
                "UID" | "REV" | "PRODID" => true,
                n if n.starts_with("X-ONYX-") => true,
                // With the parts of a name, to see whether it changed.
                "FN" => p.is_plain() && count("N") == 0,
                "TEL" | "URL" => p.is_plain(),
                "EMAIL" => p.is_plain(),
                "TITLE" | "BDAY" | "NOTE" => p.is_plain() && count(&p.name) == 1,
                "ORG" => p.is_plain() && count("ORG") == 1 && p.filled() == [0],
                "ADR" => p.is_plain() && count("ADR") == 1 && p.filled() == [2],
                "KEY" => {
                    p.group.is_empty()
                        && field_text(p).is_some_and(|t| t.trim() == self.pgp_key.trim())
                }
                _ => false,
            };
            if !plain {
                self.extra.push(p.to_line());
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
            // Only our own cards say what their file is called.
            c.href.clear();
            c.keep(&props);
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
        self.to_vcard(Version::V4)
    }

    /// One card with every field.
    pub fn to_vcard(&self, version: Version) -> String {
        let mut c = Card::new(version);
        c.prop("UID", &[], &self.uid);
        let lines = self.lines();
        if version == Version::V3 && !lines.iter().any(|l| l.p.name == "N") {
            // Required there. The last word is the best guess at a family
            // name.
            let (given, family) = self.name.rsplit_once(' ').unwrap_or((&self.name, ""));
            c.raw(
                "N",
                &[],
                &format!("{};{};;;", escape(family), escape(given)),
            );
        }
        let mut emails = 0;
        for l in lines {
            let mut p = l.p.in_version(version);
            if p.name == "EMAIL" {
                emails += 1;
                p.prefer(version, emails, self.emails.len());
            }
            c.line(&p);
        }
        c.finish()
    }
}

/// Holds [`Contact::href`].
const HREF: &str = "X-ONYX-HREF";

struct Line {
    p: Prop,
    /// Came from elsewhere, rather than from the fields.
    kept: bool,
}

/// The text a field shows for a property; `None` if it cannot.
fn field_text(p: &Prop) -> Option<String> {
    Some(match p.name.as_str() {
        "ORG" => p.raw_parts.join(" ").trim().to_string(),
        "ADR" => {
            let v: Vec<&str> = p.raw_parts.iter().map(String::as_str).collect();
            let v: Vec<&str> = v.into_iter().filter(|s| !s.trim().is_empty()).collect();
            v.join("\n")
        }
        "KEY" => decode_key(p)?,
        _ => p.value.clone(),
    })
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

/// An OpenPGP key, armored. Cards carry them armored or binary.
fn decode_key(p: &Prop) -> Option<String> {
    use base64::Engine;
    let b64 = match p.value.split_once(";base64,") {
        Some((_, b)) => b,
        None if p.base64() => &p.value,
        None if p.value.starts_with("-----BEGIN PGP") => return Some(p.value.clone()),
        None => return None,
    };
    let b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    match String::from_utf8(bytes) {
        Ok(s) => Some(s),
        Err(e) => PublicKey::from_bytes(e.as_bytes()).ok()?.to_armored().ok(),
    }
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
    fn new(version: Version) -> Self {
        let v = match version {
            Version::V3 => "3.0",
            Version::V4 => "4.0",
        };
        Card(format!("BEGIN:VCARD\r\nVERSION:{v}\r\n"))
    }
    fn line(&mut self, p: &Prop) {
        self.push(&p.to_line());
    }
    fn raw(&mut self, name: &str, params: &[(&str, &str)], value: &str) {
        let mut line = name.to_string();
        for (k, v) in params {
            line.push_str(&format!(";{k}={v}"));
        }
        line.push(':');
        line.push_str(value);
        self.push(&line);
    }
    fn push(&mut self, line: &str) {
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
    fn finish(mut self) -> String {
        self.0.push_str("END:VCARD\r\n");
        self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Prop {
    /// `item1` in `item1.EMAIL`: ties lines together.
    group: String,
    /// Upper-cased, without the group.
    name: String,
    params: Vec<(String, String)>,
    /// Unescaped value.
    value: String,
    /// The value as written.
    raw: String,
    /// Structured value split on `;`, each part unescaped.
    raw_parts: Vec<String>,
}

impl Prop {
    fn new(name: &str, params: &[(&str, &str)], raw: String) -> Self {
        Self {
            group: String::new(),
            name: name.into(),
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            value: unescape(&raw),
            raw_parts: split_unescaped(&raw, ';')
                .iter()
                .map(|s| unescape(s))
                .collect(),
            raw,
        }
    }

    fn param(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }

    fn base64(&self) -> bool {
        self.param("ENCODING")
            .is_some_and(|e| e.eq_ignore_ascii_case("b") || e.eq_ignore_ascii_case("base64"))
    }

    /// Says nothing but its value (and that it comes first).
    fn is_plain(&self) -> bool {
        self.group.is_empty()
            && self.params.iter().all(|(k, v)| {
                k == "PREF"
                    || k == "TYPE"
                        && v.split(',').all(|t| {
                            t.eq_ignore_ascii_case("pref")
                                || self.name == "EMAIL" && t.eq_ignore_ascii_case("internet")
                        })
            })
    }

    /// Which parts of a structured value have text.
    fn filled(&self) -> Vec<usize> {
        let parts = self.raw_parts.iter().enumerate();
        parts
            .filter(|(_, v)| !v.trim().is_empty())
            .map(|(i, _)| i)
            .collect()
    }

    fn to_line(&self) -> String {
        let mut s = String::new();
        if !self.group.is_empty() {
            s.push_str(&self.group);
            s.push('.');
        }
        s.push_str(&self.name);
        for (k, v) in &self.params {
            // A list of types stays a list; other values are quoted when
            // they need to be.
            let quote = v.contains([':', ';']) || v.contains(',') && k != "TYPE";
            let q = if quote { "\"" } else { "" };
            s.push_str(&format!(";{k}={q}{v}{q}"));
        }
        s.push(':');
        s.push_str(&self.raw);
        s.retain(|c| !matches!(c, '\r' | '\n'));
        s
    }

    fn types(&self) -> Vec<String> {
        self.params
            .iter()
            .filter(|(k, _)| k == "TYPE")
            .flat_map(|(_, v)| v.split(',').map(str::to_string))
            .collect()
    }

    /// The same, the way `version` writes data such as photos.
    fn in_version(mut self, version: Version) -> Self {
        if version == Version::V3 && self.types().iter().any(|t| t.eq_ignore_ascii_case("pref")) {
            // Says the same.
            self.params.retain(|(k, _)| k != "PREF");
        }
        let kinds = match self.name.as_str() {
            "PHOTO" | "LOGO" => "image",
            "SOUND" => "audio",
            "KEY" => "application",
            _ => return self,
        };
        match version {
            Version::V4 if self.base64() => {
                let ty = self.types().first().cloned().unwrap_or_default();
                let ty = match ty.to_lowercase().as_str() {
                    "pgp" => "pgp-keys".to_string(),
                    "" if kinds == "image" => "jpeg".to_string(),
                    "" => "octet-stream".to_string(),
                    t => t.to_string(),
                };
                self.params.retain(|(k, _)| k != "ENCODING" && k != "TYPE");
                self.raw = format!("data:{kinds}/{ty};base64,{}", self.raw);
            }
            Version::V3 => {
                let Some((ty, b64)) = self
                    .value
                    .strip_prefix("data:")
                    .and_then(|v| v.split_once(";base64,"))
                else {
                    return self;
                };
                let ty = ty.rsplit('/').next().unwrap_or_default().to_uppercase();
                let ty = if ty == "PGP-KEYS" { "PGP".into() } else { ty };
                self.raw = b64.to_string();
                self.params
                    .retain(|(k, _)| k != "MEDIATYPE" && k != "ENCODING" && k != "TYPE");
                self.params.push(("ENCODING".into(), "b".into()));
                self.params.push(("TYPE".into(), ty));
            }
            Version::V4 => {}
        }
        self
    }

    /// Say that this is number `n` of `of` addresses.
    fn prefer(&mut self, version: Version, n: usize, of: usize) {
        let mut types = self.types();
        types.retain(|t| !t.eq_ignore_ascii_case("pref"));
        self.params.retain(|(k, _)| k != "PREF" && k != "TYPE");
        match version {
            Version::V3 => {
                if !types.iter().any(|t| t.eq_ignore_ascii_case("internet")) {
                    types.insert(0, "INTERNET".into());
                }
                if n == 1 && of > 1 {
                    types.push("pref".into());
                }
            }
            Version::V4 => {
                types.retain(|t| !t.eq_ignore_ascii_case("internet"));
                self.params.push(("PREF".into(), n.min(100).to_string()));
            }
        }
        if !types.is_empty() {
            self.params.push(("TYPE".into(), types.join(",")));
        }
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
    lines
        .iter()
        .filter_map(|l| parse_line(l))
        .filter(|p| !matches!(p.name.as_str(), "BEGIN" | "END" | "VERSION"))
        .collect()
}

fn parse_line(l: &str) -> Option<Prop> {
    // The value starts at the first colon outside a quoted parameter.
    let mut quoted = false;
    let mut cuts = Vec::new();
    let mut colon = None;
    for (i, c) in l.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => cuts.push(i),
            ':' if !quoted => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    cuts.push(colon);
    let name = l[..cuts[0]].trim();
    let (group, name) = name.rsplit_once('.').unwrap_or(("", name));
    if name.is_empty() {
        return None;
    }
    let mut params: Vec<(String, String)> = cuts
        .windows(2)
        .map(|w| &l[w[0] + 1..w[1]])
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_ascii_uppercase(), v.trim_matches('"').to_string()),
            // vCard 3.0 bare parameters such as `EMAIL;INTERNET;PREF:`.
            None => ("TYPE".to_string(), p.to_string()),
        })
        .collect();
    // vCard 3.0 marks the preferred value with TYPE=PREF.
    if params
        .iter()
        .any(|(k, v)| k == "TYPE" && v.split(',').any(|t| t.eq_ignore_ascii_case("pref")))
        && !params.iter().any(|(k, _)| k == "PREF")
    {
        params.push(("PREF".into(), "1".into()));
    }
    let mut p = Prop::new(&name.to_ascii_uppercase(), &[], l[colon + 1..].to_string());
    p.group = group.to_string();
    p.params = params;
    Some(p)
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

    const PHONE: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Phone//EN\r\nUID:ABC-1\r\nN:van Dam;Eva;Maria;dr.;\r\nFN:dr. Eva Maria van Dam\r\nORG:Acme;Research\r\nitem1.EMAIL;type=INTERNET;type=WORK;type=pref:eva@work.test\r\nEMAIL;type=INTERNET;type=HOME:eva@home.test\r\nTEL;type=CELL;type=VOICE:+31 6 1\r\nitem2.TEL:+31 20 2\r\nitem2.X-ABLabel:Boat\r\nitem3.ADR;type=HOME:;;Street 1;Town;;1234 AB;Netherlands\r\nitem3.X-ABADR:nl\r\nADR;type=WORK:;;Office 2;City;;;\r\nX-SOCIALPROFILE;type=mastodon;x-user=\"a;b\":https://m.test/@eva\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRg==\r\nEND:VCARD\r\n";

    #[test]
    fn what_is_not_a_field_is_kept() {
        let c = Contact::from_vcf(PHONE).remove(0);
        assert_eq!(c.organization, "Acme Research");
        assert_eq!(c.address, "Street 1\nTown\n1234 AB\nNetherlands");
        // Through the server and back.
        let key = PrivateKey::generate("me@x.test").unwrap();
        let mut c = Contact {
            href: "x y.vcf".into(),
            ..c
        };
        let sealed = c.seal(&key).unwrap();
        assert!(!sealed.signed_card.to_lowercase().contains("work;"));
        let back = Contact::open(&key, &sealed).unwrap();
        assert!(back.verified);
        // (The order of the lines settles after the first time.)
        c = back.contact;
        let again = Contact::open(&key, &c.seal(&key).unwrap()).unwrap();
        assert_eq!(again.contact, c);
        assert_eq!(c.href, "x y.vcf");
        let v3 = c.to_vcard(Version::V3);
        for l in PHONE.lines().filter(|l| !l.starts_with("PRODID")) {
            let mut l = l.to_string();
            if l.contains("EMAIL") {
                l = l.replace(";type=pref", ",pref");
                l = l.replace(";type=WORK", ",WORK");
                l = l.replace(";type=HOME", ",HOME");
            }
            let l = l
                .replace(";type=", ";TYPE=")
                .replace("x-user", "X-USER")
                .replace("X-ABLabel", "X-ABLABEL");
            assert!(v3.lines().any(|x| x == l), "{l} is not in\n{v3}");
        }
        assert!(!v3.contains("ONYX"));
        assert_eq!(Contact::from_vcf(&v3)[0].to_vcard(Version::V3), v3);
        let v4 = c.to_vcf();
        assert!(
            v4.contains("PHOTO:data:image/jpeg;base64,/9j/4AAQSkZJRg=="),
            "{v4}"
        );
        assert!(
            Contact::from_vcf(&v4)[0]
                .to_vcard(Version::V3)
                .contains("PHOTO;ENCODING=b;TYPE=JPEG:/9j/")
        );

        // Changing a field replaces its line, and only that.
        c.phones.pop();
        c.address = "Elsewhere 3".into();
        c.name = "Eva Jansen".into();
        c.emails.swap(0, 1);
        let v3 = c.to_vcard(Version::V3);
        assert!(
            !v3.contains("Boat") && !v3.contains("Street 1") && !v3.contains("X-ABADR"),
            "{v3}"
        );
        assert!(
            !v3.contains("van Dam") && v3.contains("N:Jansen;Eva;;;"),
            "{v3}"
        );
        assert!(v3.contains("TEL;TYPE=CELL;TYPE=VOICE:+31 6 1"), "{v3}");
        assert!(
            v3.contains("Office 2") && v3.contains("ADR:;;Elsewhere 3;;;;"),
            "{v3}"
        );
        assert!(
            v3.contains("EMAIL;TYPE=INTERNET,HOME,pref:eva@home.test"),
            "{v3}"
        );
        assert!(
            v3.contains("item1.EMAIL;TYPE=INTERNET,WORK:eva@work.test"),
            "{v3}"
        );
    }

    #[test]
    fn keys_in_either_version() {
        let key = PrivateKey::generate("me@x.test").unwrap().public_key();
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(key.to_bytes().unwrap());
        let text = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\nKEY;ENCODING=b;TYPE=PGP:{b}\r\nEND:VCARD\r\n"
        );
        let c = Contact::from_vcf(&text).remove(0);
        assert!(c.pgp_key.contains("BEGIN PGP PUBLIC KEY"));
        assert_eq!(c.extra, Vec::<String>::new());
        let v3 = c.to_vcard(Version::V3);
        assert!(v3.contains("KEY;ENCODING=b;TYPE=PGP:"), "{v3}");
        assert_eq!(Contact::from_vcf(&v3)[0].pgp_key.trim(), c.pgp_key.trim());
    }
}
