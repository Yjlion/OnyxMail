//! FETCH attributes: parsing and rendering (ENVELOPE, BODYSTRUCTURE, sections).

use mail_parser::{MessageParser, MessagePart};

use super::proto::{Token, internal_date, nstring, qstr, string};

#[derive(Debug, Clone, PartialEq)]
pub enum SectionKind {
    Full,
    Header,
    HeaderFields { names: Vec<String>, not: bool },
    Text,
    Mime,
}

#[derive(Debug, Clone)]
pub struct Section {
    pub peek: bool,
    pub path: Vec<u32>,
    pub kind: SectionKind,
    pub partial: Option<(u32, Option<u32>)>,
    /// Text inside the brackets, echoed in the response.
    pub spec: String,
}

impl Section {
    /// Can be answered from the cached header block alone.
    pub fn header_only(&self) -> bool {
        self.path.is_empty()
            && matches!(
                self.kind,
                SectionKind::Header | SectionKind::HeaderFields { .. }
            )
    }
}

#[derive(Debug, Clone)]
pub enum Attr {
    Uid,
    Flags,
    InternalDate,
    Rfc822Size,
    Envelope,
    Body,
    BodyStructure,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Section(Section),
    ModSeq,
}

impl Attr {
    /// Requires the full decrypted message.
    pub fn needs_raw(&self) -> bool {
        match self {
            Attr::Body | Attr::BodyStructure | Attr::Rfc822 | Attr::Rfc822Text => true,
            Attr::Section(s) => !s.header_only(),
            _ => false,
        }
    }

    /// Requires the header block (or exact size).
    pub fn needs_header(&self) -> bool {
        matches!(self, Attr::Envelope | Attr::Rfc822Header | Attr::Rfc822Size)
            || matches!(self, Attr::Section(s) if s.header_only())
    }

    /// Fetching this marks the message \Seen.
    pub fn sets_seen(&self) -> bool {
        matches!(self, Attr::Rfc822 | Attr::Rfc822Text)
            || matches!(self, Attr::Section(s) if !s.peek)
    }
}

fn parse_section(atom: &str) -> Result<Section, String> {
    let upper = atom.to_ascii_uppercase();
    let peek = upper.starts_with("BODY.PEEK[");
    let open = atom.find('[').ok_or("bad section")?;
    let close = atom.rfind(']').ok_or("bad section")?;
    let spec = atom[open + 1..close].to_string();
    let rest = &atom[close + 1..];
    let partial = if let Some(p) = rest.strip_prefix('<').and_then(|r| r.strip_suffix('>')) {
        let (a, b) = match p.split_once('.') {
            Some((a, b)) => (
                a.parse().map_err(|_| "bad partial")?,
                Some(b.parse().map_err(|_| "bad partial")?),
            ),
            None => (p.parse().map_err(|_| "bad partial")?, None),
        };
        Some((a, b))
    } else {
        None
    };
    // Split "1.2.HEADER.FIELDS (A B)" into numeric path and the rest.
    let (spec_main, fields) = match spec.find('(') {
        Some(i) => (spec[..i].trim().to_string(), Some(spec[i..].to_string())),
        None => (spec.clone(), None),
    };
    let mut path = Vec::new();
    let mut kind_str = String::new();
    for (i, piece) in spec_main.split('.').enumerate() {
        if kind_str.is_empty() && piece.chars().all(|c| c.is_ascii_digit()) && !piece.is_empty() {
            path.push(piece.parse::<u32>().map_err(|_| "bad part")?);
        } else {
            kind_str = spec_main
                .split('.')
                .skip(i)
                .collect::<Vec<_>>()
                .join(".")
                .to_ascii_uppercase();
            break;
        }
    }
    let kind = match kind_str.as_str() {
        "" => SectionKind::Full,
        "HEADER" => SectionKind::Header,
        "TEXT" => SectionKind::Text,
        "MIME" if !path.is_empty() => SectionKind::Mime,
        "HEADER.FIELDS" | "HEADER.FIELDS.NOT" => {
            let toks = super::proto::tokenize(fields.unwrap_or_default().as_bytes())?;
            let names = match toks.first() {
                Some(Token::List(l)) => l.iter().filter_map(|t| t.as_str()).collect(),
                _ => return Err("bad header list".into()),
            };
            SectionKind::HeaderFields {
                names,
                not: kind_str.ends_with(".NOT"),
            }
        }
        _ => return Err(format!("unsupported section {kind_str}")),
    };
    Ok(Section {
        peek,
        path,
        kind,
        partial,
        spec,
    })
}

fn parse_one(t: &Token, out: &mut Vec<Attr>) -> Result<(), String> {
    let a = t.as_str().ok_or("bad fetch attribute")?;
    let u = a.to_ascii_uppercase();
    match u.as_str() {
        "ALL" => out.extend([
            Attr::Flags,
            Attr::InternalDate,
            Attr::Rfc822Size,
            Attr::Envelope,
        ]),
        "FAST" => out.extend([Attr::Flags, Attr::InternalDate, Attr::Rfc822Size]),
        "FULL" => out.extend([
            Attr::Flags,
            Attr::InternalDate,
            Attr::Rfc822Size,
            Attr::Envelope,
            Attr::Body,
        ]),
        "UID" => out.push(Attr::Uid),
        "FLAGS" => out.push(Attr::Flags),
        "INTERNALDATE" => out.push(Attr::InternalDate),
        "RFC822.SIZE" => out.push(Attr::Rfc822Size),
        "ENVELOPE" => out.push(Attr::Envelope),
        "BODY" => out.push(Attr::Body),
        "BODYSTRUCTURE" => out.push(Attr::BodyStructure),
        "RFC822" => out.push(Attr::Rfc822),
        "RFC822.HEADER" => out.push(Attr::Rfc822Header),
        "RFC822.TEXT" => out.push(Attr::Rfc822Text),
        "MODSEQ" => out.push(Attr::ModSeq),
        _ if u.starts_with("BODY[") || u.starts_with("BODY.PEEK[") => {
            out.push(Attr::Section(parse_section(&a)?))
        }
        "BINARY.SIZE" | "PREVIEW" => {}
        _ => return Err(format!("unknown fetch attribute {a}")),
    }
    Ok(())
}

pub fn parse_attrs(t: &Token) -> Result<Vec<Attr>, String> {
    let mut out = Vec::new();
    match t {
        Token::List(l) => {
            for x in l {
                parse_one(x, &mut out)?;
            }
        }
        other => parse_one(other, &mut out)?,
    }
    Ok(out)
}

// ---------- rendering helpers ----------

/// Unfolded raw value of the first header `name` in a header block.
pub fn header_value(head: &[u8], name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(cur) = found.as_mut() {
            if matches!(line.first(), Some(b' ' | b'\t')) {
                cur.push(' ');
                cur.push_str(String::from_utf8_lossy(line).trim());
                continue;
            }
            return found;
        }
        if line.len() > name.len()
            && line[name.len()] == b':'
            && line[..name.len()].eq_ignore_ascii_case(name.as_bytes())
        {
            found = Some(
                String::from_utf8_lossy(&line[name.len() + 1..])
                    .trim()
                    .to_string(),
            );
        }
    }
    found
}

/// Header fields matching (or, with `not`, not matching) `names`, plus the blank line.
pub fn header_fields(head: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keep = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line.split(|&b| b == b':').next().unwrap_or(&[]);
            let listed = names
                .iter()
                .any(|n| n.as_bytes().eq_ignore_ascii_case(name));
            keep = listed != not;
        }
        if keep {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn encode_word(s: &str) -> String {
    if s.is_ascii() {
        s.to_string()
    } else {
        use base64::Engine;
        format!(
            "=?utf-8?b?{}?=",
            base64::engine::general_purpose::STANDARD.encode(s)
        )
    }
}

fn addr_list(list: Option<mail_parser::AddressList<'_>>) -> String {
    let Some(list) = list else {
        return "NIL".into();
    };
    let items: Vec<String> = list
        .mailboxes()
        .filter_map(|m| {
            let addr = m.address()?;
            let (local, host) = addr.rsplit_once('@').unwrap_or((addr, ""));
            let name = m
                .name()
                .map(|n| qstr(&encode_word(n)))
                .unwrap_or_else(|| "NIL".into());
            Some(format!("({} NIL {} {})", name, qstr(local), qstr(host)))
        })
        .collect();
    if items.is_empty() {
        "NIL".into()
    } else {
        format!("({})", items.join(""))
    }
}

/// ENVELOPE from a header block.
pub fn envelope(head: &[u8]) -> Vec<u8> {
    let mut full = head.to_vec();
    if !full.ends_with(b"\r\n\r\n") {
        full.extend_from_slice(b"\r\n");
    }
    let parsed = MessageParser::new().parse(&full);
    let raw = |n: &str| nstring(header_value(head, n).as_deref().map(str::as_bytes));
    let mut out = b"(".to_vec();
    out.extend(raw("Date"));
    out.push(b' ');
    out.extend(raw("Subject"));
    let (from, sender, reply_to, to, cc, bcc) = match &parsed {
        Some(m) => {
            let from = addr_list(m.from());
            let sender = match m.sender() {
                Some(s) => addr_list(Some(s)),
                None => from.clone(),
            };
            let reply_to = match m.reply_to() {
                Some(r) => addr_list(Some(r)),
                None => from.clone(),
            };
            (
                from,
                sender,
                reply_to,
                addr_list(m.to()),
                addr_list(m.cc()),
                addr_list(m.bcc()),
            )
        }
        None => Default::default(),
    };
    for a in [from, sender, reply_to, to, cc, bcc] {
        out.push(b' ');
        out.extend_from_slice(if a.is_empty() { b"NIL" } else { a.as_bytes() });
    }
    out.push(b' ');
    out.extend(raw("In-Reply-To"));
    out.push(b' ');
    out.extend(raw("Message-ID"));
    out.push(b')');
    out
}

fn params(ct: Option<&mail_parser::ContentType<'_>>, default_charset: bool) -> String {
    let mut items: Vec<String> = Vec::new();
    if let Some(ct) = ct {
        for (k, v) in ct.attributes() {
            if k.eq_ignore_ascii_case("boundary") && !ct.ctype().eq_ignore_ascii_case("multipart") {
                continue;
            }
            items.push(format!("{} {}", qstr(k), qstr(&encode_word(v))));
        }
    }
    if items.is_empty() && default_charset {
        items.push("\"charset\" \"us-ascii\"".into());
    }
    if items.is_empty() {
        "NIL".into()
    } else {
        format!("({})", items.join(" "))
    }
}

fn disposition(part: &MessagePart<'_>) -> String {
    match part.content_disposition() {
        Some(d) => format!(
            "({} {})",
            qstr(&d.ctype().to_ascii_lowercase()),
            params(Some(&d), false)
        ),
        None => "NIL".into(),
    }
}

fn line_count(b: &[u8]) -> usize {
    b.iter().filter(|&&c| c == b'\n').count()
}

/// BODY / BODYSTRUCTURE of a part.
fn structure(part: &MessagePart<'_>, ext: bool) -> String {
    let ct = part.content_type();
    if part.is_multipart() {
        let mut s = String::from("(");
        for c in part.children() {
            s.push_str(&structure(&c, ext));
        }
        let sub = ct
            .as_ref()
            .and_then(|c| c.subtype())
            .unwrap_or("mixed")
            .to_ascii_lowercase();
        s.push(' ');
        s.push_str(&qstr(&sub));
        if ext {
            s.push_str(&format!(
                " {} {} NIL NIL",
                params(ct.as_ref(), false),
                disposition(part)
            ));
        }
        s.push(')');
        return s;
    }
    let (ty, sub) = match &ct {
        Some(c) => (
            c.ctype().to_ascii_lowercase(),
            c.subtype().unwrap_or("plain").to_ascii_lowercase(),
        ),
        None => ("text".to_string(), "plain".to_string()),
    };
    let body = part.raw_body();
    let enc = part
        .content_transfer_encoding()
        .unwrap_or("7bit")
        .to_ascii_lowercase();
    let mut s = format!(
        "({} {} {} {} {} {} {}",
        qstr(&ty),
        qstr(&sub),
        params(ct.as_ref(), ty == "text"),
        String::from_utf8_lossy(&nstring(
            part.content_id()
                .map(|i| format!("<{i}>"))
                .as_deref()
                .map(str::as_bytes)
        )),
        String::from_utf8_lossy(&nstring(part.content_description().map(str::as_bytes))),
        qstr(&enc),
        body.len()
    );
    if ty == "text" {
        s.push_str(&format!(" {}", line_count(body)));
    } else if ty == "message"
        && sub == "rfc822"
        && let Some(nested) = part.nested()
    {
        let root = nested.root_part();
        s.push(' ');
        s.push_str(&String::from_utf8_lossy(&envelope(root.raw_headers())));
        s.push(' ');
        s.push_str(&structure(&root, ext));
        s.push_str(&format!(" {}", line_count(body)));
    }
    if ext {
        s.push_str(&format!(" NIL {} NIL NIL", disposition(part)));
    }
    s.push(')');
    s
}

pub fn bodystructure(raw: &[u8], ext: bool) -> String {
    match MessageParser::new().parse(raw) {
        Some(m) => structure(&m.root_part(), ext),
        None => format!(
            "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" {} {})",
            raw.len(),
            line_count(raw)
        ),
    }
}

fn nav<'m>(part: MessagePart<'m>, path: &[u32]) -> Option<MessagePart<'m>> {
    let Some((&n, rest)) = path.split_first() else {
        return Some(part);
    };
    if part.is_multipart() {
        let child = part.children().nth(n.checked_sub(1)? as usize)?;
        nav(child, rest)
    } else if part.is_message() {
        nav(part.nested()?.root_part(), path)
    } else if n == 1 && rest.is_empty() {
        Some(part)
    } else {
        None
    }
}

/// Bytes of a body section (before partial is applied).
pub fn section_bytes(raw: &[u8], header: Option<&[u8]>, sec: &Section) -> Vec<u8> {
    if sec.path.is_empty() {
        let head_end = onyx_crypto::mime::find_header_end(raw);
        let head = header.unwrap_or(&raw[..head_end.min(raw.len())]);
        return match &sec.kind {
            SectionKind::Full => raw.to_vec(),
            SectionKind::Header => head.to_vec(),
            SectionKind::HeaderFields { names, not } => header_fields(head, names, *not),
            SectionKind::Text => raw[head_end.min(raw.len())..].to_vec(),
            SectionKind::Mime => Vec::new(),
        };
    }
    let Some(msg) = MessageParser::new().parse(raw) else {
        return Vec::new();
    };
    let Some(part) = nav(msg.root_part(), &sec.path) else {
        return Vec::new();
    };
    match &sec.kind {
        SectionKind::Full => part.raw_body().to_vec(),
        SectionKind::Mime => part.raw_headers().to_vec(),
        k => {
            let Some(nested) = part.nested() else {
                return Vec::new();
            };
            let root = nested.root_part();
            match k {
                SectionKind::Header => root.raw_headers().to_vec(),
                SectionKind::HeaderFields { names, not } => {
                    header_fields(root.raw_headers(), names, *not)
                }
                SectionKind::Text => root.raw_body().to_vec(),
                _ => Vec::new(),
            }
        }
    }
}

/// Render `BODY[spec]<start> {n}data`.
pub fn render_section(sec: &Section, data: &[u8]) -> Vec<u8> {
    let (slice, origin) = match sec.partial {
        Some((start, len)) => {
            let s = (start as usize).min(data.len());
            let e = match len {
                Some(l) => (s + l as usize).min(data.len()),
                None => data.len(),
            };
            (&data[s..e], format!("<{start}>"))
        }
        None => (data, String::new()),
    };
    let mut out = format!("BODY[{}]{} ", sec.spec.to_ascii_uppercase(), origin).into_bytes();
    out.extend(super::proto::literal(slice));
    out
}

pub fn render_date(ts: i64) -> String {
    internal_date(ts)
}

pub fn render_bytes_item(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("{name} ").into_bytes();
    out.extend(super::proto::literal(data));
    out
}

#[allow(dead_code)]
pub fn quoted(s: &[u8]) -> Vec<u8> {
    string(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MULTI: &[u8] = b"From: A <a@x.test>\r\nTo: b@y.test\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n--XX\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--XX--\r\n";

    #[test]
    fn sections() {
        let p = parse_section("BODY.PEEK[HEADER.FIELDS (From Subject)]<0.20>").unwrap();
        assert!(p.peek);
        assert!(p.header_only());
        assert_eq!(p.partial, Some((0, Some(20))));
        let out = section_bytes(MULTI, None, &p);
        assert_eq!(out, b"From: A <a@x.test>\r\nSubject: hi\r\n\r\n");
        let p = parse_section("BODY[1]").unwrap();
        assert_eq!(section_bytes(MULTI, None, &p), b"hello");
        let p = parse_section("BODY[2.MIME]").unwrap();
        assert!(
            String::from_utf8(section_bytes(MULTI, None, &p))
                .unwrap()
                .contains("application/pdf")
        );
        let p = parse_section("BODY[TEXT]").unwrap();
        assert!(section_bytes(MULTI, None, &p).starts_with(b"--XX"));
    }

    #[test]
    fn structures() {
        let bs = bodystructure(MULTI, true);
        assert!(
            bs.starts_with("((\"text\" \"plain\" (\"charset\" \"utf-8\")"),
            "{bs}"
        );
        assert!(bs.contains("\"application\" \"pdf\""), "{bs}");
        assert!(bs.contains("\"mixed\""), "{bs}");
        assert!(
            bs.contains("(\"attachment\" (\"filename\" \"a.pdf\"))"),
            "{bs}"
        );
        let env = String::from_utf8(envelope(
            &MULTI[..onyx_crypto::mime::find_header_end(MULTI)],
        ))
        .unwrap();
        assert!(
            env.starts_with("(NIL \"hi\" ((\"A\" NIL \"a\" \"x.test\"))"),
            "{env}"
        );
    }
}
