//! The iCalendar text format (RFC 5545, section 3): content lines and
//! nested components. Everything is kept, known or not.

use crate::{Result, invalid};

/// Most levels of nesting and lines accepted, against hostile files.
const MAX_DEPTH: usize = 8;
const MAX_LINES: usize = 2_000_000;

/// One content line. `value` is as written, still escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prop {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl Prop {
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            params: Vec::new(),
            value: value.into(),
        }
    }

    /// A text property: `value` gets escaped.
    pub fn text(name: &str, value: &str) -> Self {
        Self::new(name, escape(value))
    }

    pub fn with(mut self, param: &str, value: impl Into<String>) -> Self {
        self.params.push((param.into(), value.into()));
        self
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The value as text.
    pub fn as_text(&self) -> String {
        unescape(&self.value)
    }

    fn parse(line: &str) -> Option<Self> {
        // The value starts at the first colon outside quotes.
        let mut quoted = false;
        let mut cuts = Vec::new();
        let mut colon = None;
        for (i, c) in line.char_indices() {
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
        let name = line[..cuts[0]].trim();
        // "group.NAME" occurs in vCards only, but costs nothing.
        let name = name.rsplit('.').next().unwrap_or(name);
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let params = cuts
            .windows(2)
            .filter_map(|w| {
                let (k, v) = line[w[0] + 1..w[1]].split_once('=')?;
                Some((k.trim().to_ascii_uppercase(), decode_param(v)))
            })
            .collect();
        Some(Self {
            name: name.to_ascii_uppercase(),
            params,
            value: line[colon + 1..].to_string(),
        })
    }

    fn write(&self, out: &mut String) {
        let mut line = self.name.clone();
        for (k, v) in &self.params {
            line.push(';');
            line.push_str(k);
            line.push('=');
            line.push_str(&encode_param(v));
        }
        line.push(':');
        // A line break in a value would start a new property.
        line.extend(self.value.chars().filter(|c| !matches!(c, '\r' | '\n')));
        fold(&line, out);
    }
}

/// Parameter values: quoted when needed, with the `^` escapes of RFC 6868.
fn encode_param(v: &str) -> String {
    let mut s = String::new();
    for c in v.chars() {
        match c {
            '^' => s.push_str("^^"),
            '\n' => s.push_str("^n"),
            '"' => s.push_str("^'"),
            c if c.is_control() => {}
            c => s.push(c),
        }
    }
    if s.contains([':', ';', ',']) {
        format!("\"{s}\"")
    } else {
        s
    }
}

fn decode_param(v: &str) -> String {
    let v = v.trim();
    let v = v
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v);
    let mut out = String::new();
    let mut it = v.chars().peekable();
    while let Some(c) = it.next() {
        let next = it.peek().copied();
        match (c, next) {
            ('^', Some('^')) => out.push('^'),
            ('^', Some('n')) => out.push('\n'),
            ('^', Some('\'')) => out.push('"'),
            _ => {
                out.push(c);
                continue;
            }
        }
        it.next();
    }
    out
}

/// Lines longer than 75 bytes are continued on the next one.
fn fold(line: &str, out: &mut String) {
    let mut width = 0;
    for c in line.chars() {
        if width + c.len_utf8() > 74 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += c.len_utf8();
    }
    out.push_str("\r\n");
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n' | 'N') => out.push('\n'),
            Some(c) => out.push(c),
            None => out.push('\\'),
        }
    }
    out
}

/// `BEGIN:name` to `END:name`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub props: Vec<Prop>,
    pub children: Vec<Component>,
}

impl Component {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            ..Default::default()
        }
    }

    pub fn prop(&self, name: &str) -> Option<&Prop> {
        self.props.iter().find(|p| p.name == name)
    }

    /// The text of a property; empty if absent.
    pub fn text(&self, name: &str) -> String {
        self.prop(name).map(Prop::as_text).unwrap_or_default()
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Component> {
        self.children.iter().filter(move |c| c.name == name)
    }

    pub fn write(&self, out: &mut String) {
        Prop::new("BEGIN", self.name.as_str()).write(out);
        for p in &self.props {
            p.write(out);
        }
        for c in &self.children {
            c.write(out);
        }
        Prop::new("END", self.name.as_str()).write(out);
    }

    /// A whole calendar (`VCALENDAR`) around `children`.
    pub fn calendar(children: Vec<Component>) -> Self {
        Self {
            name: "VCALENDAR".into(),
            props: vec![
                Prop::new("VERSION", "2.0"),
                Prop::new("PRODID", "-//OnyxMail//OnyxMail//EN"),
            ],
            children,
        }
    }
}

impl std::fmt::Display for Component {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = String::new();
        self.write(&mut s);
        f.write_str(&s)
    }
}

/// Parse a file: its top-level components (usually one `VCALENDAR`).
/// Broken lines are skipped, as other programs do.
pub fn parse(text: &str) -> Result<Vec<Component>> {
    let mut stack = vec![Component::default()];
    let mut lines = text
        .trim_start_matches('\u{feff}')
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .take(MAX_LINES)
        .peekable();
    while let Some(first) = lines.next() {
        let mut line = std::borrow::Cow::Borrowed(first);
        while let Some(more) = lines.next_if(|l| l.starts_with([' ', '\t'])) {
            line.to_mut().push_str(&more[1..]);
        }
        let Some(p) = Prop::parse(&line) else {
            continue;
        };
        match p.name.as_str() {
            "BEGIN" => {
                if stack.len() > MAX_DEPTH {
                    return Err(invalid("nested too deeply"));
                }
                stack.push(Component::new(&p.value.trim().to_ascii_uppercase()));
            }
            "END" => {
                let name = p.value.trim().to_ascii_uppercase();
                let c = stack.pop().filter(|c| c.name == name && !stack.is_empty());
                let c = c.ok_or_else(|| invalid(format!("unexpected END:{name}")))?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(c);
                }
            }
            _ => {
                if let Some(c) = stack.last_mut() {
                    c.props.push(p);
                }
            }
        }
    }
    match stack.pop() {
        Some(root) if stack.is_empty() => Ok(root.children),
        _ => Err(invalid("the file ends too early")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let long = "ü".repeat(100);
        let text = format!(
            "BEGIN:VCALENDAR\r\nX-A;P=\"a;b:c\";Q=^'x^^:one\\, two\\nthree\r\nBEGIN:VEVENT\r\nSUMMARY:{long}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let c = parse(&text).unwrap();
        assert_eq!(c.len(), 1);
        let p = c[0].prop("X-A").unwrap();
        assert_eq!(p.param("P"), Some("a;b:c"));
        assert_eq!(p.param("Q"), Some("\"x^"));
        assert_eq!(p.as_text(), "one, two\nthree");
        let out = c[0].to_string();
        assert!(out.lines().all(|l| l.len() <= 75));
        assert_eq!(parse(&out).unwrap(), c);
        assert_eq!(c[0].children[0].text("SUMMARY"), long);
    }

    #[test]
    fn no_injection() {
        let p = Prop::text("SUMMARY", "a\r\nATTENDEE:x").with("X", "b\r\nc\"");
        let mut s = String::new();
        p.write(&mut s);
        assert_eq!(s.lines().count(), 1, "{s}");
        let raw = Prop::new("X-RAW", "a\r\nEND:VEVENT");
        let mut s = String::new();
        raw.write(&mut s);
        assert_eq!(s.lines().count(), 1);
    }

    #[test]
    fn hostile() {
        assert!(parse(&"BEGIN:X\n".repeat(100)).is_err());
        assert!(parse("END:X\n").is_err());
        assert!(parse("BEGIN:A\nEND:B\n").is_err());
        assert!(parse("BEGIN:A\n").is_err());
        assert_eq!(parse("junk\n:\n;;;\n").unwrap(), vec![]);
    }
}
