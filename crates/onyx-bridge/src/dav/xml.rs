//! Reading WebDAV requests and writing answers.

use std::collections::HashSet;

pub const DAV: &str = "DAV:";
pub const CAL: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARD: &str = "urn:ietf:params:xml:ns:carddav";
/// CalendarServer: older ways to ask whether something changed.
pub const CS: &str = "http://calendarserver.org/ns/";
pub const APPLE: &str = "http://apple.com/ns/ical/";

const PREFIXES: [(&str, &str); 5] = [("D", DAV), ("C", CAL), ("A", CARD), ("S", CS), ("I", APPLE)];

pub type Node<'a> = roxmltree::Node<'a, 'a>;

/// A property name: namespace and local name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(pub String, pub String);

impl Name {
    pub fn new(ns: &str, name: &str) -> Self {
        Self(ns.into(), name.into())
    }

    fn of(n: Node) -> Self {
        Self::new(n.tag_name().namespace().unwrap_or(""), n.tag_name().name())
    }

    /// This property with `inner` as its content.
    fn element(&self, inner: &str) -> String {
        let (tag, ns) = match PREFIXES.iter().find(|(_, ns)| *ns == self.0) {
            Some((p, _)) => (format!("{p}:{}", self.1), String::new()),
            None if self.0.is_empty() => (self.1.clone(), String::new()),
            None => (
                format!("x:{}", self.1),
                format!(" xmlns:x=\"{}\"", escape(&self.0)),
            ),
        };
        if inner.is_empty() {
            format!("<{tag}{ns}/>")
        } else {
            format!("<{tag}{ns}>{inner}</{tag}>")
        }
    }
}

pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            // Kept as it is only when written as a reference.
            '\r' => o.push_str("&#13;"),
            '\t' | '\n' => o.push(c),
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => {}
            c => o.push(c),
        }
    }
    o
}

/// A child element by name.
pub fn child<'a>(n: Node<'a>, ns: &str, name: &str) -> Option<Node<'a>> {
    children(n, ns, name).next()
}

pub fn children<'a>(n: Node<'a>, ns: &str, name: &str) -> impl Iterator<Item = Node<'a>> {
    n.children().filter(move |c| c.has_tag_name((ns, name)))
}

pub fn text(n: Node) -> String {
    let all = n.descendants().filter(|d| d.is_text());
    all.filter_map(|d| d.text()).collect()
}

/// Which properties are wanted: `None` for the usual ones.
pub fn wanted(root: Node) -> Option<Vec<Name>> {
    let p = child(root, DAV, "prop")?;
    let mut seen = HashSet::new();
    let names = p.children().filter(|c| c.is_element()).map(Name::of);
    Some(names.filter(|n| seen.insert(n.clone())).collect())
}

/// Properties to change, with their new text (`None` to remove).
pub fn changes(root: Node) -> Vec<(Name, Option<String>)> {
    let mut out = Vec::new();
    for c in root.children().filter(|c| c.is_element()) {
        let set = match c.tag_name().name() {
            "set" => true,
            "remove" => false,
            _ => continue,
        };
        for p in children(c, DAV, "prop").flat_map(|p| p.children()) {
            if p.is_element() {
                out.push((Name::of(p), set.then(|| text(p))));
            }
        }
    }
    out
}

/// An answer about several resources.
pub struct Multi(String);

impl Multi {
    pub fn new() -> Self {
        let mut s = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus");
        for (p, ns) in PREFIXES {
            s.push_str(&format!(" xmlns:{p}=\"{ns}\""));
        }
        s.push('>');
        Self(s)
    }

    /// The properties of `href` by status. Values are XML.
    pub fn props(&mut self, href: &str, by_status: &[(&str, Vec<(Name, String)>)]) {
        self.0
            .push_str(&format!("<D:response><D:href>{}</D:href>", escape(href)));
        let mut any = false;
        for (i, (status, props)) in by_status.iter().enumerate() {
            // There has to be one.
            let last = i + 1 == by_status.len();
            if props.is_empty() && (any || !last) {
                continue;
            }
            any = true;
            self.0.push_str("<D:propstat><D:prop>");
            for (n, v) in props {
                self.0.push_str(&n.element(v));
            }
            self.0.push_str(&format!(
                "</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"
            ));
        }
        self.0.push_str("</D:response>\n");
    }

    pub fn status(&mut self, href: &str, status: &str) {
        self.0.push_str(&format!(
            "<D:response><D:href>{}</D:href><D:status>HTTP/1.1 {status}</D:status></D:response>\n",
            escape(href)
        ));
    }

    pub fn finish(mut self, sync_token: Option<&str>) -> String {
        if let Some(t) = sync_token {
            self.0
                .push_str(&format!("<D:sync-token>{}</D:sync-token>", escape(t)));
        }
        self.0.push_str("</D:multistatus>\n");
        self.0
    }
}

/// Says which condition a request did not meet.
pub fn error(ns: &str, condition: &str) -> String {
    let e = Name::new(ns, condition).element("");
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"{DAV}\" xmlns:C=\"{CAL}\" xmlns:A=\"{CARD}\">{e}</D:error>\n"
    )
}
