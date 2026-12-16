//! HTML for composed messages: sanitizing what the rich-text editor
//! produced (it can contain anything pasted into it) and deriving the
//! `text/plain` alternative part.

use std::collections::HashSet;

/// Tags the composer's toolbar can produce, plus harmless structure.
const COMPOSE_TAGS: &[&str] = &[
    "a",
    "b",
    "blockquote",
    "br",
    "code",
    "del",
    "div",
    "em",
    "h1",
    "h2",
    "h3",
    "hr",
    "i",
    "li",
    "ol",
    "p",
    "pre",
    "s",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "u",
    "ul",
];

/// Clean HTML written in the composer: only basic formatting survives, links
/// only to http(s) and mailto, no styles, images, scripts or event handlers.
pub fn sanitize(html: &str) -> String {
    let tags: HashSet<&str> = COMPOSE_TAGS.iter().copied().collect();
    ammonia::Builder::default()
        .tags(tags)
        .generic_attributes(HashSet::new())
        .tag_attributes(
            [("a", ["href"].into_iter().collect::<HashSet<_>>())]
                .into_iter()
                .collect(),
        )
        .url_schemes(["http", "https", "mailto"].into_iter().collect())
        .link_rel(Some("noopener noreferrer"))
        .clean(html)
        .to_string()
}

/// Clean a received message's HTML for quoting in a reply or forward. More
/// permissive than [`sanitize`] (tables, inline styles) but still without
/// scripts, forms or remote content.
pub fn sanitize_quoted(html: &str) -> String {
    let mut b = ammonia::Builder::default();
    b.add_generic_attributes(["style", "align", "valign", "width", "height", "bgcolor"])
        .rm_tags(["img"])
        .url_schemes(["http", "https", "mailto"].into_iter().collect())
        .link_rel(Some("noopener noreferrer"));
    b.clean(html).to_string()
}

/// True if the HTML has no visible text (an empty editor).
pub fn is_blank(html: &str) -> bool {
    to_text(html).trim().is_empty()
}

/// Plain-text rendering of (sanitized) HTML: paragraphs and line breaks,
/// list bullets, `> ` for quotes and `text <url>` for links.
pub fn to_text(html: &str) -> String {
    let mut w = TextWriter::default();
    let mut lists: Vec<Option<u32>> = Vec::new(); // None = bullets, Some(n) = numbered
    let mut links: Vec<(Option<String>, usize)> = Vec::new(); // href, text start
    let mut in_pre = false;
    let mut skip = 0usize; // inside <style>/<script>/<head>
    let mut rest = html;

    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix('<') {
            let end = stripped.find('>').unwrap_or(stripped.len());
            let tag = &stripped[..end];
            rest = stripped.get(end + 1..).unwrap_or("");
            if tag.starts_with('!') {
                continue; // comment or doctype
            }
            let closing = tag.starts_with('/');
            let body = tag.trim_start_matches('/').trim_end_matches('/');
            let name = body
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            match (name.as_str(), closing) {
                ("style" | "script" | "head" | "title", false) => skip += 1,
                ("style" | "script" | "head" | "title", true) => skip = skip.saturating_sub(1),
                _ if skip > 0 => {}
                ("br", _) => w.hard_break(),
                ("p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6", _) => w.paragraph(),
                ("div" | "tr" | "table", _) => w.line(),
                ("pre", c) => {
                    in_pre = !c;
                    w.line();
                }
                ("hr", _) => {
                    w.line();
                    w.text("----------");
                    w.line();
                }
                ("td" | "th", true) => w.text("\t"),
                ("blockquote", false) => {
                    w.line();
                    w.depth += 1;
                }
                ("blockquote", true) => {
                    w.line();
                    w.depth = w.depth.saturating_sub(1);
                }
                ("ul", false) => {
                    w.line();
                    lists.push(None);
                }
                ("ol", false) => {
                    w.line();
                    lists.push(Some(0));
                }
                ("ul" | "ol", true) => {
                    lists.pop();
                    w.line();
                }
                ("li", false) => {
                    w.line();
                    let indent = "  ".repeat(lists.len().saturating_sub(1));
                    let bullet = match lists.last_mut() {
                        Some(Some(n)) => {
                            *n += 1;
                            format!("{indent}{n}. ")
                        }
                        _ => format!("{indent}- "),
                    };
                    w.text(&bullet);
                }
                ("a", false) => links.push((attr(body, "href"), w.out.len())),
                ("a", true) => {
                    if let Some((Some(href), start)) = links.pop() {
                        let shown = w.out[start.min(w.out.len())..].trim().to_string();
                        let target = href.strip_prefix("mailto:").unwrap_or(&href);
                        if !shown.is_empty() && shown != target && shown != href {
                            w.text(&format!(" <{target}>"));
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let end = rest.find('<').unwrap_or(rest.len());
        let raw = &rest[..end];
        rest = &rest[end..];
        if skip > 0 {
            continue;
        }
        let text = decode_entities(raw);
        if in_pre {
            for (i, l) in text.split('\n').enumerate() {
                if i > 0 {
                    w.hard_break();
                }
                w.text(l);
            }
        } else {
            let t = collapse_ws(&text, w.at_line_start());
            w.text(&t);
        }
    }
    tidy(&w.out)
}

/// Builds plain text line by line, prefixing quoted lines with `>`.
#[derive(Default)]
struct TextWriter {
    out: String,
    depth: usize,
    /// The current line has content (beyond its quote prefix).
    dirty: bool,
}

impl TextWriter {
    fn at_line_start(&self) -> bool {
        !self.dirty
    }

    fn text(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if !self.dirty {
            if self.depth > 0 {
                self.out.push_str(&">".repeat(self.depth));
                self.out.push(' ');
            }
            self.dirty = true;
        }
        self.out.push_str(s);
    }

    /// End the current line if it has content.
    fn line(&mut self) {
        if self.dirty {
            self.out.push('\n');
            self.dirty = false;
        }
    }

    /// `<br>`: always ends a line, even an empty one.
    fn hard_break(&mut self) {
        if !self.dirty && self.depth > 0 {
            self.out.push_str(&">".repeat(self.depth));
        }
        self.out.push('\n');
        self.dirty = false;
    }

    /// End the line and leave one empty line (paragraph spacing).
    fn paragraph(&mut self) {
        self.line();
        if !self.out.is_empty() && !self.out.ends_with("\n\n") {
            self.out.push('\n');
        }
    }
}

fn tidy(s: &str) -> String {
    let mut out = String::new();
    let mut blank = 0;
    for line in s.trim_matches('\n').lines() {
        let l = line.trim_end();
        if l.trim_start_matches('>').is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn collapse_ws(s: &str, at_line_start: bool) -> String {
    let mut out = String::new();
    let mut ws = at_line_start;
    for c in s.chars() {
        if c.is_whitespace() && c != '\u{a0}' {
            if !ws {
                out.push(' ');
                ws = true;
            }
        } else {
            out.push(if c == '\u{a0}' { ' ' } else { c });
            ws = false;
        }
    }
    out
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let pos = lower.find(&format!("{name}="))?;
    let v = &tag[pos + name.len() + 1..];
    let v = match v.chars().next()? {
        q @ ('"' | '\'') => v[1..].split(q).next()?,
        _ => v.split(|c: char| c.is_whitespace()).next()?,
    };
    Some(decode_entities(v))
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find(';').filter(|e| *e <= 10);
        let decoded = end.and_then(|e| {
            let ent = &rest[1..e];
            let c = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => ent
                    .strip_prefix("#x")
                    .or_else(|| ent.strip_prefix("#X"))
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                    .and_then(char::from_u32),
            }?;
            Some((c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_removes_dangerous_content() {
        let dirty = r#"<p onclick="x()" style="color:red">Hi <b>there</b><script>alert(1)</script></p>
<a href="javascript:alert(1)">bad</a> <a href="https://ex.org" target="_top">good</a>
<img src="https://tracker.test/x.gif"><iframe src="https://ex.org"></iframe>"#;
        let clean = sanitize(dirty);
        assert!(clean.contains("<p>Hi <b>there</b></p>"), "{clean}");
        assert!(!clean.contains("script") && !clean.contains("onclick"));
        assert!(!clean.contains("style") && !clean.contains("img") && !clean.contains("iframe"));
        assert!(!clean.contains("javascript"));
        assert!(
            clean.contains(r#"<a href="https://ex.org" rel="noopener noreferrer">good</a>"#),
            "{clean}"
        );
    }

    #[test]
    fn quoted_keeps_tables_drops_images() {
        let q = sanitize_quoted(
            r#"<table><tr><td style="color:red">x</td></tr></table><img src="https://t/x"><form><input></form>"#,
        );
        assert!(q.contains("<td style=\"color:red\">x</td>"), "{q}");
        assert!(!q.contains("img") && !q.contains("input"));
    }

    #[test]
    fn text_alternative() {
        let html = "<div>Hello <b>Bob</b>,</div><div><br></div><ul><li>one</li><li>two</li></ul>\
                    <ol><li>first</li><li>second</li></ol><p>See <a href=\"https://ex.org/a?b=1&amp;c=2\">the page</a> \
                    and <a href=\"https://ex.org\">https://ex.org</a>.</p>\
                    <blockquote><div>old text</div><blockquote>older</blockquote></blockquote><div>bye&nbsp;now &lt;3</div>";
        let t = to_text(html);
        assert_eq!(
            t,
            "Hello Bob,\n\n- one\n- two\n1. first\n2. second\n\nSee the page <https://ex.org/a?b=1&c=2> and https://ex.org.\n\n> old text\n>> older\nbye now <3\n"
        );
        assert!(is_blank("<div><br></div>"));
        assert!(!is_blank("<div>x</div>"));
    }
}
