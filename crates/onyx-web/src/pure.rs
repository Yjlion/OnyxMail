//! Browser-independent logic of the web client (unit-tested natively).

/// Client-side routes (`location.hash`).
#[derive(Clone, Debug, PartialEq)]
pub enum Route {
    Login,
    Signup(String),
    Mail {
        mailbox: Option<i64>,
        msg: Option<i64>,
    },
    Settings,
    Admin,
}

impl Route {
    pub fn parse(hash: &str) -> Self {
        let parts: Vec<&str> = hash
            .trim_start_matches('#')
            .split('/')
            .filter(|p| !p.is_empty())
            .collect();
        match parts.as_slice() {
            ["signup", token] => Route::Signup(token.to_string()),
            ["login"] => Route::Login,
            ["settings"] => Route::Settings,
            ["admin"] => Route::Admin,
            ["mail", mb, rest @ ..] => Route::Mail {
                mailbox: mb.parse().ok(),
                msg: rest.first().and_then(|m| m.parse().ok()),
            },
            _ => Route::Mail {
                mailbox: None,
                msg: None,
            },
        }
    }
}

/// Split a recipient field ("a@x, Bob <b@y>; c@z") into bare addresses.
pub fn parse_addrs(s: &str) -> Vec<String> {
    s.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| match (p.rfind('<'), p.rfind('>')) {
            (Some(a), Some(b)) if a < b => p[a + 1..b].trim().to_string(),
            _ => p.to_string(),
        })
        .collect()
}

/// "Alice <a@x>" -> "Alice"; "a@x" -> "a@x".
pub fn display_name(addr: &str) -> String {
    match addr.find('<') {
        Some(i) if i > 0 => addr[..i].trim().trim_matches('"').to_string(),
        _ => addr.trim_matches(['<', '>']).to_string(),
    }
}

/// "Alice <a@x>" -> "a@x".
pub fn bare_addr(addr: &str) -> String {
    parse_addrs(addr).into_iter().next().unwrap_or_default()
}

/// "Re:" / "Fwd:" prefix, unless already present.
pub fn prefixed(prefix: &str, subject: &str) -> String {
    if subject.to_lowercase().starts_with(&prefix.to_lowercase()) {
        subject.to_string()
    } else {
        format!("{prefix} {subject}")
    }
}

/// Quoted reply body.
pub fn quote(date: &str, from: &str, text: &str) -> String {
    let mut q = format!("\n\nOn {date}, {from} wrote:\n");
    for line in text.lines() {
        q.push('>');
        if !line.is_empty() && !line.starts_with('>') {
            q.push(' ');
        }
        q.push_str(line);
        q.push('\n');
    }
    q
}

/// Cc list for "reply all": everyone on To/Cc except us and the primary recipients.
pub fn reply_all_cc(to: &[String], cc: &[String], me: &[String], primary: &str) -> Vec<String> {
    let primary_addrs = parse_addrs(primary);
    let mut seen = std::collections::HashSet::new();
    to.iter()
        .chain(cc.iter())
        .filter(|a| {
            let b = bare_addr(a).to_lowercase();
            !b.is_empty()
                && !me.iter().any(|m| m.eq_ignore_ascii_case(&b))
                && !primary_addrs.iter().any(|x| x.eq_ignore_ascii_case(&b))
                && seen.insert(b)
        })
        .cloned()
        .collect()
}

/// Wrap an HTML body for a sandboxed, script-less `srcdoc` iframe. The page's
/// CSP is inherited by `srcdoc` frames, so remote images, fonts and scripts
/// are blocked; the meta policy makes that explicit.
pub fn frame_doc(html: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:\">\
<meta name=\"referrer\" content=\"no-referrer\"><base target=\"_blank\">\
<style>html,body{{margin:0;padding:14px;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1f2328;background:#fff;overflow-wrap:anywhere}}img{{max-width:100%;height:auto}}</style>\
</head><body>{html}</body></html>"
    )
}

/// Split plain text into `(is_link, text)` runs for http(s) URLs.
pub fn link_spans(text: &str) -> Vec<(bool, &str)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = [rest.find("http://"), rest.find("https://")]
        .into_iter()
        .flatten()
        .min()
    {
        let (before, tail) = rest.split_at(pos);
        if !before.is_empty() {
            out.push((false, before));
        }
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | ')' | ']'))
            .unwrap_or(tail.len());
        let url = tail[..end].trim_end_matches(['.', ',', ';', ':', '!', '?']);
        let url = if url.len() <= "https://".len() {
            &tail[..end]
        } else {
            url
        };
        out.push((true, url));
        rest = &tail[url.len()..];
    }
    if !rest.is_empty() {
        out.push((false, rest));
    }
    out
}

/// Does an HTML body try to load remote resources?
pub fn has_remote_content(html: &str) -> bool {
    let h = html.to_ascii_lowercase();
    [
        "src=\"http",
        "src='http",
        "src=http",
        "url(http",
        "url('http",
        "url(\"http",
        "srcset=",
    ]
    .iter()
    .any(|n| h.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(Route::parse("#/signup/abc"), Route::Signup("abc".into()));
        assert_eq!(Route::parse("#/login"), Route::Login);
        assert_eq!(Route::parse("#/settings"), Route::Settings);
        assert_eq!(Route::parse("#/admin"), Route::Admin);
        assert_eq!(
            Route::parse("#/mail/3/42"),
            Route::Mail {
                mailbox: Some(3),
                msg: Some(42)
            }
        );
        assert_eq!(
            Route::parse("#/mail/3"),
            Route::Mail {
                mailbox: Some(3),
                msg: None
            }
        );
        assert_eq!(
            Route::parse(""),
            Route::Mail {
                mailbox: None,
                msg: None
            }
        );
        assert_eq!(
            Route::parse("#/mail/x/y"),
            Route::Mail {
                mailbox: None,
                msg: None
            }
        );
    }

    #[test]
    fn addresses() {
        assert_eq!(
            parse_addrs("a@x.test, Bob <b@y.test>; c@z.test\n"),
            vec!["a@x.test", "b@y.test", "c@z.test"]
        );
        assert!(parse_addrs(" , ;").is_empty());
        assert_eq!(display_name("\"Alice A\" <a@x>"), "Alice A");
        assert_eq!(display_name("a@x"), "a@x");
        assert_eq!(bare_addr("Bob <b@y>"), "b@y");
    }

    #[test]
    fn replies() {
        assert_eq!(prefixed("Re:", "Hello"), "Re: Hello");
        assert_eq!(prefixed("Re:", "RE: Hello"), "RE: Hello");
        assert_eq!(
            quote("Mon", "A <a@x>", "hi\n> old\n\nbye"),
            "\n\nOn Mon, A <a@x> wrote:\n> hi\n>> old\n>\n> bye\n"
        );
        let to = vec!["Me <me@x>".to_string(), "B <b@x>".to_string()];
        let cc = vec!["c@x".to_string(), "b@X".to_string(), "a@x".to_string()];
        assert_eq!(
            reply_all_cc(&to, &cc, &["me@x".into()], "Alice <a@x>"),
            vec!["B <b@x>", "c@x"]
        );
    }

    #[test]
    fn links() {
        assert_eq!(
            link_spans("see https://ex.org/a. and http://b.test)"),
            vec![
                (false, "see "),
                (true, "https://ex.org/a"),
                (false, ". and "),
                (true, "http://b.test"),
                (false, ")")
            ]
        );
        assert_eq!(link_spans("no links"), vec![(false, "no links")]);
        assert_eq!(link_spans("https://"), vec![(true, "https://")]);
    }

    #[test]
    fn frame() {
        let d = frame_doc("<p>x</p>");
        assert!(d.contains("default-src 'none'"));
        assert!(d.ends_with("<body><p>x</p></body></html>"));
        assert!(has_remote_content("<IMG SRC=\"http://t/p.gif\">"));
        assert!(!has_remote_content(
            "<img src=\"data:image/png;base64,AA\">"
        ));
    }
}
