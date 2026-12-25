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
    Contacts,
    Calendar,
    Scheduled,
    /// A password-protected message for someone outside OnyxMail.
    Secure(String),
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
            ["secure", token] => Route::Secure(token.to_string()),
            ["login"] => Route::Login,
            ["settings"] => Route::Settings,
            ["admin"] => Route::Admin,
            ["scheduled"] => Route::Scheduled,
            ["contacts", ..] => Route::Contacts,
            ["calendar", ..] => Route::Calendar,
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
    // Separators inside a quoted name or <...> do not count.
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut angle) = (0, false, false);
    for (i, c) in s.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '<' if !quoted => angle = true,
            '>' if !quoted => angle = false,
            ',' | ';' | '\n' if !quoted && !angle => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
        .into_iter()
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

/// The address being typed in a recipient field: the text after the last
/// separator, trimmed.
pub fn last_token(field: &str) -> &str {
    field.rsplit([',', ';']).next().unwrap_or("").trim()
}

/// Replace the address being typed with `addr` and start the next one.
pub fn complete_last(field: &str, addr: &str) -> String {
    let head = match field.rfind([',', ';']) {
        Some(i) => format!("{}, ", field[..i].trim_end()),
        None => String::new(),
    };
    format!("{head}{addr}, ")
}

/// `Name <email>`, quoting the name when it has special characters.
pub fn format_addr(name: &str, email: &str) -> String {
    let name = name.trim();
    if name.is_empty() || name.eq_ignore_ascii_case(email) {
        return email.to_string();
    }
    if name.contains([',', ';', '<', '>', '"', '@', '(', ')', ':', '.']) {
        format!("\"{}\" <{email}>", name.replace('"', "'"))
    } else {
        format!("{name} <{email}>")
    }
}

/// Address-book entries (name, email) matching what is being typed: a
/// word of the name or the start of the address (or of its domain), case
/// and accent insensitive. Addresses in `exclude` are skipped.
pub fn match_contacts<'a>(
    entries: &'a [(String, String)],
    query: &str,
    exclude: &[String],
    max: usize,
) -> Vec<&'a (String, String)> {
    let q = fold(query.trim());
    if q.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(u8, &(String, String))> = entries
        .iter()
        .filter(|(_, e)| !exclude.iter().any(|x| x.eq_ignore_ascii_case(e)))
        .filter_map(|entry| {
            let (name, email) = entry;
            let n = fold(name);
            let e = email.to_lowercase();
            let score = if n.starts_with(&q) || e.starts_with(&q) {
                0
            } else if n.split_whitespace().any(|w| w.starts_with(&q))
                || e.split(['@', '.']).any(|w| w.starts_with(&q))
            {
                1
            } else if q.len() >= 3 && (n.contains(&q) || e.contains(&q)) {
                2
            } else {
                return None;
            };
            Some((score, entry))
        })
        .collect();
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.0.to_lowercase().cmp(&b.1.0.to_lowercase()))
    });
    scored.into_iter().take(max).map(|s| s.1).collect()
}

/// Lower-case and strip common accents, for matching.
pub fn fold(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' => 'a',
            'ç' | 'č' | 'ć' => 'c',
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ę' | 'ě' => 'e',
            'ì' | 'í' | 'î' | 'ï' | 'ī' => 'i',
            'ñ' | 'ń' | 'ň' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' => 'o',
            'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' => 'u',
            'ý' | 'ÿ' => 'y',
            'š' | 'ś' | 'ș' => 's',
            'ž' | 'ź' | 'ż' => 'z',
            'ł' => 'l',
            'ř' => 'r',
            'ť' | 'ț' => 't',
            'ď' => 'd',
            'ß' => 's',
            c => c,
        })
        .collect()
}

/// "Re:" / "Fwd:" prefix, unless already present.
pub fn prefixed(prefix: &str, subject: &str) -> String {
    if subject.to_lowercase().starts_with(&prefix.to_lowercase()) {
        subject.to_string()
    } else {
        format!("{prefix} {subject}")
    }
}

/// Quoted reply body. `intro` is the "On …, … wrote:" line.
pub fn quote(intro: &str, text: &str) -> String {
    let mut q = format!("\n\n{intro}\n");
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

/// Escape text for inclusion in HTML.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Plain text as editor HTML: one `<div>` per line, as browsers produce.
pub fn text_to_html(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    text.lines()
        .map(|l| {
            if l.is_empty() {
                "<div><br></div>".to_string()
            } else {
                format!("<div>{}</div>", escape_html(l))
            }
        })
        .collect()
}

/// Rich-text reply body: an empty line to type in, then the quoted original.
/// `original_html` must already be sanitized.
pub fn quote_html(intro: &str, original_html: &str) -> String {
    format!(
        "<div><br></div><div><br></div><div>{}</div><blockquote>{original_html}</blockquote>",
        escape_html(intro)
    )
}

/// Turn what the user typed as a link into a safe target, or `None` for
/// anything other than http(s) or mail addresses.
pub fn link_target(input: &str) -> Option<String> {
    let s = input.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")
    {
        Some(s.to_string())
    } else if lower
        .split_once(':')
        .is_some_and(|(scheme, _)| !scheme.contains(['.', '/', '@']))
    {
        None // another scheme: javascript:, data:, …
    } else if s.contains('@') && !s.contains('/') {
        Some(format!("mailto:{s}"))
    } else {
        Some(format!("https://{s}"))
    }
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

/// Rough password strength for the compose form: 0 (too short) to 3.
pub fn password_strength(pw: &str) -> u8 {
    let n = pw.chars().count();
    if n < 8 {
        return 0;
    }
    let classes = [
        pw.chars().any(|c| c.is_lowercase()),
        pw.chars().any(|c| c.is_uppercase()),
        pw.chars().any(|c| c.is_numeric()),
        pw.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let distinct = pw.chars().collect::<std::collections::HashSet<_>>().len();
    if distinct < 5 {
        return 1;
    }
    match (n, classes) {
        (16.., _) | (12.., 3..) => 3,
        (12.., _) | (8.., 3..) => 2,
        _ => 1,
    }
}

/// The browser and system in a `User-Agent`, such as "Firefox, Linux".
pub fn browser_label(ua: &str) -> String {
    let first =
        |list: &[(&str, &'static str)]| list.iter().find(|(k, _)| ua.contains(k)).map(|(_, v)| *v);
    // Order matters: most browsers also claim to be Chrome or Safari.
    let browser = first(&[
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]);
    let system = first(&[
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS X", "Mac"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(b), Some(s)) => format!("{b}, {s}"),
        (b, s) => b.or(s).unwrap_or("Browser").to_string(),
    }
}

/// How the server names a push subscription.
pub fn push_id(endpoint: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(endpoint)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_labels() {
        for (ua, label) in [
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                "Firefox, Linux",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0",
                "Edge, Windows",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1",
                "Safari, iPhone",
            ),
            ("curl", "Browser"),
        ] {
            assert_eq!(super::browser_label(ua), label);
        }
        assert!(super::push_id("").starts_with("e3b0c442"));
    }

    #[test]
    fn secure_route_and_strength() {
        assert_eq!(
            Route::parse("#/secure/abc_-1"),
            Route::Secure("abc_-1".into())
        );
        assert_eq!(password_strength("short"), 0);
        assert_eq!(password_strength("aaaaaaaaaaaaaaaaaaaa"), 1);
        assert_eq!(password_strength("password"), 1);
        assert_eq!(password_strength("Passw0rd!"), 2);
        assert_eq!(password_strength("blue river 77 bus"), 3);
        assert_eq!(password_strength("Tr0ub4dor&3xyz"), 3);
    }

    #[test]
    fn routes() {
        assert_eq!(Route::parse("#/signup/abc"), Route::Signup("abc".into()));
        assert_eq!(Route::parse("#/login"), Route::Login);
        assert_eq!(Route::parse("#/settings"), Route::Settings);
        assert_eq!(Route::parse("#/admin"), Route::Admin);
        assert_eq!(Route::parse("#/contacts"), Route::Contacts);
        assert_eq!(Route::parse("#/scheduled"), Route::Scheduled);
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
            quote("On Mon, A <a@x> wrote:", "hi\n> old\n\nbye"),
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
    fn link_targets() {
        assert_eq!(
            link_target("https://a.test/x").as_deref(),
            Some("https://a.test/x")
        );
        assert_eq!(link_target("a.test").as_deref(), Some("https://a.test"));
        assert_eq!(
            link_target("a.test:8080/x").as_deref(),
            Some("https://a.test:8080/x")
        );
        assert_eq!(
            link_target("bob@x.test").as_deref(),
            Some("mailto:bob@x.test")
        );
        assert_eq!(link_target("javascript:alert(1)"), None);
        assert_eq!(link_target("data:text/html,x"), None);
        assert_eq!(link_target("a b"), None);
    }

    #[test]
    fn html_helpers() {
        assert_eq!(escape_html("a<b & \"c\""), "a&lt;b &amp; &quot;c&quot;");
        assert_eq!(
            text_to_html("x\n\n<y>"),
            "<div>x</div><div><br></div><div>&lt;y&gt;</div>"
        );
        assert!(
            quote_html("On Mon, A wrote:", "<p>hi</p>")
                .ends_with("<blockquote><p>hi</p></blockquote>")
        );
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

    #[test]
    fn recipient_completion() {
        assert_eq!(last_token("a@x, Bo"), "Bo");
        assert_eq!(last_token("bo"), "bo");
        assert_eq!(last_token("a@x; "), "");
        assert_eq!(complete_last("a@x, Bo", "Bob <b@y>"), "a@x, Bob <b@y>, ");
        assert_eq!(complete_last("bo", "b@y"), "b@y, ");
        assert_eq!(format_addr("Bob", "b@y"), "Bob <b@y>");
        assert_eq!(format_addr("", "b@y"), "b@y");
        assert_eq!(format_addr("Doe, Jane", "j@y"), "\"Doe, Jane\" <j@y>");
        assert_eq!(parse_addrs(&format_addr("Doe, Jane", "j@y")), vec!["j@y"]);

        let book = vec![
            ("Zoë Adams".to_string(), "zoe@ex.test".to_string()),
            ("Bob Stone".to_string(), "bob@stone.test".to_string()),
            ("Ann Bobbins".to_string(), "ann@work.test".to_string()),
            ("Carl".to_string(), "c@globob.test".to_string()),
        ];
        let names =
            |v: Vec<&(String, String)>| v.into_iter().map(|e| e.0.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(match_contacts(&book, "bob", &[], 8)),
            ["Bob Stone", "Ann Bobbins", "Carl"]
        );
        assert_eq!(names(match_contacts(&book, "zoe", &[], 8)), ["Zoë Adams"]);
        assert_eq!(
            names(match_contacts(&book, "work", &[], 8)),
            ["Ann Bobbins"]
        );
        assert_eq!(
            names(match_contacts(&book, "bo", &["bob@stone.test".into()], 8)),
            ["Ann Bobbins"]
        );
        assert!(match_contacts(&book, " ", &[], 8).is_empty());
        assert_eq!(match_contacts(&book, "b", &[], 1).len(), 1);
    }
}
