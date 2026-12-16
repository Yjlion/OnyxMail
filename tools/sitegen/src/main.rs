//! Static site generator for GitHub Pages.
//!
//! `cargo run -p onyx-sitegen -- <out-dir>` (from the repository root):
//! - copies `site/` (landing page) and the screenshots,
//! - renders every `doc/*.md` into `docs/<name>.html` with a navigation
//!   sidebar, heading anchors, and links rewritten for the site.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd, html};

const REPO: &str = "https://github.com/Yjlion/OnyxMail";

/// Navigation order; files not listed are appended alphabetically.
const ORDER: &[&str] = &[
    "README",
    "installation",
    "dns",
    "tls-letsencrypt",
    "configuration",
    "admin",
    "backup",
    "lmtp",
    "web-client",
    "bridge",
    "security",
    "architecture",
    "api",
    "development",
];

struct Doc {
    stem: String,
    title: String,
    markdown: String,
}

/// GitHub-style heading anchor.
pub fn slug(text: &str) -> String {
    let mut s = String::new();
    for c in text.trim().to_lowercase().chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            s.push(c);
        } else if c == ' ' {
            s.push('-');
        }
    }
    s
}

/// Rewrite a link from the markdown sources to its place on the site.
pub fn rewrite_link(url: &str) -> String {
    if url.contains("://") || url.starts_with('#') || url.starts_with("mailto:") {
        return url.to_string();
    }
    if let Some(rest) = url.strip_prefix("../screenshot/") {
        return format!("../screenshots/{rest}");
    }
    if let Some(rest) = url.strip_prefix("../") {
        return format!("{REPO}/blob/main/{rest}");
    }
    let (path, frag) = match url.split_once('#') {
        Some((p, f)) => (p, format!("#{f}")),
        None => (url, String::new()),
    };
    match path.strip_suffix(".md") {
        Some("README") => format!("index.html{frag}"),
        Some(stem) => format!("{stem}.html{frag}"),
        None => url.to_string(),
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Markdown to HTML with heading ids and rewritten links/images. Also
/// rewrites `src=` of raw `<img>` tags.
pub fn render(markdown: &str) -> String {
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
    let mut out_events: Vec<Event> = Vec::new();
    let mut heading: Option<(HeadingLevel, Vec<Event>)> = None;
    for ev in Parser::new_ext(markdown, opts) {
        let ev = match ev {
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => Event::Start(Tag::Link {
                link_type,
                dest_url: rewrite_link(&dest_url).into(),
                title,
                id,
            }),
            Event::Start(Tag::Image {
                link_type,
                dest_url,
                title,
                id,
            }) => Event::Start(Tag::Image {
                link_type,
                dest_url: rewrite_link(&dest_url).into(),
                title,
                id,
            }),
            Event::Html(h) | Event::InlineHtml(h) if h.contains("src=\"../screenshot/") => {
                Event::Html(
                    h.replace("src=\"../screenshot/", "src=\"../screenshots/")
                        .into(),
                )
            }
            e => e,
        };
        match (&mut heading, ev) {
            (None, Event::Start(Tag::Heading { level, .. })) => heading = Some((level, vec![])),
            (Some(_), Event::End(TagEnd::Heading(_))) => {
                let (level, inner) = heading.take().unwrap();
                let text: String = inner
                    .iter()
                    .filter_map(|e| match e {
                        Event::Text(t) | Event::Code(t) => Some(t.to_string()),
                        _ => None,
                    })
                    .collect();
                let mut inner_html = String::new();
                html::push_html(&mut inner_html, inner.into_iter());
                let id = slug(&text);
                out_events.push(Event::Html(
                    format!(
                        "<{level} id=\"{id}\"><a class=\"anchor\" href=\"#{id}\" aria-hidden=\"true\">#</a>{inner_html}</{level}>\n"
                    )
                    .into(),
                ));
            }
            (Some((_, inner)), e) => inner.push(e),
            (None, e) => out_events.push(e),
        }
    }
    let mut out = String::new();
    html::push_html(&mut out, out_events.into_iter());
    // Wide tables scroll instead of overflowing on phones.
    out.replace("<table>", "<div class=\"table-wrap\"><table>")
        .replace("</table>", "</table></div>")
}

fn title_of(markdown: &str) -> String {
    markdown
        .lines()
        .find_map(|l| l.strip_prefix("# "))
        .unwrap_or("OnyxMail")
        .trim()
        .to_string()
}

fn load_docs(dir: &Path) -> Result<Vec<Doc>> {
    let mut docs: Vec<Doc> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "md"))
        .map(|p| {
            let markdown = std::fs::read_to_string(&p)?;
            Ok(Doc {
                stem: p.file_stem().unwrap().to_string_lossy().into_owned(),
                title: title_of(&markdown),
                markdown,
            })
        })
        .collect::<Result<_>>()?;
    let rank = |s: &str| ORDER.iter().position(|o| *o == s).unwrap_or(ORDER.len());
    docs.sort_by(|a, b| (rank(&a.stem), &a.stem).cmp(&(rank(&b.stem), &b.stem)));
    Ok(docs)
}

fn page(doc: &Doc, docs: &[Doc]) -> String {
    let mut nav = String::new();
    for d in docs {
        let href = rewrite_link(&format!("{}.md", d.stem));
        let label = if d.stem == "README" {
            "Overview"
        } else {
            &d.title
        };
        let _ = writeln!(
            nav,
            "<a href=\"{href}\"{}>{}</a>",
            if d.stem == doc.stem {
                " class=\"active\""
            } else {
                ""
            },
            escape(label)
        );
    }
    let source = format!("{REPO}/blob/main/doc/{}.md", doc.stem);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · OnyxMail docs</title>
<link rel="icon" href="../icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="../style.css">
</head>
<body class="docs">
<header class="topbar">
  <a class="brand" href="../index.html"><img src="../icon.svg" alt="" width="28" height="28"> OnyxMail</a>
  <nav><a href="index.html">Docs</a><a href="{REPO}/releases">Download</a><a href="{REPO}">GitHub</a></nav>
</header>
<div class="docs-layout">
  <details class="docs-nav" open><summary>Documentation</summary><nav>
{nav}  </nav></details>
  <main class="prose">
{body}
<p class="edit"><a href="{source}">View or edit this page on GitHub</a></p>
  </main>
</div>
</body>
</html>
"#,
        title = escape(&doc.title),
        body = render(&doc.markdown),
    )
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from).with_context(|| format!("reading {}", from.display()))? {
        let e = e?;
        let dest = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &dest)?;
        } else {
            std::fs::copy(e.path(), dest)?;
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let out = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "_site".into()));
    let root = PathBuf::from(".");
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    copy_dir(&root.join("site"), &out)?;
    copy_dir(&root.join("screenshot"), &out.join("screenshots"))?;
    std::fs::copy(
        root.join("crates/onyx-web/static/icon.svg"),
        out.join("icon.svg"),
    )?;
    let docs = load_docs(&root.join("doc"))?;
    std::fs::create_dir_all(out.join("docs"))?;
    for d in &docs {
        let name = rewrite_link(&format!("{}.md", d.stem));
        std::fs::write(out.join("docs").join(name), page(d, &docs))?;
    }
    // GitHub Pages: serve files as-is.
    std::fs::write(out.join(".nojekyll"), "")?;
    println!(
        "site written to {} ({} doc pages)",
        out.display(),
        docs.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_anchors() {
        assert_eq!(
            rewrite_link("configuration.md#acme"),
            "configuration.html#acme"
        );
        assert_eq!(rewrite_link("README.md"), "index.html");
        assert_eq!(
            rewrite_link("../screenshot/inbox.png"),
            "../screenshots/inbox.png"
        );
        assert_eq!(
            rewrite_link("../crates/onyx-proto/src/lib.rs"),
            "https://github.com/Yjlion/OnyxMail/blob/main/crates/onyx-proto/src/lib.rs"
        );
        assert_eq!(rewrite_link("https://x.test/a.md"), "https://x.test/a.md");
        assert_eq!(slug("TLS and Let's Encrypt"), "tls-and-lets-encrypt");
        assert_eq!(
            slug("`[acme]`: automatic certificates"),
            "acme-automatic-certificates"
        );
        let h = render("## Adding users\n\nSee [dns](dns.md).\n\n|a|b|\n|-|-|\n|1|2|\n");
        assert!(h.contains("<h2 id=\"adding-users\">"), "{h}");
        assert!(h.contains("href=\"dns.html\""));
        assert!(h.contains("<div class=\"table-wrap\"><table>"));
    }
}
