//! CardDAV and CalDAV: contacts and calendars for address book and calendar
//! apps, on this computer or (over TLS) on phones in the same network.
//!
//! ```text
//! /{address}/                          the user
//! /{address}/addressbooks/contacts/    the address book
//! /{address}/calendars/{id}/           a calendar
//! ```
//!
//! Requests are answered from a copy in memory (see [`store`]); changes go
//! to the server, encrypted and signed, before they are acknowledged.

mod filter;
pub mod store;
mod tls;
mod xml;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use onyx_client::Contact;
use onyx_client::calendar::CalendarInfo;
use onyx_crypto::contact::Version;
use tokio::net::TcpListener;

use crate::cache::Account;
use crate::vault::ct_eq;
use filter::Filter;
use store::{Folder, Item, Store};
use xml::{APPLE, CAL, CARD, CS, DAV, Multi, Name, Node};

pub use tls::acceptor;

const MAX_BODY: usize = 10 * 1024 * 1024;
/// The largest contact or event the server takes, less what encryption adds.
const MAX_ITEM: usize = 700 * 1024;
const CARDS: &str = "contacts";
/// Failed logins allowed from one address in [`WINDOW`].
const MAX_FAILURES: u32 = 20;
const WINDOW: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(60);

type Answer = Response<Full<Bytes>>;

struct Server {
    accounts: Arc<Vec<Arc<Account>>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

/// Serve until the listener fails; with `tls`, over TLS only.
pub async fn run(
    listener: TcpListener,
    accounts: Arc<Vec<Arc<Account>>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) {
    let srv = Arc::new(Server {
        accounts,
        failures: Default::default(),
    });
    // Enough for a few apps; the rest waits.
    let slots = Arc::new(tokio::sync::Semaphore::new(100));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("DAV accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (srv, tls) = (srv.clone(), tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            match tls {
                None => serve(srv, TokioIo::new(sock), peer).await,
                Some(t) => match tokio::time::timeout(TIMEOUT / 4, t.accept(sock)).await {
                    Ok(Ok(s)) => serve(srv, TokioIo::new(s), peer).await,
                    Ok(Err(e)) => tracing::debug!(%peer, "TLS: {e}"),
                    Err(_) => tracing::debug!(%peer, "TLS: timeout"),
                },
            }
        });
    }
}

async fn serve<I>(srv: Arc<Server>, io: I, peer: SocketAddr)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let answer = hyper::service::service_fn(move |req| {
        let srv = srv.clone();
        async move { Ok::<_, Infallible>(srv.handle(req, peer.ip()).await) }
    });
    let r = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .serve_connection(io, answer)
        .await;
    if let Err(e) = r {
        tracing::debug!(%peer, "DAV: {e}");
    }
}

fn answer(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Answer {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    set(&mut r, "content-type", ctype);
    r
}

fn set(r: &mut Answer, name: &'static str, value: &str) {
    if let Ok(v) = value.parse() {
        r.headers_mut().insert(name, v);
    }
}

fn plain(status: StatusCode, text: &str) -> Answer {
    answer(status, "text/plain; charset=utf-8", text.to_string())
}

fn xml_answer(status: StatusCode, body: String) -> Answer {
    answer(status, "application/xml; charset=utf-8", body)
}

fn refused(ns: &str, condition: &str) -> Answer {
    xml_answer(StatusCode::FORBIDDEN, xml::error(ns, condition))
}

/// The server's answer to a change, for the app.
fn failed(e: onyx_client::Error) -> Answer {
    use onyx_client::Error as E;
    tracing::warn!("DAV: {e}");
    let status = match &e {
        E::Http(_) => StatusCode::SERVICE_UNAVAILABLE,
        // This is about the bridge's own login, not the app's.
        E::Api { status: 401, .. } => StatusCode::SERVICE_UNAVAILABLE,
        E::Api { status, .. } => {
            StatusCode::from_u16(*status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    plain(status, &e.to_string())
}

/// What a path is about.
#[derive(Debug, Clone, PartialEq)]
enum Place {
    Root,
    User,
    Books,
    Book,
    Card(String),
    Cals,
    Cal(String),
    Event(String, String),
}

fn decode(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Find out what `path` of `user` is; calendars by the id that belongs to
/// the name an app chose.
fn place(a: &Account, path: &str) -> Option<Place> {
    let parts: Option<Vec<String>> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(decode)
        .collect();
    let parts = parts?;
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    if parts
        .first()
        .is_some_and(|u| !u.eq_ignore_ascii_case(a.address()))
    {
        return None;
    }
    let cal = |n: &str| a.session.calendar_id(n).ok();
    Some(match parts.as_slice() {
        [] => Place::Root,
        [_] => Place::User,
        [_, "addressbooks"] => Place::Books,
        [_, "addressbooks", CARDS] => Place::Book,
        [_, "addressbooks", CARDS, n] => Place::Card(n.to_string()),
        [_, "calendars"] => Place::Cals,
        [_, "calendars", c] => Place::Cal(cal(c)?),
        [_, "calendars", c, n] => Place::Event(cal(c)?, n.to_string()),
        _ => return None,
    })
}

struct Ctx<'a> {
    a: &'a Account,
    s: &'a Store,
}

impl Ctx<'_> {
    fn href(&self, p: &Place) -> String {
        let u = encode(self.a.address());
        match p {
            Place::Root => "/".into(),
            Place::User => format!("/{u}/"),
            Place::Books => format!("/{u}/addressbooks/"),
            Place::Book => format!("/{u}/addressbooks/{CARDS}/"),
            Place::Card(n) => format!("/{u}/addressbooks/{CARDS}/{}", encode(n)),
            Place::Cals => format!("/{u}/calendars/"),
            Place::Cal(c) => format!("/{u}/calendars/{c}/"),
            Place::Event(c, n) => format!("/{u}/calendars/{c}/{}", encode(n)),
        }
    }

    fn folder(&self, p: &Place) -> Option<&Folder> {
        match p {
            Place::Book | Place::Card(_) => Some(&self.s.book),
            Place::Cal(c) | Place::Event(c, _) => self.s.cals.get(c).map(|c| &c.folder),
            _ => None,
        }
    }

    fn item(&self, p: &Place) -> Option<&Item> {
        let (Place::Card(n) | Place::Event(_, n)) = p else {
            return None;
        };
        self.folder(p)?.items.get(n)
    }

    fn exists(&self, p: &Place) -> bool {
        match p {
            Place::Cal(c) => self.s.cals.contains_key(c),
            Place::Card(_) | Place::Event(..) => self.item(p).is_some(),
            _ => true,
        }
    }

    /// What is directly below.
    fn children(&self, p: &Place) -> Vec<Place> {
        match p {
            Place::Root => vec![Place::User],
            Place::User => vec![Place::Books, Place::Cals],
            Place::Books => vec![Place::Book],
            Place::Cals => self.s.cals.keys().cloned().map(Place::Cal).collect(),
            Place::Book | Place::Cal(_) => {
                let names = self.folder(p).into_iter().flat_map(|f| f.items.keys());
                names.map(|n| within(p, n)).collect()
            }
            Place::Card(_) | Place::Event(..) => vec![],
        }
    }

    /// The usual properties, for apps that do not say which they want.
    fn usual(&self, p: &Place) -> Vec<Name> {
        let mut v: Vec<Name> = ["resourcetype", "displayname", "current-user-principal"]
            .iter()
            .map(|n| Name::new(DAV, n))
            .collect();
        for n in [
            "getetag",
            "getcontenttype",
            "getcontentlength",
            "sync-token",
        ] {
            v.push(Name::new(DAV, n));
        }
        v.push(Name::new(CS, "getctag"));
        v.retain(|n| self.prop(p, n, Version::V3).is_some());
        v
    }

    /// The value of a property as XML.
    fn prop(&self, p: &Place, n: &Name, v: Version) -> Option<String> {
        let link = |p: &Place| format!("<D:href>{}</D:href>", xml::escape(&self.href(p)));
        let is_item = matches!(p, Place::Card(_) | Place::Event(..));
        let is_folder = matches!(p, Place::Book | Place::Cal(_));
        let is_cal = matches!(p, Place::Cal(_));
        let cal = match p {
            Place::Cal(c) => self.s.cals.get(c),
            _ => None,
        };
        let token = || {
            self.folder(p)
                .filter(|_| is_folder)
                .map(|f| self.s.token(f))
        };
        Some(match (n.0.as_str(), n.1.as_str()) {
            (DAV, "resourcetype") => match p {
                Place::User => "<D:collection/><D:principal/>".into(),
                Place::Book => "<D:collection/><A:addressbook/>".into(),
                Place::Cal(_) => "<D:collection/><C:calendar/>".into(),
                _ if is_item => String::new(),
                _ => "<D:collection/>".into(),
            },
            (DAV, "displayname") => match p {
                Place::User => xml::escape(self.a.address()),
                Place::Book => "OnyxMail".into(),
                Place::Cal(_) => xml::escape(&cal?.info.name),
                _ => return None,
            },
            (DAV, "current-user-principal" | "principal-URL" | "owner") => link(&Place::User),
            (DAV, "getetag") => format!("&quot;{}&quot;", self.item(p)?.etag),
            (DAV, "getcontenttype") => match p {
                Place::Card(_) => "text/vcard; charset=utf-8".into(),
                Place::Event(..) => "text/calendar; charset=utf-8; component=VEVENT".into(),
                _ => return None,
            },
            (DAV, "getcontentlength") => self.item(p)?.text(Version::V3).len().to_string(),
            (DAV, "sync-token") | (CS, "getctag") => token()?,
            (DAV, "current-user-privilege-set") => ["all", "read", "write", "write-properties"]
                .iter()
                .chain(&["write-content", "bind", "unbind"])
                .map(|p| format!("<D:privilege><D:{p}/></D:privilege>"))
                .collect(),
            (DAV, "supported-report-set") if is_folder => {
                let own = match is_cal {
                    true => ["C:calendar-query", "C:calendar-multiget"],
                    false => ["A:addressbook-query", "A:addressbook-multiget"],
                };
                own.iter()
                    .chain(&["D:sync-collection"])
                    .map(|r| {
                        format!(
                            "<D:supported-report><D:report><{r}/></D:report></D:supported-report>"
                        )
                    })
                    .collect()
            }
            (CARD, "addressbook-home-set") => link(&Place::Books),
            (CARD, "supported-address-data") if *p == Place::Book => ["3.0", "4.0"]
                .iter()
                .map(|v| {
                    format!("<A:address-data-type content-type=\"text/vcard\" version=\"{v}\"/>")
                })
                .collect(),
            (CARD, "address-data") if matches!(p, Place::Card(_)) => {
                xml::escape(&self.item(p)?.text(v))
            }
            (CARD, "max-resource-size") if *p == Place::Book => MAX_ITEM.to_string(),
            (CAL, "max-resource-size") if is_cal => MAX_ITEM.to_string(),
            (CAL, "calendar-home-set") => link(&Place::Cals),
            (CAL, "calendar-user-address-set") if *p == Place::User => {
                let mine = &self.a.session.account.addresses;
                mine.iter()
                    .map(|a| format!("<D:href>mailto:{}</D:href>", xml::escape(a)))
                    .collect()
            }
            (CAL, "supported-calendar-component-set") if is_cal => {
                "<C:comp name=\"VEVENT\"/>".into()
            }
            (CAL, "supported-calendar-data") if is_cal => {
                "<C:calendar-data content-type=\"text/calendar\" version=\"2.0\"/>".into()
            }
            (CAL, "calendar-data") if matches!(p, Place::Event(..)) => {
                xml::escape(&self.item(p)?.text(v))
            }
            (APPLE, "calendar-color") => xml::escape(&cal?.info.color),
            _ => return None,
        })
    }

    fn write(&self, m: &mut Multi, p: &Place, names: &Option<Vec<Name>>, v: Version) {
        let usual;
        let names = match names {
            Some(n) => n,
            None => {
                usual = self.usual(p);
                &usual
            }
        };
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for n in names {
            match self.prop(p, n, v) {
                Some(x) => found.push((n.clone(), x)),
                None => missing.push((n.clone(), String::new())),
            }
        }
        m.props(
            &self.href(p),
            &[("200 OK", found), ("404 Not Found", missing)],
        );
    }

    /// Answer a REPORT on an address book or calendar.
    fn report(&self, p: &Place, root: Node) -> Answer {
        let Some(folder) = self.folder(p) else {
            return refused(DAV, "supported-report");
        };
        let coll = match p {
            Place::Card(_) => Place::Book,
            Place::Event(c, _) => Place::Cal(c.clone()),
            p => p.clone(),
        };
        let names = xml::wanted(root);
        let mut version = Version::V3;
        if let Some(d) =
            xml::child(root, DAV, "prop").and_then(|x| xml::child(x, CARD, "address-data"))
            && d.attribute("version") == Some("4.0")
        {
            version = Version::V4;
        }
        let mut m = Multi::new();
        let mut token = None;
        match (root.tag_name().namespace(), root.tag_name().name()) {
            (Some(CARD), "addressbook-multiget") | (Some(CAL), "calendar-multiget") => {
                for h in xml::children(root, DAV, "href") {
                    let href = xml::text(h);
                    let href = href.trim();
                    // Perhaps a whole URL.
                    let path = match href.split_once("://") {
                        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
                        None => href,
                    };
                    match place(self.a, path) {
                        Some(x) if self.item(&x).is_some() => {
                            self.write(&mut m, &x, &names, version)
                        }
                        _ => m.status(href, "404 Not Found"),
                    }
                }
            }
            (Some(CARD), "addressbook-query") if coll == Place::Book => {
                let f = Filter::cards(root);
                for (n, i) in &folder.items {
                    if f.matches_card(&i.text(Version::V3)) {
                        self.write(&mut m, &within(&coll, n), &names, version);
                    }
                }
            }
            (Some(CAL), "calendar-query") if coll != Place::Book => {
                let f = Filter::events(root);
                let home = store::home();
                for (n, i) in &folder.items {
                    if f.matches_event(&i.text(Version::V3), &home) {
                        self.write(&mut m, &within(&coll, n), &names, version);
                    }
                }
            }
            (Some(DAV), "sync-collection") => {
                let since = xml::child(root, DAV, "sync-token").map(xml::text);
                let since = since.map(|s| s.trim().to_string()).unwrap_or_default();
                if since.is_empty() {
                    for n in folder.items.keys() {
                        self.write(&mut m, &within(&coll, n), &names, version);
                    }
                } else {
                    let changes = self.s.read_token(&since).and_then(|r| folder.since(r));
                    let Some((changed, gone)) = changes else {
                        return refused(DAV, "valid-sync-token");
                    };
                    for n in changed {
                        self.write(&mut m, &within(&coll, n), &names, version);
                    }
                    for n in gone {
                        m.status(&self.href(&within(&coll, n)), "404 Not Found");
                    }
                }
                token = Some(self.s.token(folder));
            }
            _ => return refused(DAV, "supported-report"),
        }
        xml_answer(StatusCode::MULTI_STATUS, m.finish(token.as_deref()))
    }
}

/// A file in a collection.
fn within(p: &Place, name: &str) -> Place {
    match p {
        Place::Cal(c) => Place::Event(c.clone(), name.into()),
        _ => Place::Card(name.into()),
    }
}

/// Whether a list of version tags from an app has this one.
fn has_tag(list: &str, tag: Option<&str>) -> bool {
    let Some(tag) = tag else { return false };
    list.split(',').any(|t| {
        let t = t.trim();
        t == "*" || t.trim_start_matches("W/").trim_matches('"') == tag
    })
}

/// `#rrggbb`, from what an app sends (Apple adds transparency).
fn color(v: &str) -> Option<String> {
    let c = v.trim().get(..7)?.to_lowercase();
    let ok = c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some(c)
}

const DEFAULT_COLOR: &str = "#5b4bdb";

/// Apply new properties to a calendar's name and colour. Returns which
/// were taken and which cannot be set.
fn take_props(
    info: &mut CalendarInfo,
    changes: Vec<(Name, Option<String>)>,
) -> [Vec<(Name, String)>; 2] {
    let (mut ok, mut no) = (Vec::new(), Vec::new());
    for (n, v) in changes {
        let v = v.unwrap_or_default();
        let done = match (n.0.as_str(), n.1.as_str()) {
            (DAV, "displayname") if !v.trim().is_empty() => {
                info.name = v.trim().chars().take(200).collect();
                true
            }
            (APPLE, "calendar-color") => {
                info.color = color(&v).unwrap_or_else(|| DEFAULT_COLOR.into());
                true
            }
            _ => false,
        };
        if done { &mut ok } else { &mut no }.push((n, String::new()));
    }
    [ok, no]
}

impl Server {
    /// The account an app logs in to.
    fn login(&self, req: &Request<Incoming>, ip: IpAddr) -> Result<Arc<Account>, Answer> {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, (_, t)| t.elapsed() < WINDOW);
        if failures.get(&ip).is_some_and(|(n, _)| *n >= MAX_FAILURES) {
            let mut r = plain(StatusCode::TOO_MANY_REQUESTS, "too many failed logins");
            set(&mut r, "retry-after", "300");
            return Err(r);
        }
        let mut challenge = plain(StatusCode::UNAUTHORIZED, "use the bridge password");
        set(
            &mut challenge,
            "www-authenticate",
            "Basic realm=\"OnyxMail bridge\", charset=\"UTF-8\"",
        );
        let Some(h) = req.headers().get("authorization") else {
            return Err(challenge);
        };
        let given = h
            .to_str()
            .ok()
            .and_then(|h| h.split_once(' '))
            .filter(|(k, _)| k.eq_ignore_ascii_case("basic"))
            .and_then(|(_, v)| {
                base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .ok()
            })
            .and_then(|v| String::from_utf8(v).ok());
        let found = given.as_deref().and_then(|g| {
            let (user, pass) = g.split_once(':')?;
            self.accounts.iter().find(|a| {
                a.address().eq_ignore_ascii_case(user.trim()) && ct_eq(&a.bridge_password, pass)
            })
        });
        if let Some(a) = found {
            return Ok(a.clone());
        }
        // Apps on this computer all come from one address: one with an old
        // password must not lock out the others.
        if !ip.is_loopback() {
            failures.entry(ip).or_insert((0, Instant::now())).0 += 1;
        }
        tracing::warn!(%ip, "DAV: wrong user name or password");
        Err(challenge)
    }

    async fn handle(&self, req: Request<Incoming>, ip: IpAddr) -> Answer {
        let method = req.method().as_str().to_string();
        let path = req.uri().path().to_string();
        let mut r = match self.answer(req, ip).await {
            Ok(r) | Err(r) => r,
        };
        set(
            &mut r,
            "dav",
            "1, 3, access-control, calendar-access, addressbook, extended-mkcol",
        );
        set(&mut r, "x-content-type-options", "nosniff");
        set(&mut r, "cache-control", "no-store");
        if method == "HEAD" {
            *r.body_mut() = Full::default();
        }
        tracing::debug!("DAV {method} {path}: {}", r.status());
        r
    }

    async fn answer(&self, req: Request<Incoming>, ip: IpAddr) -> Result<Answer, Answer> {
        const ALLOW: &str =
            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, REPORT, MKCALENDAR, MKCOL";
        let path = req.uri().path().to_string();
        if path.starts_with("/.well-known/") {
            let mut r = plain(StatusCode::MOVED_PERMANENTLY, "");
            set(&mut r, "location", "/");
            return Ok(r);
        }
        let a = self.login(&req, ip)?;
        let method = req.method().as_str().to_string();
        let header = |n: &str| {
            let v = req.headers().get(n).and_then(|v| v.to_str().ok());
            v.map(str::to_string)
        };
        let deep = header("depth").is_none_or(|d| d.trim() != "0");
        let (if_match, if_none) = (header("if-match"), header("if-none-match"));
        let accept = header("accept").unwrap_or_default().replace(' ', "");
        let version = match accept.contains("version=4.0") {
            true => Version::V4,
            false => Version::V3,
        };
        if method == "OPTIONS" {
            let mut r = plain(StatusCode::OK, "");
            set(&mut r, "allow", ALLOW);
            return Ok(r);
        }
        let not_found = || plain(StatusCode::NOT_FOUND, "not found");
        let p = place(&a, &path).ok_or_else(not_found)?;

        let body = Limited::new(req.into_body(), MAX_BODY).collect();
        let body = match tokio::time::timeout(TIMEOUT, body).await {
            Ok(Ok(b)) => b.to_bytes(),
            _ => {
                return Err(plain(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too large, or too slow",
                ));
            }
        };
        let text = std::str::from_utf8(&body)
            .map_err(|_| plain(StatusCode::BAD_REQUEST, "not UTF-8"))?
            .trim_start_matches('\u{feff}');

        if matches!(method.as_str(), "GET" | "HEAD" | "PROPFIND" | "REPORT") {
            let s = a.dav.read().await;
            if !s.is_loaded() {
                return Err(not_ready());
            }
            let c = Ctx { a: &a, s: &s };
            if !c.exists(&p) {
                return Err(not_found());
            }
            if matches!(method.as_str(), "GET" | "HEAD") {
                let Some(i) = c.item(&p) else {
                    return Ok(plain(StatusCode::OK, "OnyxMail bridge: CardDAV and CalDAV"));
                };
                let mut r = plain(StatusCode::OK, "");
                let same = if_none.is_some_and(|t| has_tag(&t, Some(&i.etag)));
                if same {
                    *r.status_mut() = StatusCode::NOT_MODIFIED;
                } else {
                    *r.body_mut() = Full::new(i.text(version).into());
                }
                let ctype = c.prop(&p, &Name::new(DAV, "getcontenttype"), version);
                set(&mut r, "content-type", &ctype.unwrap_or_default());
                set(&mut r, "etag", &format!("\"{}\"", i.etag));
                return Ok(r);
            }
            let doc = match text.trim().is_empty() {
                true if method == "PROPFIND" => None,
                _ => Some(read_xml(text)?),
            };
            return Ok(match &doc {
                Some(d) if method == "REPORT" => c.report(&p, d.root_element()),
                _ => {
                    let names = doc.as_ref().and_then(|d| xml::wanted(d.root_element()));
                    let mut m = Multi::new();
                    c.write(&mut m, &p, &names, version);
                    if deep {
                        for x in c.children(&p) {
                            c.write(&mut m, &x, &names, version);
                        }
                    }
                    xml_answer(StatusCode::MULTI_STATUS, m.finish(None))
                }
            });
        }

        // The rest are changes. First see what others changed, so that
        // nobody's work is overwritten unseen.
        let lock = a.lock_dav().await;
        a.sync_dav_locked(&lock).await.map_err(failed)?;
        let mut s = a.dav.write().await;
        let ctx = Ctx { a: &a, s: &s };
        let exists = ctx.exists(&p);
        let tag = ctx.item(&p).map(|i| i.etag.clone());
        let href = ctx.href(&p);
        if if_match.is_some_and(|t| !has_tag(&t, tag.as_deref()))
            || if_none.is_some_and(|t| has_tag(&t, tag.as_deref()))
        {
            return Err(plain(StatusCode::PRECONDITION_FAILED, "changed meanwhile"));
        }
        let done = |new: bool| match new {
            true => plain(StatusCode::CREATED, ""),
            false => {
                let mut r = plain(StatusCode::NO_CONTENT, "");
                r.headers_mut().remove("content-type");
                r
            }
        };
        let r = match (method.as_str(), &p) {
            ("PUT", Place::Card(n)) => {
                check_file(n, text)?;
                let mut v = Contact::from_vcf(text);
                if v.len() != 1 {
                    return Err(refused(CARD, "valid-address-data"));
                }
                let c = v.remove(0);
                if s.book.by_uid(&c.uid).is_some_and(|x| x != n) {
                    return Err(refused(CARD, "no-uid-conflict"));
                }
                s.save_contact(&a.session, n, c).await.map_err(failed)?;
                done(!exists)
            }
            ("PUT", Place::Event(c, n)) => {
                check_file(n, text)?;
                let Some(cal) = s.cals.get(c) else {
                    return Err(plain(StatusCode::CONFLICT, "there is no such calendar"));
                };
                let events = store::read_events(text).map_err(|e| {
                    tracing::info!("DAV: refused an event: {e}");
                    let only_events = !text.contains("BEGIN:VEVENT");
                    let why = match only_events {
                        true => "supported-calendar-component",
                        false => "valid-calendar-data",
                    };
                    refused(CAL, why)
                })?;
                let other = cal.folder.by_uid(&events[0].uid);
                if other.is_some_and(|x| x != n) {
                    return Err(refused(CAL, "no-uid-conflict"));
                }
                let r = s.save_events(&a.session, c, n, events).await;
                r.map_err(failed)?;
                done(!exists)
            }
            ("DELETE", _) if !exists => return Err(not_found()),
            ("DELETE", Place::Card(n)) => {
                s.delete_contact(&a.session, n).await.map_err(failed)?;
                done(false)
            }
            ("DELETE", Place::Event(c, n)) => {
                let r = s.delete_events(&a.session, c, n).await;
                r.map_err(failed)?;
                done(false)
            }
            ("DELETE", Place::Cal(c)) => {
                s.delete_calendar(&a.session, c).await.map_err(failed)?;
                done(false)
            }
            ("MKCALENDAR" | "MKCOL", Place::Cal(c)) => {
                if exists {
                    return Err(refused(DAV, "resource-must-be-null"));
                }
                let changes = match text.trim().is_empty() {
                    true => vec![],
                    false => xml::changes(read_xml(text)?.root_element()),
                };
                if method == "MKCOL" && !text.contains(CAL) {
                    // Only calendars can be made, no address books.
                    return Err(refused(DAV, "valid-resourcetype"));
                }
                let name = path.trim_end_matches('/').rsplit('/').next();
                let name = name.and_then(decode).unwrap_or_default();
                let mut info = CalendarInfo {
                    name,
                    color: DEFAULT_COLOR.into(),
                };
                take_props(&mut info, changes);
                let r = s.save_calendar(&a.session, c, info).await;
                r.map_err(failed)?;
                done(true)
            }
            ("PROPPATCH", _) if !exists => return Err(not_found()),
            ("PROPPATCH", _) => {
                let doc = read_xml(text)?;
                let changes = xml::changes(doc.root_element());
                let mut m = Multi::new();
                let have = match &p {
                    Place::Cal(c) => s.cals.get(c).map(|x| (c, x.info.clone())),
                    _ => None,
                };
                let [ok, no] = match have {
                    Some((c, old)) => {
                        let mut info = old.clone();
                        let r = take_props(&mut info, changes);
                        if info != old {
                            let r = s.save_calendar(&a.session, c, info).await;
                            r.map_err(failed)?;
                        }
                        r
                    }
                    None => {
                        let no = changes.into_iter().map(|(n, _)| (n, String::new()));
                        [vec![], no.collect()]
                    }
                };
                m.props(&href, &[("200 OK", ok), ("403 Forbidden", no)]);
                xml_answer(StatusCode::MULTI_STATUS, m.finish(None))
            }
            _ => {
                let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "");
                set(&mut r, "allow", ALLOW);
                return Err(r);
            }
        };
        drop(s);
        a.dav_changed();
        Ok(r)
    }
}

fn not_ready() -> Answer {
    let mut r = plain(StatusCode::SERVICE_UNAVAILABLE, "not synchronised yet");
    set(&mut r, "retry-after", "30");
    r
}

fn read_xml(text: &str) -> Result<roxmltree::Document<'_>, Answer> {
    roxmltree::Document::parse(text).map_err(|e| plain(StatusCode::BAD_REQUEST, &e.to_string()))
}

fn check_file(name: &str, text: &str) -> Result<(), Answer> {
    if !store::valid_name(name) {
        return Err(plain(StatusCode::BAD_REQUEST, "bad file name"));
    }
    if text.len() > MAX_ITEM {
        return Err(plain(StatusCode::PAYLOAD_TOO_LARGE, "too large"));
    }
    Ok(())
}
