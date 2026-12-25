//! Contacts and calendars through the bridge: real server, real bridge,
//! requests as address book and calendar apps make them.

use std::sync::Arc;
use std::time::Duration;

use onyx_bridge::cache::Account;
use onyx_bridge::dav;
use onyx_bridge::vault::Vault;
use onyx_calendar::Event;
use onyx_client::{Client, Session};
use onyx_server::{config::Config, server, store};
use reqwest::{Method, StatusCode};
use tokio::net::TcpListener;

const PASS: &str = "bridge-pass";

struct Dav {
    http: reqwest::Client,
    base: String,
}

struct Reply {
    status: StatusCode,
    etag: String,
    text: String,
}

impl Dav {
    async fn send(&self, m: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut r = self
            .http
            .request(
                Method::from_bytes(m.as_bytes()).unwrap(),
                format!("{}{path}", self.base),
            )
            .basic_auth("Ann@onyx.test", Some(PASS))
            .body(body.to_string());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        let etag = r.headers().get("etag");
        Reply {
            status: r.status(),
            etag: etag.map_or(String::new(), |e| e.to_str().unwrap().into()),
            text: r.text().await.unwrap(),
        }
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", path, &[], "").await
    }

    async fn put(&self, path: &str, body: &str) -> StatusCode {
        self.send("PUT", path, &[], body).await.status
    }

    /// Names of changed and deleted files since `token`, and the next token.
    async fn sync(&self, path: &str, token: &str) -> Option<(Vec<String>, Vec<String>, String)> {
        let body = format!(
            "<sync-collection xmlns=\"DAV:\"><sync-token>{token}</sync-token><sync-level>1</sync-level><prop><getetag/></prop></sync-collection>"
        );
        let r = self.send("REPORT", path, &[], &body).await;
        if r.status == StatusCode::FORBIDDEN {
            assert!(r.text.contains("valid-sync-token"), "{}", r.text);
            return None;
        }
        assert_eq!(r.status, StatusCode::MULTI_STATUS, "{}", r.text);
        let doc = roxmltree::Document::parse(&r.text).unwrap();
        let of = |n: roxmltree::Node, tag: &str| {
            let mut d = n.descendants();
            d.find(|x| x.has_tag_name(("DAV:", tag)))
                .and_then(|x| x.text().map(str::to_string))
        };
        let (mut changed, mut gone) = (vec![], vec![]);
        for n in doc
            .root_element()
            .children()
            .filter(|n| n.has_tag_name(("DAV:", "response")))
        {
            let href = of(n, "href").unwrap();
            let name = href.rsplit('/').next().unwrap().to_string();
            match of(n, "getetag") {
                Some(_) => changed.push(name),
                None => gone.push(name),
            }
        }
        let next = doc.root_element().children();
        let mut next = next.filter(|n| n.has_tag_name(("DAV:", "sync-token")));
        Some((changed, gone, next.next_back()?.text()?.to_string()))
    }
}

struct World {
    dir: tempfile::TempDir,
    st: onyx_server::state::State,
    session: Session,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n[http]\nlisten = \"127.0.0.1:0\"\ntls = false\n",
            dir.path().join("server").display()
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.normalize();
        let st = server::build_state(cfg, false).await.unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", http.local_addr().unwrap());
        tokio::spawn(server::serve_http(st.clone(), http, None));
        let id = store::create_user(&st.db, "ann@onyx.test", false)
            .await
            .unwrap();
        let token = onyx_server::util::new_token();
        sqlx::query("INSERT INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
            .bind(onyx_server::util::sha256_hex(token.as_bytes()))
            .bind(id)
            .bind(onyx_server::util::now() + 3600)
            .execute(&st.db)
            .await
            .unwrap();
        let session = Client::new(&base)
            .signup(&token, "ann pw", Some("Ann"))
            .await
            .unwrap();
        Self { dir, st, session }
    }

    async fn bridge(&self, tls: Option<tokio_rustls::TlsAcceptor>) -> (Arc<Account>, Dav) {
        let vault = Arc::new(Vault::open(self.dir.path().join("bridge"), false).unwrap());
        let session = Session::restore(&self.session.save().unwrap()).unwrap();
        let a = Account::new(session, PASS.into(), vault);
        a.enable_dav().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(dav::run(l, Arc::new(vec![a.clone()]), tls));
        let no_redirects = reqwest::redirect::Policy::none();
        let http = reqwest::Client::builder()
            .redirect(no_redirects)
            .build()
            .unwrap();
        (a, Dav { http, base })
    }
}

const CARD: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:card-1\r\nN:Dam;Eva;;;\r\nFN:Eva Dam\r\nEMAIL;TYPE=INTERNET,WORK:eva@ext.test\r\nitem1.TEL:+31 20 1234567\r\nitem1.X-ABLABEL:Boathouse\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRg==\r\nEND:VCARD\r\n";

fn event(uid: &str, start: &str, more: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//app//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:{start}\r\nDURATION:PT1H\r\nSUMMARY:Choir practice\r\nX-APP-THING:kept\r\n{more}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

const BOOK: &str = "/ann@onyx.test/addressbooks/contacts/";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts() {
    let w = World::new().await;
    let (a, d) = w.bridge(None).await;

    // Nothing is served before the first synchronisation.
    let r = d.send("PROPFIND", BOOK, &[], "").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    a.sync_dav().await.unwrap();

    // Finding the address book.
    let r = d
        .http
        .get(format!("{}/.well-known/carddav", d.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["location"], "/");
    let r = d.http.get(format!("{}/", d.base)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = d
        .send(
            "PROPFIND",
            "/",
            &[("depth", "0")],
            "<propfind xmlns=\"DAV:\"><prop><current-user-principal/><a:addressbook-home-set xmlns:a=\"urn:ietf:params:xml:ns:carddav\"/><q:other xmlns:q=\"urn:q\"/></prop></propfind>",
        )
        .await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
    assert!(
        r.text
            .contains("<D:href>/ann@onyx.test/addressbooks/</D:href>"),
        "{}",
        r.text
    );
    assert!(
        r.text
            .contains("<x:other xmlns:x=\"urn:q\"/></D:prop><D:status>HTTP/1.1 404"),
        "{}",
        r.text
    );
    let r = d.get("/bob@onyx.test/addressbooks/contacts/").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let (_, _, start) = d.sync(BOOK, "").await.unwrap();
    let file = format!("{BOOK}my%20card.vcf");
    let new = [("if-none-match", "*")];
    assert_eq!(
        d.send("PUT", &file, &new, CARD).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        d.send("PUT", &file, &new, CARD).await.status,
        StatusCode::PRECONDITION_FAILED
    );
    // The same contact under another name.
    assert_eq!(
        d.put(&format!("{BOOK}b.vcf"), CARD).await,
        StatusCode::FORBIDDEN
    );
    let got = d.get(&file).await;
    for l in CARD.lines() {
        assert!(got.text.lines().any(|x| x == l), "{l}\n{}", got.text);
    }
    let v4 = d
        .send("GET", &file, &[("accept", "text/vcard; version=4.0")], "")
        .await;
    assert!(
        v4.text.contains("PHOTO:data:image/jpeg;base64,"),
        "{}",
        v4.text
    );
    let (changed, _, t1) = d.sync(BOOK, &start).await.unwrap();
    assert_eq!(changed, ["my%20card.vcf"]);

    // The web client changes the name; everything else stays.
    let mut c = w.session.contacts().await.unwrap().remove(0);
    assert_eq!((c.contact.phones.len(), c.verified), (1, true));
    c.contact.name = "Eva Jansen".into();
    w.session
        .save_contact(Some(c.id), &c.contact)
        .await
        .unwrap();
    // An app that has not seen that may not overwrite it.
    let old = [("if-match", got.etag.as_str())];
    let r = d.send("PUT", &file, &old, CARD).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let got = d.get(&file).await;
    assert!(got.text.contains("FN:Eva Jansen") && got.text.contains("X-ABLABEL:Boathouse"));
    assert!(got.text.contains("PHOTO;ENCODING=b"), "{}", got.text);
    let (changed, _, t2) = d.sync(BOOK, &t1).await.unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(d.sync(BOOK, &t2).await.unwrap().0.len(), 0);

    // Searching.
    let find = async |text: &str| {
        let q = format!(
            "<c:addressbook-query xmlns:c=\"urn:ietf:params:xml:ns:carddav\"><d:prop xmlns:d=\"DAV:\"><c:address-data/></d:prop><c:filter><c:prop-filter name=\"EMAIL\"><c:text-match>{text}</c:text-match></c:prop-filter></c:filter></c:addressbook-query>"
        );
        let r = d.send("REPORT", BOOK, &[("depth", "1")], &q).await;
        r.text.matches("BEGIN:VCARD").count()
    };
    assert_eq!((find("EVA@").await, find("zoe").await), (1, 0));

    // A new start of the bridge keeps file names and change numbers.
    a.save_snapshot().await;
    w.session
        .save_contact(None, &onyx_client::Contact::new("Zoe", vec![]))
        .await
        .unwrap();
    let (a, d) = w.bridge(None).await;
    assert_eq!(d.get(&file).await.status, StatusCode::OK);
    a.sync_dav().await.unwrap();
    let (changed, gone, t3) = d.sync(BOOK, &t2).await.unwrap();
    assert_eq!((changed.len(), gone.len()), (1, 0));
    // And even without the copy on disk, names are the same.
    std::fs::remove_file(w.dir.path().join("bridge/cache/ann@onyx.test.dav.sealed")).unwrap();
    let (a, d) = w.bridge(None).await;
    a.sync_dav().await.unwrap();
    assert_eq!(d.get(&file).await.etag, got.etag);
    assert!(
        d.sync(BOOK, &t3).await.is_none(),
        "a token of another store"
    );
    let (all, _, t4) = d.sync(BOOK, "").await.unwrap();
    assert_eq!(all.len(), 2);

    assert_eq!(
        d.send("DELETE", &file, &[], "").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        d.send("DELETE", &file, &[], "").await.status,
        StatusCode::NOT_FOUND
    );
    let (_, gone, _) = d.sync(BOOK, &t4).await.unwrap();
    assert_eq!(gone, ["my%20card.vcf"]);
    assert_eq!(w.session.contacts().await.unwrap().len(), 1);
    for bad in ["", "nonsense", "BEGIN:VCARD\r\nEND:VCARD\r\n"] {
        assert_eq!(
            d.put(&format!("{BOOK}x.vcf"), bad).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calendars() {
    let w = World::new().await;
    let (a, d) = w.bridge(None).await;
    a.sync_dav().await.unwrap();
    let cal = "/ann@onyx.test/calendars/AB0F1E2D-0000-4000-8000-0123456789AB/";
    let make = "<c:mkcalendar xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:d=\"DAV:\"><d:set><d:prop><d:displayname>Music &amp; more</d:displayname><i:calendar-color xmlns:i=\"http://apple.com/ns/ical/\">#0A7A5CFF</i:calendar-color></d:prop></d:set></c:mkcalendar>";
    assert_eq!(
        d.send("MKCALENDAR", cal, &[], make).await.status,
        StatusCode::CREATED
    );
    let mine = w.session.calendars().await.unwrap().list.remove(0);
    assert_eq!(
        (mine.info.name.as_str(), mine.info.color.as_str()),
        ("Music & more", "#0a7a5c")
    );
    let r = d
        .send(
            "PROPFIND",
            "/ann@onyx.test/calendars/",
            &[("depth", "1")],
            "",
        )
        .await;
    assert!(
        r.text.contains("Music &amp; more") && r.text.contains(&mine.id),
        "{}",
        r.text
    );

    // A weekly event with one moved occurrence.
    let (_, _, t0) = d.sync(cal, "").await.unwrap();
    let weekly = event(
        "w@app",
        "20260302T180000Z",
        "RRULE:FREQ=WEEKLY;COUNT=10\r\n",
    );
    let moved = "BEGIN:VEVENT\r\nUID:w@app\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20260309T180000Z\r\nDTSTART:20260310T190000Z\r\nDTEND:20260310T200000Z\r\nSUMMARY:On Tuesday\r\nEND:VEVENT\r\nEND:VCALENDAR";
    let both = weekly.replace("END:VCALENDAR", moved);
    let file = format!("{cal}weekly%2B1.ics");
    assert_eq!(d.put(&file, &both).await, StatusCode::CREATED);
    let got = d.get(&file).await;
    assert_eq!(got.text.matches("BEGIN:VEVENT").count(), 2);
    assert!(
        got.text.contains("X-APP-THING:kept") && !got.text.contains("ONYX-HREF"),
        "{}",
        got.text
    );
    let stored = w.session.all_events(&mine).await.unwrap().list;
    assert_eq!(stored.len(), 2);

    // The server cannot read what it is about.
    for f in std::fs::read_dir(&w.st.cfg.data_dir).unwrap().flatten() {
        if f.path().is_file() {
            let b = std::fs::read(f.path()).unwrap();
            for secret in ["Choir practice", "On Tuesday", "Music & more", "weekly+1"] {
                assert!(
                    !b.windows(secret.len()).any(|x| x == secret.as_bytes()),
                    "{secret}"
                );
            }
        }
    }

    // By time.
    let find = async |from: &str, to: &str, comp: &str| {
        let q = format!(
            "<c:calendar-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop xmlns:d=\"DAV:\"><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"{comp}\"><c:time-range start=\"{from}\" end=\"{to}\"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"
        );
        let r = d.send("REPORT", cal, &[("depth", "1")], &q).await;
        assert_eq!(r.status, StatusCode::MULTI_STATUS);
        r.text.matches("BEGIN:VCALENDAR").count()
    };
    assert_eq!(
        find("20260310T000000Z", "20260311T000000Z", "VEVENT").await,
        1
    );
    assert_eq!(
        find("20260309T000000Z", "20260310T000000Z", "VEVENT").await,
        0
    );
    assert_eq!(
        find("20270101T000000Z", "20270201T000000Z", "VEVENT").await,
        0
    );
    assert_eq!(
        find("20260310T000000Z", "20260311T000000Z", "VTODO").await,
        0
    );
    let r = d
        .send(
            "REPORT",
            cal,
            &[],
            &format!("<c:calendar-multiget xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop xmlns:d=\"DAV:\"><c:calendar-data/></d:prop><d:href xmlns:d=\"DAV:\">http://localhost{file}</d:href><d:href xmlns:d=\"DAV:\">{cal}no.ics</d:href></c:calendar-multiget>"),
        )
        .await;
    assert_eq!(
        (
            r.text.matches("SUMMARY:On Tuesday").count(),
            r.text.matches("404").count()
        ),
        (1, 1)
    );

    // The web client removes the moved occurrence and adds an event.
    let (_, _, t1) = d.sync(cal, &t0).await.unwrap();
    let other = stored.iter().find(|e| e.recurrence_id.is_some()).unwrap();
    let new = Event::from_ics(&event("new@web", "20260401T100000Z", ""))
        .unwrap()
        .0;
    w.session
        .change_events(&mine, &new, std::slice::from_ref(other))
        .await
        .unwrap();
    a.sync_dav().await.unwrap();
    let (mut changed, gone, t2) = d.sync(cal, &t1).await.unwrap();
    changed.sort();
    assert_eq!(
        (changed, gone.len()),
        (vec!["new@web.ics".into(), "weekly%2B1.ics".into()], 0)
    );
    assert_eq!(d.get(&file).await.text.matches("BEGIN:VEVENT").count(), 1);

    // An app takes the rest away.
    assert_eq!(
        d.send("DELETE", &file, &[], "").await.status,
        StatusCode::NO_CONTENT
    );
    let (_, gone, _) = d.sync(cal, &t2).await.unwrap();
    assert_eq!(gone, ["weekly%2B1.ics"]);
    assert_eq!(w.session.all_events(&mine).await.unwrap().list.len(), 1);

    let todo =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let r = d.send("PUT", &format!("{cal}t.ics"), &[], todo).await;
    assert!(
        r.text.contains("supported-calendar-component"),
        "{}",
        r.text
    );
    assert_eq!(
        d.put("/ann@onyx.test/calendars/none/x.ics", &weekly).await,
        StatusCode::CONFLICT
    );

    let patch = "<d:propertyupdate xmlns:d=\"DAV:\"><d:set><d:prop><d:displayname>Choir</d:displayname><x:order xmlns:x=\"urn:x\">1</x:order></d:prop></d:set></d:propertyupdate>";
    let r = d.send("PROPPATCH", cal, &[], patch).await;
    assert!(
        r.text.contains("200 OK") && r.text.contains("403 Forbidden"),
        "{}",
        r.text
    );
    assert_eq!(
        w.session.calendars().await.unwrap().list[0].info.name,
        "Choir"
    );
    assert_eq!(
        d.send("DELETE", cal, &[], "").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.session.calendars().await.unwrap().list.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_tls() {
    let w = World::new().await;
    let made = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let (cert, key) = (w.dir.path().join("c.pem"), w.dir.path().join("k.pem"));
    std::fs::write(&cert, made.cert.pem()).unwrap();
    std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
    let (a, d) = w.bridge(Some(dav::acceptor(cert, key).unwrap())).await;
    a.sync_dav().await.unwrap();
    let root = reqwest::Certificate::from_pem(made.cert.pem().as_bytes()).unwrap();
    let http = reqwest::Client::builder()
        .tls_certs_only([root])
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let port = d.base.rsplit(':').next().unwrap();
    let tls = Dav {
        http,
        base: format!("https://localhost:{port}"),
    };
    assert_eq!(
        tls.put(&format!("{BOOK}a.vcf"), CARD).await,
        StatusCode::CREATED
    );
    assert!(d.http.get(&d.base).send().await.is_err(), "no plain HTTP");
}
