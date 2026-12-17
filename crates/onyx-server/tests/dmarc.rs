//! DMARC enforcement over LMTP: only mail that passes DMARC is accepted,
//! unless the recipient whitelisted the sender (contact or allow-list).

use onyx_client::{Client, Contact, Session};
use onyx_proto::role;
use onyx_server::config::Config;
use onyx_server::state::State;
use onyx_server::{server, smtp, store};
use tokio::net::TcpListener;

async fn invite(st: &onyx_server::state::AppState, addr: &str) -> String {
    invite_as(st, addr, false).await
}

async fn invite_as(st: &onyx_server::state::AppState, addr: &str, admin: bool) -> String {
    let id = store::create_user(&st.db, addr, admin).await.unwrap();
    let token = onyx_server::util::new_token();
    sqlx::query("INSERT INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(onyx_server::util::sha256_hex(token.as_bytes()))
        .bind(id)
        .bind(onyx_server::util::now() + 3600)
        .execute(&st.db)
        .await
        .unwrap();
    token
}

/// Speak raw LMTP and return the reply code of every reply.
async fn lmtp(port: u16, script: &str) -> Vec<String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, mut w) = s.into_split();
    w.write_all(script.as_bytes()).await.unwrap();
    let mut r = BufReader::new(r);
    let mut out = vec![];
    let mut l = String::new();
    while r.read_line(&mut l).await.unwrap() > 0 {
        if l.as_bytes().get(3) == Some(&b' ') {
            out.push(l.trim_end().to_string());
        }
        l.clear();
    }
    out
}

/// One LMTP transaction, without LHLO/QUIT.
fn txn(from: &str, rcpts: &[&str], auth: &str, extra: &str, subject: &str) -> String {
    let mut s = format!("MAIL FROM:<{from}>\r\n");
    for r in rcpts {
        s.push_str(&format!("RCPT TO:<{r}>\r\n"));
    }
    s.push_str(&format!(
        "DATA\r\nAuthentication-Results: mail.onyx.test; {auth}\r\n{extra}\
         From: Someone <{from}>\r\nTo: {}\r\nSubject: {subject}\r\n\r\nhello\r\n.\r\n",
        rcpts.join(", ")
    ));
    s
}

async fn setup(dir: &std::path::Path, mode: &str) -> (State, String, u16) {
    setup_with(dir, mode, "").await
}

async fn setup_with(dir: &std::path::Path, mode: &str, extra: &str) -> (State, String, u16) {
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[lmtp]\nlisten = \"127.0.0.1:0\"\n\
         [smtp]\ndmarc_fail = \"{mode}\"\n{extra}",
        dir.display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(smtp::lmtp::run(st.clone(), l));
    (st, base, port)
}

async fn user(st: &State, base: &str, addr: &str) -> Session {
    let inv = invite(st, addr).await;
    Client::new(base)
        .signup(&inv, "a long enough passphrase", None)
        .await
        .unwrap()
}

/// Subjects in the mailbox with `role`.
async fn subjects(c: &Session, r: &str) -> Vec<String> {
    let boxes = c.mailboxes().await.unwrap();
    let mb = boxes.iter().find(|m| m.role.as_deref() == Some(r)).unwrap();
    let list = c.list_messages(mb.id, None, 50).await.unwrap();
    let mut out: Vec<String> = list
        .messages
        .iter()
        .map(|m| c.decrypt_summary(m).unwrap().subject)
        .collect();
    out.sort();
    out
}

fn codes(r: &[String]) -> Vec<&str> {
    r.iter().map(|r| &r[..3]).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_unless_whitelisted() {
    let dir = tempfile::tempdir().unwrap();
    let (st, base, port) = setup(dir.path(), "reject").await;
    let dave = user(&st, &base, "dave@onyx.test").await;
    let erin = user(&st, &base, "erin@onyx.test").await;
    dave.save_contact(
        None,
        &Contact::new("Carol", vec!["Carol@Friend.test".into()]),
    )
    .await
    .unwrap();
    dave.allow_add("trusted.test").await.unwrap();

    let fail = "dmarc=fail header.from=x";
    let script = [
        "LHLO front.local\r\n".to_string(),
        // 1: a contact failing DMARC still reaches the inbox.
        txn(
            "carol@friend.test",
            &["dave@onyx.test"],
            fail,
            "",
            "contact",
        ),
        // 2: an allow-listed domain without DMARC skips spam filing too.
        txn(
            "x@trusted.test",
            &["dave@onyx.test"],
            "dmarc=none",
            "X-Spam-Flag: YES\r\n",
            "allowed",
        ),
        // 3: a stranger failing DMARC is refused for both.
        txn(
            "mallory@evil.test",
            &["dave@onyx.test", "erin@onyx.test"],
            fail,
            "",
            "spoof",
        ),
        // 4: per-recipient answers: Dave knows Carol, Erin does not.
        txn(
            "carol@friend.test",
            &["dave@onyx.test", "erin@onyx.test"],
            fail,
            "",
            "split",
        ),
        // 5: DMARC pass is accepted.
        txn(
            "ok@good.test",
            &["erin@onyx.test"],
            "dmarc=pass",
            "",
            "good",
        ),
        // 6: DKIM pass without a DMARC record is still not a DMARC pass.
        txn(
            "z@nodmarc.test",
            &["erin@onyx.test"],
            "dkim=pass dmarc=none",
            "",
            "nodmarc",
        ),
        // 7: DNS trouble: try again later.
        txn(
            "z@evil.test",
            &["erin@onyx.test"],
            "dmarc=temperror",
            "",
            "temp",
        ),
        "QUIT\r\n".to_string(),
    ]
    .concat();
    let r = lmtp(port, &script).await;
    #[rustfmt::skip]
    let want = [
        "220", "250",
        "250", "250", "354", "250",
        "250", "250", "354", "250",
        "250", "250", "250", "354", "550", "550",
        "250", "250", "250", "354", "250", "550",
        "250", "250", "354", "250",
        "250", "250", "354", "550",
        "250", "250", "354", "451",
        "221",
    ];
    assert_eq!(codes(&r), want, "{r:?}");
    assert!(
        r.iter()
            .any(|l| l.contains("5.7.1") && l.contains("evil.test"))
    );

    assert_eq!(
        subjects(&dave, role::INBOX).await,
        ["allowed", "contact", "split"]
    );
    assert!(subjects(&dave, role::SPAM).await.is_empty());
    assert_eq!(subjects(&erin, role::INBOX).await, ["good"]);
    assert!(subjects(&erin, role::SPAM).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spam_mode_files_failures() {
    let dir = tempfile::tempdir().unwrap();
    let (st, base, port) = setup(dir.path(), "spam").await;
    let dave = user(&st, &base, "dave@onyx.test").await;
    dave.allow_add("carol@friend.test").await.unwrap();
    let fail = "dmarc=fail";
    let script = [
        "LHLO front.local\r\n".to_string(),
        txn("mallory@evil.test", &["dave@onyx.test"], fail, "", "spoof"),
        txn("carol@friend.test", &["dave@onyx.test"], fail, "", "carol"),
        txn(
            "ok@good.test",
            &["dave@onyx.test"],
            "dmarc=pass",
            "",
            "good",
        ),
        "QUIT\r\n".to_string(),
    ]
    .concat();
    let r = lmtp(port, &script).await;
    assert!(codes(&r).iter().all(|c| !c.starts_with('5')), "{r:?}");
    assert_eq!(subjects(&dave, role::INBOX).await, ["carol", "good"]);
    assert_eq!(subjects(&dave, role::SPAM).await, ["spoof"]);
}

fn aggregate_xml(domain: &str, id: &str) -> String {
    let end = onyx_server::util::now() - 3600;
    include_str!("fixtures/dmarc-aggregate.xml")
        .replace("{DOMAIN}", domain)
        .replace("{REPORT_ID}", id)
        .replace("{BEGIN}", &(end - 86_399).to_string())
        .replace("{END}", &end.to_string())
}

fn gzip_b64(b: &[u8]) -> String {
    use base64::Engine;
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    let s = base64::engine::general_purpose::STANDARD.encode(e.finish().unwrap());
    s.as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// An aggregate report mail, as Google sends them.
fn aggregate_mail(domain: &str, id: &str, auth: &str) -> String {
    format!(
        "MAIL FROM:<noreply-dmarc-support@google.com>\r\nRCPT TO:<dmarc@onyx.test>\r\nDATA\r\n\
         Authentication-Results: mail.onyx.test; {auth}\r\n\
         From: noreply-dmarc-support@google.com\r\nTo: dmarc@onyx.test\r\n\
         Subject: Report domain: {domain} Submitter: google.com Report-ID: {id}\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: application/gzip; name=\"google.com!{domain}!{id}.xml.gz\"\r\n\
         Content-Disposition: attachment; filename=\"google.com!{domain}!{id}.xml.gz\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n.\r\n",
        gzip_b64(aggregate_xml(domain, id).as_bytes())
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dmarc_reports() {
    let dir = tempfile::tempdir().unwrap();
    let (st, base, port) = setup_with(
        dir.path(),
        "reject",
        "[dmarc_reports]\naddresses = [\"DMARC@onyx.test\"]\n",
    )
    .await;
    let inv = invite_as(&st, "admin@onyx.test", true).await;
    let admin = Client::new(&base)
        .signup(&inv, "a long enough passphrase", None)
        .await
        .unwrap();

    let pass = "dmarc=pass header.from=google.com";
    let ruf = include_str!("fixtures/dmarc-failure.eml");
    let script = [
        "LHLO front.local\r\n".to_string(),
        aggregate_mail("onyx.test", "r1", pass),
        // Resent: stored once.
        aggregate_mail("onyx.test", "r1", pass),
        // About someone else's domain: accepted, not stored.
        aggregate_mail("other.example", "r2", pass),
        // A report that fails DMARC itself is refused like any other mail.
        aggregate_mail("onyx.test", "r3", "dmarc=fail"),
        format!(
            "MAIL FROM:<dmarc-ruf@reporter.example>\r\nRCPT TO:<dmarc@onyx.test>\r\nDATA\r\n\
             Authentication-Results: mail.onyx.test; dmarc=pass\r\n{ruf}.\r\n"
        ),
        "QUIT\r\n".to_string(),
    ]
    .concat();
    let r = lmtp(port, &script).await;
    #[rustfmt::skip]
    let want = [
        "220", "250",
        "250", "250", "354", "250",
        "250", "250", "354", "250",
        "250", "250", "354", "250",
        "250", "250", "354", "550",
        "250", "250", "354", "250",
        "221",
    ];
    assert_eq!(codes(&r), want, "{r:?}");

    let all = onyx_proto::DmarcQuery::default();
    let sum = admin.admin_dmarc_summary(&all).await.unwrap();
    assert_eq!(sum.domains.len(), 1);
    let d = &sum.domains[0];
    assert_eq!((d.domain.as_str(), d.reports), ("onyx.test", 1));
    assert_eq!((d.messages, d.pass, d.fail), (48, 45, 3));
    assert_eq!(d.quarantined, 3);
    assert_eq!(sum.daily.iter().map(|x| x.pass + x.fail).sum::<i64>(), 48);
    assert_eq!(sum.top_failing.len(), 1);
    assert_eq!(sum.top_failing[0].source_ip, "203.0.113.66");
    assert_eq!(sum.failures, 1);

    let reports = admin.admin_dmarc_reports(&all).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        (reports[0].org.as_str(), reports[0].report_id.as_str()),
        ("google.com", "r1")
    );
    let detail = admin.admin_dmarc_report(reports[0].id).await.unwrap();
    assert_eq!(detail.policy.p, "quarantine");
    assert_eq!(detail.email, "noreply-dmarc-support@google.com");
    assert_eq!(detail.records.len(), 3);
    assert_eq!(detail.records[0].count, 40);
    assert_eq!(detail.records[1].auth[1].domain, "lists.example.org");

    let other = onyx_proto::DmarcQuery {
        domain: Some("other.example".into()),
        ..Default::default()
    };
    assert!(admin.admin_dmarc_reports(&other).await.unwrap().is_empty());

    let f = admin.admin_dmarc_failures(&all).await.unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].source_ip, "203.0.113.66");
    assert_eq!(f[0].auth_failure, "dmarc");
    assert!(f[0].headers.contains("Urgent wire transfer"));

    // Not for regular users.
    let inv = invite(&st, "user@onyx.test").await;
    let user = Client::new(&base)
        .signup(&inv, "a long enough passphrase", None)
        .await
        .unwrap();
    assert!(user.admin_dmarc_summary(&all).await.is_err());

    // Retention.
    // (The failure report may or may not be a second old by now.)
    assert!(onyx_server::dmarc_reports::prune(&st.db, 0).await.unwrap() >= 1);
    let left = admin.admin_dmarc_summary(&all).await.unwrap();
    assert!(left.domains.is_empty());
}
