//! DMARC enforcement over LMTP: only mail that passes DMARC is accepted,
//! unless the recipient whitelisted the sender (contact or allow-list).

use onyx_client::{Client, Contact, Session};
use onyx_proto::role;
use onyx_server::config::Config;
use onyx_server::state::State;
use onyx_server::{server, smtp, store};
use tokio::net::TcpListener;

async fn invite(st: &onyx_server::state::AppState, addr: &str) -> String {
    let id = store::create_user(&st.db, addr, false).await.unwrap();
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
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[lmtp]\nlisten = \"127.0.0.1:0\"\n\
         [smtp]\ndmarc_fail = \"{mode}\"\n",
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
