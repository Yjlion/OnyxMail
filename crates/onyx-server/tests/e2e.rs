//! End-to-end test: real HTTP + SMTP listeners on localhost, a mock relay,
//! and the real client library doing all the crypto.

use std::sync::{Arc, Mutex};

use onyx_client::Client;
use onyx_proto::role;
use onyx_server::config::Config;
use onyx_server::{server, smtp, store};
use onyx_smtpd::{Envelope, Handler, Reply, Session};
use tokio::net::TcpListener;

#[derive(Default)]
struct Sink(Mutex<Vec<(Envelope, Vec<u8>)>>);

impl Handler for Sink {
    async fn rcpt_to(&self, _s: &Session, _e: &Envelope, rcpt: &str) -> Result<(), Reply> {
        if rcpt.starts_with("bounce") {
            Err(Reply::perm_fail("5.1.1 no such user"))
        } else {
            Ok(())
        }
    }
    async fn data(&self, _s: &Session, e: &Envelope, d: Vec<u8>) -> Result<(), Reply> {
        self.0.lock().unwrap().push((e.clone(), d));
        Ok(())
    }
}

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

fn grep_dir(dir: &std::path::Path, needle: &[u8]) -> bool {
    for e in walk(dir) {
        if let Ok(data) = std::fs::read(&e)
            && data.windows(needle.len()).any(|w| w == needle)
        {
            eprintln!("found plaintext in {}", e.display());
            return true;
        }
    }
    false
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p))
        } else {
            out.push(p)
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow() {
    let dir = tempfile::tempdir().unwrap();

    // Mock relay that captures outbound mail.
    let sink = Arc::new(Sink::default());
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    {
        let sink = sink.clone();
        tokio::spawn(async move {
            loop {
                let (s, peer) = relay.accept().await.unwrap();
                let sink = sink.clone();
                tokio::spawn(onyx_smtpd::serve(
                    s,
                    peer,
                    Arc::new(Default::default()),
                    None,
                    sink,
                ));
            }
        });
    }

    let cfg_text = format!(
        r#"
hostname = "mail.onyx.test"
domains = ["onyx.test"]
data_dir = "{}"
[http]
listen = "127.0.0.1:0"
tls = false
[relay]
host = "127.0.0.1"
port = {relay_port}
security = "none"
"#,
        dir.path().display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();

    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));
    let mx = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx.local_addr().unwrap().port();
    tokio::spawn(smtp::inbound::run(st.clone(), mx, None));

    // --- signup ---
    let alice_inv = invite(&st, "alice@onyx.test").await;
    let bob_inv = invite(&st, "bob@onyx.test").await;
    let alice = Client::new(&base)
        .signup(&alice_inv, "correct horse battery staple", Some("Alice"))
        .await
        .unwrap();
    let bob = Client::new(&base)
        .signup(&bob_inv, "bob's password", None)
        .await
        .unwrap();
    assert_eq!(alice.account.username, "alice@onyx.test");
    // invites are single-use
    assert!(
        Client::new(&base)
            .signup(&alice_inv, "x", None)
            .await
            .is_err()
    );

    // --- login ---
    assert!(
        Client::new(&base)
            .login("alice@onyx.test", "wrong", "test")
            .await
            .is_err()
    );
    let alice = Client::new(&base)
        .login("Alice@onyx.test", "correct horse battery staple", "test")
        .await
        .unwrap();
    assert_eq!(alice.private_key().fingerprint(), alice.account.fingerprint);

    // --- inbound SMTP from the outside world ---
    let secret_subject = "Quarterly zebra report 7731";
    let secret_body = "The launch codes are swordfish-4471";
    let raw = format!(
        "From: Carol <carol@external.test>\r\nTo: alice@onyx.test\r\nSubject: {secret_subject}\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x1@external.test>\r\n\r\n{secret_body}\r\n"
    );
    mail_send::SmtpClientBuilder::new("127.0.0.1", mx_port)
        .unwrap()
        .implicit_tls(false)
        .connect_plain()
        .await
        .unwrap()
        .send(mail_send::smtp::message::Message::new(
            "carol@external.test",
            ["alice@onyx.test"],
            raw.as_bytes(),
        ))
        .await
        .unwrap();
    // Unknown users and foreign domains are refused.
    let mut c = mail_send::SmtpClientBuilder::new("127.0.0.1", mx_port)
        .unwrap()
        .implicit_tls(false)
        .connect_plain()
        .await
        .unwrap();
    c.mail_from("x@external.test", &Default::default())
        .await
        .unwrap();
    assert!(
        c.rcpt_to("nobody@onyx.test", &Default::default())
            .await
            .is_err()
    );
    assert!(
        c.rcpt_to("someone@gmail.test", &Default::default())
            .await
            .is_err()
    );

    // --- alice reads it ---
    let boxes = alice.mailboxes().await.unwrap();
    let inbox = boxes
        .iter()
        .find(|m| m.role.as_deref() == Some(role::INBOX))
        .unwrap();
    assert_eq!(inbox.total, 1);
    assert_eq!(inbox.unread, 1);
    let list = alice.list_messages(inbox.id, None, 50).await.unwrap();
    let meta = &list.messages[0];
    let summary = alice.decrypt_summary(meta).unwrap();
    assert_eq!(summary.subject, secret_subject);
    assert_eq!(summary.from, "Carol <carol@external.test>");
    let body = alice.fetch_raw(meta.id).await.unwrap();
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains(secret_body));
    assert!(body.starts_with("Received: from"));
    // Bob cannot read Alice's mail.
    assert!(bob.fetch_raw(meta.id).await.is_err());

    // --- nothing readable at rest ---
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&st.db)
        .await
        .unwrap();
    assert!(
        !grep_dir(dir.path(), secret_subject.as_bytes()),
        "subject stored in plaintext"
    );
    assert!(
        !grep_dir(dir.path(), secret_body.as_bytes()),
        "body stored in plaintext"
    );

    // --- flags & sync ---
    let m0 = alice.changes(0).await.unwrap();
    assert!(!m0.reset);
    let upd = alice
        .update_message(
            meta.id,
            &onyx_proto::UpdateMessageRequest {
                add_flags: vec!["\\Seen".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(upd.flags, vec!["\\Seen"]);
    let ch = alice.changes(m0.modseq).await.unwrap();
    assert_eq!(ch.updated.len(), 1);
    assert_eq!(ch.updated[0].flags, vec!["\\Seen"]);

    // --- alice sends to bob (internal, E2E) and to two external recipients ---
    let reply_secret = "internal secret 99812";
    let resp = alice
        .send_simple(
            &["bob@onyx.test".into(), "dave@external.test".into()],
            &[],
            &["bounce@external.test".into()],
            "Re: zebra",
            reply_secret,
            Some("x1@external.test"),
        )
        .await
        .unwrap();
    assert_eq!(resp.delivered_internal, 1);
    assert_eq!(resp.queued_external, 2);
    assert!(resp.sent_message.is_some());

    // Bob got it, encrypted to him.
    let bob_inbox = bob
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some(role::INBOX))
        .unwrap();
    let bl = bob.list_messages(bob_inbox.id, None, 10).await.unwrap();
    assert_eq!(bl.messages.len(), 1);
    let braw = String::from_utf8(bob.fetch_raw(bl.messages[0].id).await.unwrap()).unwrap();
    assert!(braw.contains(reply_secret));
    assert!(
        !braw.to_lowercase().contains("bcc:"),
        "Bcc leaked to recipient"
    );

    // Sent copy keeps the Bcc.
    let sent = alice
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some(role::SENT))
        .unwrap();
    let sl = alice.list_messages(sent.id, None, 10).await.unwrap();
    let sraw = String::from_utf8(alice.fetch_raw(sl.messages[0].id).await.unwrap()).unwrap();
    assert!(sraw.contains("bounce@external.test"));

    // Run the outbound queue: dave gets it, bounce@ fails permanently.
    smtp::outbound::run_once(&st).await.unwrap();
    {
        let got = sink.0.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.mail_from, "alice@onyx.test");
        assert_eq!(got[0].0.rcpt_to, vec!["dave@external.test"]);
        let m = String::from_utf8_lossy(&got[0].1);
        assert!(
            m.contains("DKIM-Signature: v=1; a=rsa-sha256"),
            "missing DKIM"
        );
        assert!(m.contains("a=ed25519-sha256"));
        assert!(m.contains(reply_secret));
        assert!(!m.to_lowercase().contains("bcc:"));
    }
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbound")
        .fetch_one(&st.db)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    // ... and Alice got a bounce for bounce@external.test.
    let list = alice.list_messages(inbox.id, None, 50).await.unwrap();
    assert_eq!(list.messages.len(), 2);
    let bounce = alice.decrypt_summary(&list.messages[0]).unwrap();
    assert_eq!(bounce.subject, "Undelivered Mail Returned to Sender");

    // --- spoofing is refused ---
    let forged = b"From: bob@onyx.test\r\nTo: x@external.test\r\nSubject: hi\r\n\r\nhi\r\n";
    let err = alice
        .send_raw("alice@onyx.test", &["x@external.test".into()], forged)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("From"), "{err}");
    // Plaintext uploads are refused.
    let r = reqwest::Client::new()
        .post(format!("{base}/api/v1/messages"))
        .bearer_auth(alice.client.token().unwrap())
        .json(
            &serde_json::json!({"mailbox_id": inbox.id, "body": "aGVsbG8=", "summary": "aGVsbG8="}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // --- IMAP-style operations ---
    let archive = alice
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some(role::ARCHIVE))
        .unwrap();
    let moved = alice
        .update_message(
            meta.id,
            &onyx_proto::UpdateMessageRequest {
                mailbox_id: Some(archive.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(moved.mailbox_id, archive.id);
    assert_eq!(moved.uid, 1);
    let ch2 = alice.changes(ch.modseq).await.unwrap();
    assert!(ch2.deleted.iter().any(|d| d.id == meta.id));
    let appended = alice
        .append(
            archive.id,
            b"Subject: note to self\r\n\r\nhello\r\n",
            &["\\Seen".into()],
            None,
        )
        .await
        .unwrap();
    assert_eq!(appended.uid, 2);
    alice.delete_message(appended.id).await.unwrap();
    let folder = alice.create_mailbox("Projects/2027").await.unwrap();
    assert!(folder.iter().any(|m| m.name == "Projects/2027"));

    // --- password change keeps the same key ---
    let mut alice = alice;
    alice
        .change_password("correct horse battery staple", "new pass phrase")
        .await
        .unwrap();
    let again = Client::new(&base)
        .login("alice@onyx.test", "new pass phrase", "test")
        .await
        .unwrap();
    assert_eq!(
        again.private_key().fingerprint(),
        alice.private_key().fingerprint()
    );
    assert!(
        Client::new(&base)
            .login("alice@onyx.test", "correct horse battery staple", "test")
            .await
            .is_err()
    );

    // --- WKD publishes keys ---
    let hash = onyx_server::api::wkd_hash_for_tests("alice");
    let r = reqwest::get(format!("{base}/.well-known/openpgpkey/hu/{hash}?l=alice"))
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pk = onyx_crypto::PublicKey::from_bytes(&r.bytes().await.unwrap()).unwrap();
    assert!(pk.has_email("alice@onyx.test"));
}

/// Speak raw LMTP and return the final line of every reply.
async fn lmtp_session(port: u16, script: &str) -> Vec<String> {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lmtp_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[lmtp]\nlisten = \"127.0.0.1:0\"\n",
        dir.path().display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));
    let lmtp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lmtp.local_addr().unwrap().port();
    tokio::spawn(smtp::lmtp::run(st.clone(), lmtp));

    let inv = invite(&st, "dave@onyx.test").await;
    let dave = Client::new(&base)
        .signup(&inv, "dave's long password", None)
        .await
        .unwrap();

    let secret = "Lmtp handover secret 90210";
    let replies = lmtp_session(
        port,
        &format!(
            "LHLO postfix.local\r\nMAIL FROM:<eve@external.test>\r\n\
             RCPT TO:<dave@onyx.test>\r\nRCPT TO:<ghost@onyx.test>\r\nRCPT TO:<x@other.test>\r\n\
             DATA\r\nAuthentication-Results: mail.onyx.test; dkim=pass header.d=external.test\r\n\
             From: eve@external.test\r\nTo: dave@onyx.test\r\nSubject: {secret}\r\n\r\nhello\r\n.\r\n\
             MAIL FROM:<spammer@external.test>\r\nRCPT TO:<dave@onyx.test>\r\nDATA\r\n\
             X-Spam-Flag: YES\r\nSubject: cheap pills\r\n\r\nbuy\r\n.\r\nQUIT\r\n"
        ),
    )
    .await;
    let codes: Vec<&str> = replies.iter().map(|r| &r[..3]).collect();
    assert_eq!(
        codes,
        [
            "220", "250", "250", "250", "550", "550", "354", "250", "250", "250", "354", "250",
            "221"
        ],
        "{replies:?}"
    );
    assert!(replies[0].contains("LMTP"));

    let boxes = dave.mailboxes().await.unwrap();
    let by_role = |r: &str| boxes.iter().find(|m| m.role.as_deref() == Some(r)).unwrap();
    let list = dave
        .list_messages(by_role(role::INBOX).id, None, 10)
        .await
        .unwrap();
    assert_eq!(list.messages.len(), 1);
    let summary = dave.decrypt_summary(&list.messages[0]).unwrap();
    assert_eq!(summary.subject, secret);
    assert_eq!(summary.auth_results.as_deref(), Some("pass"));
    let raw = String::from_utf8(dave.fetch_raw(list.messages[0].id).await.unwrap()).unwrap();
    assert!(raw.contains("with LMTP"));
    assert_eq!(by_role(role::SPAM).total, 1);
    assert!(!grep_dir(dir.path(), secret.as_bytes()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_api() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n",
        dir.path().display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));

    let root = Client::new(&base)
        .signup(
            &invite_as(&st, "root@onyx.test", true).await,
            "root password!",
            None,
        )
        .await
        .unwrap();
    let ov = root.admin_overview().await.unwrap();
    assert_eq!((ov.users, ov.active_users, ov.queue_len), (1, 1, 0));
    assert!(
        root.admin_dns()
            .await
            .unwrap()
            .iter()
            .any(|r| r.rtype == "MX")
    );

    // Invite through the API, then sign up with the returned link.
    let inv = root.admin_add_user("Frank@Onyx.test", false).await.unwrap();
    assert_eq!(inv.address, "frank@onyx.test");
    assert!(inv.url.starts_with("http://mail.onyx.test/#/signup/"));
    let token = inv.url.rsplit('/').next().unwrap();
    assert!(root.admin_add_user("frank@onyx.test", false).await.is_err());
    assert!(
        root.admin_add_user("x@elsewhere.test", false)
            .await
            .is_err()
    );
    let frank = Client::new(&base)
        .signup(token, "frank password", None)
        .await
        .unwrap();

    // Non-admins are refused.
    assert!(frank.admin_overview().await.is_err());
    assert!(frank.admin_users().await.is_err());

    let users = root.admin_users().await.unwrap();
    let f = users
        .iter()
        .find(|u| u.address == "frank@onyx.test")
        .unwrap();
    assert_eq!(f.state, "active");
    let me = users.iter().find(|u| u.is_admin).unwrap();
    assert!(root.admin_user_action(me.id, "disable").await.is_err());
    assert!(root.admin_delete_user(me.id).await.is_err());

    // Disable logs frank out; enable lets him log in again.
    root.admin_user_action(f.id, "disable").await.unwrap();
    assert!(frank.mailboxes().await.is_err());
    assert!(
        Client::new(&base)
            .login("frank@onyx.test", "frank password", "t")
            .await
            .is_err()
    );
    root.admin_user_action(f.id, "enable").await.unwrap();
    Client::new(&base)
        .login("frank@onyx.test", "frank password", "t")
        .await
        .unwrap();

    // Reset wipes the keys and returns a fresh signup link.
    let link = root
        .admin_user_action(f.id, "reset")
        .await
        .unwrap()
        .unwrap();
    assert!(
        Client::new(&base)
            .login("frank@onyx.test", "frank password", "t")
            .await
            .is_err()
    );
    let users = root.admin_users().await.unwrap();
    assert_eq!(
        users.iter().find(|u| u.id == f.id).unwrap().state,
        "invited"
    );
    Client::new(&base)
        .signup(
            link.url.rsplit('/').next().unwrap(),
            "frank's new password",
            None,
        )
        .await
        .unwrap();

    root.admin_delete_user(f.id).await.unwrap();
    assert_eq!(root.admin_users().await.unwrap().len(), 1);
    assert!(root.admin_queue().await.unwrap().is_empty());
    assert_eq!(root.admin_queue_retry().await.unwrap(), 0);
}

/// TOTP code for the earliest step still accepted after `last`.
fn totp_code(secret: &[u8], last: &mut i64) -> String {
    let now = onyx_server::totp::step_of(onyx_server::util::now());
    let step = (now - 1).max(*last + 1);
    *last = step;
    format!("{:06}", onyx_server::totp::hotp(secret, step as u64))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_factor_and_prefs() {
    use onyx_client::SecondFactor;
    use onyx_proto::Prefs;

    let dir = tempfile::tempdir().unwrap();
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n",
        dir.path().display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));

    const PW: &str = "two factor password";
    let mut s = Client::new(&base)
        .signup(&invite(&st, "tess@onyx.test").await, PW, None)
        .await
        .unwrap();

    // Preferences round-trip and are validated.
    let p = Prefs {
        lang: Some("he".into()),
        theme: Some("dark".into()),
        accent: Some("teal".into()),
        compose_html: Some(false),
        attach_key: None,
        undo_send: Some(20),
    };
    s.set_prefs(&p).await.unwrap();
    let bad = Prefs {
        undo_send: Some(7),
        ..Default::default()
    };
    assert!(s.set_prefs(&bad).await.is_err());
    let bad = Prefs {
        lang: Some("xx".into()),
        ..Default::default()
    };
    assert!(s.set_prefs(&bad).await.is_err());
    let bad = Prefs {
        accent: Some("chartreuse".into()),
        ..Default::default()
    };
    assert!(s.set_prefs(&bad).await.is_err());
    let again = Client::new(&base)
        .login("tess@onyx.test", PW, "t")
        .await
        .unwrap();
    assert_eq!(again.account.prefs.lang.as_deref(), Some("he"));
    assert_eq!(again.account.prefs.accent.as_deref(), Some("teal"));
    assert_eq!(again.account.prefs.compose_html, Some(false));
    assert!(!again.account.totp_enabled);

    // Enrol.
    let setup = s.totp_setup().await.unwrap();
    assert!(setup.uri.starts_with("otpauth://totp/"));
    let secret = onyx_server::totp::base32_decode(&setup.secret).unwrap();
    assert!(s.totp_enable("000000x").await.is_err());
    let mut last = 0;
    let codes = s.totp_enable(&totp_code(&secret, &mut last)).await.unwrap();
    assert_eq!(codes.len(), 10);
    assert!(s.account.totp_enabled);

    // Password alone is no longer enough, and no session is created.
    let err = Client::new(&base)
        .login("tess@onyx.test", PW, "t")
        .await
        .err()
        .unwrap();
    assert!(err.needs_totp(), "{err:?}");

    let pending = Client::new(&base)
        .prepare_login("tess@onyx.test", PW)
        .await
        .unwrap();
    let err = pending
        .finish("t", Some(SecondFactor::Totp("123456x")))
        .await
        .err()
        .unwrap();
    assert!(err.bad_totp(), "{err:?}");
    let code = totp_code(&secret, &mut last);
    let ok = pending
        .finish("t", Some(SecondFactor::Totp(&code)))
        .await
        .unwrap();
    assert!(ok.mailboxes().await.is_ok());
    // The same code cannot be replayed.
    let err = pending
        .finish("t", Some(SecondFactor::Totp(&code)))
        .await
        .err()
        .unwrap();
    assert!(err.bad_totp(), "{err:?}");

    // A recovery code works exactly once.
    pending
        .finish("t", Some(SecondFactor::RecoveryCode(&codes[0])))
        .await
        .unwrap();
    assert!(
        pending
            .finish("t", Some(SecondFactor::RecoveryCode(&codes[0])))
            .await
            .err()
            .unwrap()
            .bad_totp()
    );

    // Regenerating invalidates the old codes.
    let fresh = ok
        .regenerate_recovery_codes(&totp_code(&secret, &mut last))
        .await
        .unwrap();
    assert!(
        pending
            .finish("t", Some(SecondFactor::RecoveryCode(&codes[1])))
            .await
            .is_err()
    );

    // Disabling with a recovery code turns 2FA off again.
    s.totp_disable(&fresh[0]).await.unwrap();
    assert!(!s.account.totp_enabled);
    Client::new(&base)
        .login("tess@onyx.test", PW, "t")
        .await
        .unwrap();
}
