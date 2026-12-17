//! Masked email end to end: creation, labels the server cannot read, the
//! state machine over SMTP, LMTP and internal delivery, sending from a
//! masked address, and the sweep of unused pending addresses.

use onyx_client::Client;
use onyx_proto::{MaskedLabel, masked_state as ms, role};
use onyx_server::config::Config;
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

/// Speak raw SMTP/LMTP and return the final line of every reply.
async fn session(port: u16, script: &str) -> Vec<String> {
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

fn codes(r: &[String]) -> Vec<&str> {
    r.iter().map(|l| &l[..3]).collect()
}

fn lmtp_mail(to: &str, subject: &str) -> String {
    format!(
        "LHLO front.test\r\nMAIL FROM:<shop@ext.test>\r\nRCPT TO:<{to}>\r\nDATA\r\n\
         From: shop@ext.test\r\nTo: {to}\r\nSubject: {subject}\r\n\r\nhi\r\n.\r\nQUIT\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masked_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\", \"mask.test\"]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[smtp]\nverify_auth = false\n\
         [lmtp]\nlisten = \"127.0.0.1:0\"\n[masked]\ndomain = \"mask.test\"\n",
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
    let lmtp_port = lmtp.local_addr().unwrap().port();
    tokio::spawn(smtp::lmtp::run(st.clone(), lmtp));
    let mx = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx.local_addr().unwrap().port();
    tokio::spawn(smtp::inbound::run(st.clone(), mx, None));

    let inv = invite(&st, "fay@onyx.test").await;
    let fay = Client::new(&base)
        .signup(&inv, "fay's long passphrase", None)
        .await
        .unwrap();
    let inv = invite(&st, "gus@onyx.test").await;
    let gus = Client::new(&base)
        .signup(&inv, "gus's long passphrase", None)
        .await
        .unwrap();
    let boxes = fay.mailboxes().await.unwrap();
    let mb = |r: &str| {
        boxes
            .iter()
            .find(|m| m.role.as_deref() == Some(r))
            .unwrap()
            .id
    };
    let count = |r: &'static str| {
        let fay = &fay;
        let id = mb(r);
        async move {
            fay.list_messages(id, None, 50)
                .await
                .unwrap()
                .messages
                .len()
        }
    };

    // --- create: a pending address on the masked domain, with a secret label ---
    let label = MaskedLabel {
        for_domain: "shoe-shop-7731.example".into(),
        description: "Running shoes".into(),
    };
    let m = fay.create_masked(&label, false).await.unwrap();
    let addr = m.address.address.clone();
    assert!(addr.ends_with("@mask.test"), "{addr}");
    assert_eq!(m.address.state, ms::PENDING);
    assert_eq!(m.label, label);
    let list = fay.masked().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].label, label);
    assert!(gus.masked().await.unwrap().is_empty());
    // The label is not readable on the server.
    let db_bytes = std::fs::read(dir.path().join("onyx.db")).unwrap();
    assert!(!db_bytes.windows(14).any(|w| w == b"shoe-shop-7731"));

    // --- first mail turns it on and lands in the inbox ---
    let r = session(lmtp_port, &lmtp_mail(&addr, "welcome")).await;
    assert_eq!(
        codes(&r),
        ["220", "250", "250", "250", "354", "250", "221"],
        "{r:?}"
    );
    assert_eq!(count(role::INBOX).await, 1);
    let now = fay.masked().await.unwrap().remove(0).address;
    assert_eq!(now.state, ms::ENABLED);
    assert!(now.last_message_at.is_some());

    // --- disabled: accepted, filed in Trash (SMTP, LMTP and internal mail) ---
    fay.update_masked(m.address.id, Some(ms::DISABLED), None)
        .await
        .unwrap();
    let r = session(lmtp_port, &lmtp_mail(&addr, "sale")).await;
    assert_eq!(r[5].get(..3), Some("250"), "{r:?}");
    let r = session(
        mx_port,
        &format!(
            "EHLO ext.test\r\nMAIL FROM:<shop@ext.test>\r\nRCPT TO:<{addr}>\r\nDATA\r\n\
             From: shop@ext.test\r\nSubject: more\r\n\r\nx\r\n.\r\nQUIT\r\n"
        ),
    )
    .await;
    assert_eq!(
        codes(&r),
        ["220", "250", "250", "250", "354", "250", "221"],
        "{r:?}"
    );
    gus.send_simple(
        std::slice::from_ref(&addr),
        &[],
        &[],
        "from gus",
        "hi",
        None,
    )
    .await
    .unwrap();
    assert_eq!(count(role::INBOX).await, 1);
    assert_eq!(count(role::TRASH).await, 3);

    // --- sending from a masked address ---
    let rb = gus.lookup_key(&addr).await.unwrap();
    assert!(rb.internal, "a masked address is a local address");
    fay.update_masked(m.address.id, Some(ms::ENABLED), None)
        .await
        .unwrap();
    fay.send_simple_from(
        &addr,
        &["gus@onyx.test".into()],
        &[],
        &[],
        "reply from mask",
        "x",
        None,
    )
    .await
    .unwrap();

    // --- deleted: refused at RCPT, cannot be used as From, never reused ---
    fay.update_masked(m.address.id, Some(ms::DELETED), None)
        .await
        .unwrap();
    let r = session(
        mx_port,
        &format!("EHLO ext.test\r\nMAIL FROM:<shop@ext.test>\r\nRCPT TO:<{addr}>\r\nQUIT\r\n"),
    )
    .await;
    assert_eq!(codes(&r), ["220", "250", "250", "550", "221"], "{r:?}");
    assert!(
        fay.send_simple_from(&addr, &["gus@onyx.test".into()], &[], &[], "x", "x", None)
            .await
            .is_err()
    );
    assert!(
        gus.send_simple(std::slice::from_ref(&addr), &[], &[], "x", "x", None)
            .await
            .is_err()
    );
    assert!(fay.add_alias(&addr).await.is_err());
    // Only enabled/disabled/deleted can be set by hand.
    assert!(
        fay.update_masked(m.address.id, Some(ms::PENDING), None)
            .await
            .is_err()
    );
    // ...but a deleted address can be turned back on.
    fay.update_masked(m.address.id, Some(ms::ENABLED), None)
        .await
        .unwrap();

    // --- labels can be changed; others cannot touch it ---
    let l2 = MaskedLabel {
        for_domain: "shoes.example".into(),
        description: String::new(),
    };
    let up = fay
        .update_masked(m.address.id, None, Some(&l2))
        .await
        .unwrap();
    assert_eq!(up.label, l2);
    assert_eq!(up.address.state, ms::ENABLED);
    assert!(
        gus.update_masked(m.address.id, Some(ms::DELETED), None)
            .await
            .is_err()
    );

    // --- unused pending addresses are swept after a day ---
    let p = fay
        .create_masked(&MaskedLabel::default(), false)
        .await
        .unwrap();
    assert_eq!(onyx_server::masked::sweep_pending(&st.db).await.unwrap(), 0);
    sqlx::query("UPDATE masked_addresses SET created_at = created_at - 90000 WHERE id = ?")
        .bind(p.address.id)
        .execute(&st.db)
        .await
        .unwrap();
    assert_eq!(onyx_server::masked::sweep_pending(&st.db).await.unwrap(), 1);
    let all = fay.masked().await.unwrap();
    let swept = all.iter().find(|x| x.address.id == p.address.id).unwrap();
    assert_eq!(swept.address.state, ms::DELETED);
    assert!(
        all.iter()
            .any(|x| x.address.id == m.address.id && x.address.state == ms::ENABLED),
        "used addresses are never swept"
    );
}
