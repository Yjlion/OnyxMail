//! Bridge end-to-end: real server, real bridge, IMAP spoken over raw TCP.

use std::sync::Arc;
use std::time::Duration;

use onyx_bridge::cache::Account;
use onyx_bridge::vault::Vault;
use onyx_client::Client;
use onyx_server::config::Config;
use onyx_server::{server, smtp, store};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
}

impl Imap {
    async fn connect(port: u16) -> Self {
        let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (r, w) = s.into_split();
        let mut me = Imap {
            r: BufReader::new(r),
            w,
            n: 0,
        };
        let greeting = me.line().await;
        assert!(greeting.starts_with("* OK"), "{greeting}");
        me
    }

    async fn line(&mut self) -> String {
        let mut l = String::new();
        tokio::time::timeout(Duration::from_secs(20), self.r.read_line(&mut l))
            .await
            .expect("imap timeout")
            .unwrap();
        // Inline literals so assertions can see their content.
        if let Some(open) = l.trim_end().strip_suffix('}').and_then(|x| x.rfind('{')) {
            let n: usize = l.trim_end()[open + 1..l.trim_end().len() - 1]
                .parse()
                .unwrap();
            let mut buf = vec![0; n];
            self.r.read_exact(&mut buf).await.unwrap();
            l.push_str(&String::from_utf8_lossy(&buf));
            l.push_str(&Box::pin(self.line()).await);
        }
        l
    }

    /// Send a command and return all lines up to and including the tagged reply.
    async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.w
            .write_all(format!("{tag} {c}\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        loop {
            let l = self.line().await;
            out.push_str(&l);
            if l.starts_with(&format!("{tag} ")) {
                break;
            }
        }
        out
    }

    async fn ok(&mut self, c: &str) -> String {
        let r = self.cmd(c).await;
        let last = r.lines().last().unwrap_or_default().to_string();
        assert!(last.contains(" OK"), "command `{c}` failed:\n{r}");
        r
    }
}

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

async fn smtp_in(port: u16, from: &str, to: &str, raw: &str) {
    mail_send_raw(port, from, to, raw, None).await;
}

async fn mail_send_raw(port: u16, from: &str, to: &str, raw: &str, auth: Option<(&str, &str)>) {
    // Minimal SMTP client, enough for tests.
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            r.read_line(&mut l).await.unwrap();
            all.push_str(&l);
            if l.as_bytes().get(3) == Some(&b' ') {
                return all;
            }
        }
    }
    reply(&mut r).await;
    w.write_all(b"EHLO test\r\n").await.unwrap();
    reply(&mut r).await;
    if let Some((u, p)) = auth {
        use base64::Engine;
        let token = base64::engine::general_purpose::STANDARD.encode(format!("\0{u}\0{p}"));
        w.write_all(format!("AUTH PLAIN {token}\r\n").as_bytes())
            .await
            .unwrap();
        let a = reply(&mut r).await;
        assert!(a.starts_with("235"), "{a}");
    }
    for c in [
        format!("MAIL FROM:<{from}>"),
        format!("RCPT TO:<{to}>"),
        "DATA".into(),
    ] {
        w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        let rep = reply(&mut r).await;
        assert!(rep.starts_with('2') || rep.starts_with('3'), "{c}: {rep}");
    }
    w.write_all(raw.replace("\r\n.", "\r\n..").as_bytes())
        .await
        .unwrap();
    w.write_all(b"\r\n.\r\n").await.unwrap();
    let rep = reply(&mut r).await;
    assert!(rep.starts_with("250"), "DATA: {rep}");
    w.write_all(b"QUIT\r\n").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_flow() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n[http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[dkim]\nselector = \"s\"\nenabled = false\n",
        dir.path().join("server").display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));
    let mx = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx.local_addr().unwrap().port();
    tokio::spawn(smtp::inbound::run(st.clone(), mx, None));

    let a_inv = invite(&st, "alice@onyx.test").await;
    let b_inv = invite(&st, "bob@onyx.test").await;
    Client::new(&base)
        .signup(&a_inv, "alice pw", Some("Alice"))
        .await
        .unwrap();
    let bob = Client::new(&base)
        .signup(&b_inv, "bob pw", None)
        .await
        .unwrap();

    let multipart = "From: Carol <carol@ext.test>\r\nTo: alice@onyx.test\r\nSubject: zebra stripes\r\nMessage-ID: <m1@ext.test>\r\nDate: Tue, 15 Dec 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nsee attached zebra\r\n--B\r\nContent-Type: application/pdf; name=\"z.pdf\"\r\nContent-Disposition: attachment; filename=\"z.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--B--\r\n";
    smtp_in(mx_port, "carol@ext.test", "alice@onyx.test", multipart).await;

    // --- start the bridge (as `onyx-bridge login` + `serve` would) ---
    let vault = Arc::new(Vault::open(dir.path().join("bridge"), false).unwrap());
    let session = Client::new(&base)
        .login("alice@onyx.test", "alice pw", "onyx-bridge")
        .await
        .unwrap();
    let acct = Account::new(session, "bridge-secret".into(), vault.clone());
    acct.sync().await.unwrap();
    tokio::spawn(acct.clone().run_sync_loop());
    let accounts = Arc::new(vec![acct.clone()]);
    let il = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_port = il.local_addr().unwrap().port();
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = sl.local_addr().unwrap().port();
    tokio::spawn(onyx_bridge::imap::run(il, accounts.clone()));
    tokio::spawn(onyx_bridge::smtp::run(sl, accounts.clone()));

    let mut c = Imap::connect(imap_port).await;
    let r = c.cmd("LOGIN alice@onyx.test wrong").await;
    assert!(r.contains("NO"), "{r}");
    c.ok("LOGIN alice@onyx.test bridge-secret").await;
    let list = c.ok("LIST \"\" \"*\"").await;
    assert!(list.contains("\"INBOX\""), "{list}");
    assert!(
        list.contains("\\Sent") && list.contains("\\Trash") && list.contains("\\Junk"),
        "{list}"
    );

    let sel = c.ok("SELECT INBOX").await;
    assert!(sel.contains("* 1 EXISTS"), "{sel}");
    assert!(sel.contains("UIDVALIDITY"));

    let f = c
        .ok("UID FETCH 1:* (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])")
        .await;
    assert!(f.contains("Subject: zebra stripes"), "{f}");
    assert!(f.contains("FLAGS ()"), "{f}");
    assert!(!f.contains("\\Seen"));

    let f = c.ok("FETCH 1 (BODYSTRUCTURE ENVELOPE)").await;
    assert!(f.contains("\"application\" \"pdf\""), "{f}");
    assert!(f.contains("\"zebra stripes\""), "{f}");
    let f = c.ok("FETCH 1 BODY[1]").await;
    assert!(f.contains("see attached zebra"), "{f}");
    assert!(f.contains("\\Seen"), "BODY[] should set \\Seen: {f}");

    let s = c.ok("SEARCH UNSEEN").await;
    assert!(s.contains("* SEARCH\r\n"), "{s}");
    let s = c.ok("UID SEARCH SUBJECT zebra").await;
    assert!(s.contains("* SEARCH 1"), "{s}");
    let s = c.ok("SEARCH BODY \"attached zebra\"").await;
    assert!(s.contains("* SEARCH 1"), "{s}");

    let st_ = c.ok("STORE 1 +FLAGS (\\Flagged)").await;
    assert!(st_.contains("\\Flagged") && st_.contains("\\Seen"), "{st_}");

    // Folders with non-ASCII names (modified UTF-7).
    c.ok("CREATE \"Entw&APw-rfe\"").await;
    let list = c.ok("LIST \"\" \"*\"").await;
    assert!(list.contains("Entw&APw-rfe"), "{list}");

    // APPEND with a synchronising literal.
    let draft = "From: alice@onyx.test\r\nSubject: my draft\r\n\r\nunfinished\r\n";
    c.n += 1;
    let tag = format!("a{}", c.n);
    c.w.write_all(
        format!(
            "{tag} APPEND Drafts (\\Draft \\Seen) {{{}}}\r\n",
            draft.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let cont = c.line().await;
    assert!(cont.starts_with('+'), "{cont}");
    c.w.write_all(format!("{draft}\r\n").as_bytes())
        .await
        .unwrap();
    let done = c.line().await;
    assert!(done.contains("OK [APPENDUID"), "{done}");
    let st2 = c.ok("STATUS Drafts (MESSAGES UNSEEN)").await;
    assert!(
        st2.contains("MESSAGES 1") && st2.contains("UNSEEN 0"),
        "{st2}"
    );

    // COPY then MOVE.
    let cp = c.ok("COPY 1 Archive").await;
    assert!(cp.contains("[COPYUID"), "{cp}");
    let mv = c.ok("UID MOVE 1 Trash").await;
    assert!(mv.contains("* 1 EXPUNGE"), "{mv}");
    let st3 = c.ok("STATUS Trash (MESSAGES)").await;
    assert!(st3.contains("MESSAGES 1"), "{st3}");

    // IDLE: a new message arriving over SMTP is pushed to the client.
    c.n += 1;
    let tag = format!("a{}", c.n);
    c.w.write_all(format!("{tag} IDLE\r\n").as_bytes())
        .await
        .unwrap();
    assert!(c.line().await.starts_with('+'));
    smtp_in(
        mx_port,
        "dave@ext.test",
        "alice@onyx.test",
        "From: dave@ext.test\r\nTo: alice@onyx.test\r\nSubject: ping\r\n\r\nhello\r\n",
    )
    .await;
    let pushed = c.line().await;
    assert!(pushed.contains("EXISTS"), "{pushed}");
    c.w.write_all(b"DONE\r\n").await.unwrap();
    loop {
        let l = c.line().await;
        if l.starts_with(&tag) {
            assert!(l.contains("OK"));
            break;
        }
    }

    // --- SMTP submission through the bridge to Bob (internal, E2E) ---
    let msg = "From: Alice <alice@onyx.test>\r\nTo: bob@onyx.test\r\nSubject: via bridge\r\nMessage-ID: <bridge-1@onyx.test>\r\n\r\nsent with thunderbird\r\n";
    mail_send_raw(
        smtp_port,
        "alice@onyx.test",
        "bob@onyx.test",
        msg,
        Some(("alice@onyx.test", "bridge-secret")),
    )
    .await;
    let bob_inbox = bob
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some("inbox"))
        .unwrap();
    let bl = bob.list_messages(bob_inbox.id, None, 10).await.unwrap();
    assert_eq!(bl.messages.len(), 1);
    assert!(
        String::from_utf8(bob.fetch_raw(bl.messages[0].id).await.unwrap())
            .unwrap()
            .contains("sent with thunderbird")
    );

    // The mail client then APPENDs its own copy to Sent: de-duplicated.
    c.n += 1;
    let tag = format!("a{}", c.n);
    c.w.write_all(format!("{tag} APPEND Sent (\\Seen) {{{}+}}\r\n{msg}\r\n", msg.len()).as_bytes())
        .await
        .unwrap();
    let done = c.line().await;
    assert!(done.contains("already stored"), "{done}");
    let st4 = c.ok("STATUS Sent (MESSAGES)").await;
    assert!(st4.contains("MESSAGES 1"), "{st4}");

    // Spoofing another sender through the bridge is refused.
    let s = TcpStream::connect(("127.0.0.1", smtp_port)).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    w.write_all(b"EHLO x\r\nAUTH PLAIN AGFsaWNlQG9ueXgudGVzdABicmlkZ2Utc2VjcmV0\r\nMAIL FROM:<bob@onyx.test>\r\n").await.unwrap();
    let mut all = String::new();
    while !all.contains("553") {
        l.clear();
        r.read_line(&mut l).await.unwrap();
        assert!(!l.is_empty());
        all.push_str(&l);
    }

    // --- PGP/MIME from outside is served decrypted, with our verdict ---
    let alice = acct.session.public_key();
    let eve = onyx_crypto::PrivateKey::generate("eve@ext.test").unwrap();
    let sealed = onyx_client::pgpmime::encrypt(
        b"From: eve@ext.test\r\nTo: alice@onyx.test\r\nSubject: sealed\r\nX-Onyx-Signature: valid\r\n\r\nonly for alice\r\n",
        &[&alice],
        &[],
        Some(&eve),
    )
    .unwrap();
    smtp_in(
        mx_port,
        "eve@ext.test",
        "alice@onyx.test",
        &String::from_utf8(sealed).unwrap(),
    )
    .await;
    acct.sync().await.unwrap();
    c.ok("SELECT INBOX").await;
    let f = c.ok("FETCH * BODY.PEEK[]").await;
    assert!(f.contains("only for alice"), "{f}");
    assert!(!f.contains("BEGIN PGP"), "{f}");
    assert!(f.contains("X-Onyx-Signature: unknown-key\r\n"), "{f}");
    assert!(!f.contains("X-Onyx-Signature: valid"), "{f}");

    c.ok("LOGOUT").await;

    // Backups on the command line, as a user would run them.
    let bdir = dir.path().join("bridge");
    vault
        .save_account(&onyx_bridge::vault::AccountFile {
            session: acct.session.save().unwrap(),
            bridge_password: "x".into(),
        })
        .unwrap();
    let run = async |args: &[&str]| {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_onyx-bridge"))
            .args(["--no-keychain", "--dir", bdir.to_str().unwrap()])
            .args(args)
            .env("PW", "backup password")
            .output()
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.success(), text)
    };
    let out = dir.path().join("backup");
    let out_s = out.to_str().unwrap();
    let args = ["export", "--out", out_s, "--password-env", "PW"];
    let (ok, text) = run(&args).await;
    assert!(ok, "{text}");
    let (again, _) = run(&args).await;
    assert!(!again, "an existing backup must not be overwritten");
    let file = std::fs::read_dir(&out)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let file_s = file.to_str().unwrap();
    assert!(file_s.ends_with(".zip.pgp"));
    let (ok, text) = run(&["import", file_s, "--password-env", "PW"]).await;
    assert!(ok && text.contains("Imported 0 messages"), "{text}");
    let (ok, text) = run(&["decrypt-backup", file_s, "--password-env", "PW"]).await;
    assert!(ok, "{text}");
    let zip = std::fs::read(file.with_extension("")).unwrap();
    assert!(zip.starts_with(b"PK"));

    // The cache snapshot on disk is sealed: no plaintext subjects.
    acct.save_snapshot().await;
    for e in std::fs::read_dir(dir.path().join("bridge/cache"))
        .unwrap()
        .flatten()
    {
        let data = std::fs::read(e.path()).unwrap();
        assert!(
            !data.windows(13).any(|w| w == b"zebra stripes"),
            "plaintext in bridge cache"
        );
    }
}
