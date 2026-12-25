//! OpenPGP mail with the outside: which key is used, who can tell what
//! from the result, learning keys, and GnuPG on the other side.

mod common;

use std::process::{Command, Stdio};

use onyx_client::{Contact, KeySource, Learned, SendOptions, Session};
use onyx_crypto::message::Verdict;
use onyx_crypto::{PrivateKey, pgpmail};
use onyx_proto::*;

/// Queued outside mail: recipients and message.
async fn queued(h: &common::Harness) -> Vec<(Vec<String>, String)> {
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT rcpts, sealed FROM outbound ORDER BY id")
            .fetch_all(&h.st.db)
            .await
            .unwrap();
    sqlx::query("DELETE FROM outbound")
        .execute(&h.st.db)
        .await
        .unwrap();
    rows.into_iter()
        .map(|(r, s)| {
            let raw = onyx_server::smtp::outbound::unseal(&h.st.secret, &s).unwrap();
            (
                serde_json::from_str(&r).unwrap(),
                String::from_utf8(raw).unwrap(),
            )
        })
        .collect()
}

async fn send(s: &Session, from: &str, to: &[&str], bcc: &[&str], subject: &str) {
    send_with(s, from, to, bcc, subject, &SendOptions::default())
        .await
        .unwrap();
}

async fn send_with(
    s: &Session,
    from: &str,
    to: &[&str],
    bcc: &[&str],
    subject: &str,
    opts: &SendOptions<'_>,
) -> onyx_client::Result<SendResponse> {
    let v = |l: &[&str]| l.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    let raw = s.build_message_as(
        from,
        None,
        &v(to),
        &[],
        &v(bcc),
        subject,
        "the secret text",
        None,
        None,
        &[],
    );
    let mut all = v(to);
    all.extend(v(bcc));
    s.send_raw_with(from, &all, &raw, opts).await
}

/// Save `key` on a contact for `email`.
async fn pin(s: &Session, email: &str, key: &PrivateKey) {
    let mut c = Contact::new("Pinned", vec![email.into()]);
    c.pgp_key = key.public_key().to_armored().unwrap();
    s.save_contact(None, &c).await.unwrap();
}

fn opens(raw: &str, k: &PrivateKey) -> bool {
    pgpmail::open(raw.as_bytes(), Some(k), &[]).inner.is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_key_is_used() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = PrivateKey::generate("bob@ext.test").unwrap();
    pin(&ann, "Bob@ext.test", &bob).await;

    let plan = ann.plan_recipients(&["bob@EXT.test".into()]).await.unwrap();
    assert_eq!(plan.external_encrypted[0].2, KeySource::Contact);

    send(&ann, "ann@onyx.test", &["bob@ext.test"], &[], "one").await;
    let q = queued(&h).await;
    assert_eq!(q.len(), 1);
    assert!(!q[0].1.contains("the secret text"));
    let o = pgpmail::open(q[0].1.as_bytes(), Some(&bob), &[ann.public_key()]);
    assert_eq!(o.verdict, Verdict::Valid(ann.public_key().fingerprint()));
    assert_eq!(
        pgpmail::protected_subject(q[0].1.as_bytes(), &o).as_deref(),
        Some("one")
    );
    // Autocrypt offers our key for answers.
    let ac = pgpmail::autocrypt(q[0].1.as_bytes()).unwrap();
    assert_eq!(ac.key.fingerprint(), ann.public_key().fingerprint());

    // Switched off for one message.
    let off = SendOptions {
        no_encrypt: true,
        ..Default::default()
    };
    send_with(&ann, "ann@onyx.test", &["bob@ext.test"], &[], "two", &off)
        .await
        .unwrap();
    assert!(queued(&h).await[0].1.contains("the secret text"));

    // The key vanished after the user was told the mail would be encrypted.
    let gone = ["cy@ext.test".to_string()];
    let strict = SendOptions {
        require_encrypted: &gone,
        ..Default::default()
    };
    let r = send_with(
        &ann,
        "ann@onyx.test",
        &["cy@ext.test"],
        &[],
        "three",
        &strict,
    )
    .await;
    assert!(r.is_err());
    assert!(queued(&h).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_recipients_each_get_the_best_form() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = PrivateKey::generate("bob@ext.test").unwrap();
    pin(&ann, "bob@ext.test", &bob).await;
    let to = ["bob@ext.test", "cy@ext.test"];
    send(&ann, "ann@onyx.test", &to, &[], "mixed").await;
    let q = queued(&h).await;
    assert_eq!(q.len(), 2);
    for (rcpts, raw) in &q {
        let plain = raw.contains("the secret text");
        assert_eq!(rcpts, &[if plain { to[1] } else { to[0] }]);
        assert_eq!(opens(raw, &bob), !plain);
    }
    // Held by the server, both forms are still there.
    let later = SendOptions {
        send_at: Some(onyx_client::now_secs() + 3600),
        ..Default::default()
    };
    let r = send_with(&ann, "ann@onyx.test", &to, &[], "later", &later)
        .await
        .unwrap();
    let id = r.scheduled.unwrap().id;
    ann.reschedule(id, onyx_client::now_secs() + 1)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    onyx_server::scheduled::run_once(&h.st).await.unwrap();
    assert_eq!(queued(&h).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masked_mail_does_not_identify_the_sender() {
    let h = common::start(&[], "").await;
    let mut ann = h.user("ann@onyx.test", false).await;
    let prefs = Prefs {
        attach_key: Some(true),
        ..Default::default()
    };
    ann.set_prefs(&prefs).await.unwrap();
    let bob = PrivateKey::generate("bob@ext.test").unwrap();
    pin(&ann, "bob@ext.test", &bob).await;
    let mask = ann.create_masked(&Default::default(), true).await.unwrap();
    let mask = mask.address.address;
    send(&ann, &mask, &["bob@ext.test"], &[], "shop").await;
    send(&ann, &mask, &["cy@ext.test"], &[], "shop").await;
    for (_, raw) in queued(&h).await {
        assert!(!raw.to_lowercase().contains("autocrypt"));
        assert!(!raw.contains("BEGIN PGP PUBLIC KEY"));
        let o = pgpmail::open(raw.as_bytes(), Some(&bob), &[ann.public_key()]);
        assert_eq!(o.verdict, Verdict::Unsigned);
        if let Some(i) = o.inner {
            assert!(!String::from_utf8(i).unwrap().contains("PGP PUBLIC KEY"));
        }
        // Not encrypted to the sender's key, which would show its ID.
        assert!(!opens(&raw, ann.private_key()));
    }
    // From the real address the key does go along.
    send(&ann, "ann@onyx.test", &["cy@ext.test"], &[], "hi").await;
    let raw = &queued(&h).await[0].1;
    let k = pgpmail::attached_key(raw.as_bytes(), &Default::default()).unwrap();
    assert_eq!(k.fingerprint(), ann.public_key().fingerprint());
    assert!(raw.contains("the secret text"));
}

/// Two servers whose users write to each other: the first message is in
/// the clear, everything after it is encrypted and signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_servers_learn_each_others_keys() {
    let (a, b) = (
        common::start(&[], "").await,
        common::start(&["other.test"], "").await,
    );
    let ann = a.user("ann@onyx.test", false).await;
    let bob = b.user("bob@other.test", false).await;
    let hand_over = async |to: &common::Harness, host: &str, from: &str, rcpt: &str, raw: &str| {
        let raw = format!(
            "Authentication-Results: mail.onyx.test; dmarc=pass header.from={host}; dkim=pass header.d={host}\r\n{raw}"
        );
        let r = to.lmtp(from, &[rcpt], &raw).await;
        assert!(
            r.ends_with(&["354".into(), "250".into(), "221".into()]),
            "{r:?}"
        );
    };
    let newest = async |s: &Session| {
        let id = common::mailbox(s, role::INBOX).await;
        let m = s
            .list_messages(id, None, 1)
            .await
            .unwrap()
            .messages
            .remove(0);
        let sum = s.decrypt_summary(&m).unwrap();
        assert_eq!(sum.auth_results.as_deref(), Some("pass"));
        (s.fetch_raw(m.id).await.unwrap(), m.received_at)
    };

    send(&ann, "ann@onyx.test", &["bob@other.test"], &[], "hello").await;
    let q = queued(&a).await;
    assert!(q[0].1.contains("the secret text"));
    hand_over(&b, "onyx.test", "ann@onyx.test", "bob@other.test", &q[0].1).await;
    let (raw, at) = newest(&bob).await;
    let o = bob.open_mail(&raw).await;
    assert_eq!(o.verdict, Verdict::Unsigned);
    // Server b also hosts onyx.test, but bob's client only knows its own
    // domain, and ann is no user there.
    assert_eq!(
        bob.learn_key(&raw, &o, at).await.unwrap(),
        Some(Learned::New)
    );
    assert_eq!(bob.learn_key(&raw, &o, at).await.unwrap(), None);
    let known = bob.peer_keys().await.unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].addr, "ann@onyx.test");
    assert!(known[0].mutual);
    // The server cannot tell whose key it keeps.
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT tag, data FROM items")
        .fetch_all(&b.st.db)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].1.windows(3).any(|w| w == b"ann"));

    let plan = ann
        .plan_recipients(&["bob@other.test".into()])
        .await
        .unwrap();
    assert_eq!(plan.external_plain.len(), 1);

    // Ann learns Bob's key the same way.
    send(&bob, "bob@other.test", &["ann@far.test"], &[], "x").await;
    let q = queued(&b).await;
    hand_over(&a, "other.test", "bob@other.test", "ann@onyx.test", &q[0].1).await;
    let (raw, at) = newest(&ann).await;
    let o = ann.open_mail(&raw).await;
    ann.learn_key(&raw, &o, at).await.unwrap();

    send(&ann, "ann@onyx.test", &["bob@other.test"], &[], "again").await;
    let q = queued(&a).await;
    assert!(!q[0].1.contains("the secret text"));
    hand_over(&b, "onyx.test", "ann@onyx.test", "bob@other.test", &q[0].1).await;
    let (raw, _) = newest(&bob).await;
    let o = bob.open_mail(&raw).await;
    assert!(o.encrypted);
    assert_eq!(o.verdict, Verdict::Valid(ann.public_key().fingerprint()));

    // A forged message signed by somebody else is flagged.
    let eve = PrivateKey::generate("ann@onyx.test").unwrap();
    let forged = onyx_client::pgpmime::encrypt(
        b"From: ann@onyx.test\r\nTo: bob@other.test\r\nSubject: pay\r\n\r\nx",
        &[&bob.public_key()],
        &[],
        Some(&eve),
    )
    .unwrap();
    let o = bob.open_mail(&forged).await;
    assert!(!matches!(o.verdict, Verdict::Valid(_)), "{:?}", o.verdict);

    bob.forget_peer_key("Ann@onyx.test").await.unwrap();
    assert!(bob.peer_key("ann@onyx.test").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_between_users_is_marked() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    send(&ann, "ann@onyx.test", &["bob@onyx.test"], &[], "hi").await;
    let id = common::mailbox(&bob, role::INBOX).await;
    let m = &bob.list_messages(id, None, 1).await.unwrap().messages[0];
    assert!(m.flags.iter().any(|f| f == flag::INTERNAL));
}

/// A GnuPG home directory with a fresh key.
struct Gpg(tempfile::TempDir);

impl Gpg {
    fn new(uid: &str) -> Option<Self> {
        Command::new("gpg").arg("--version").output().ok()?;
        let g = Self(tempfile::tempdir().unwrap());
        g.run(
            &["--quick-gen-key", uid, "default", "default", "never"],
            b"",
        );
        Some(g)
    }

    fn run(&self, args: &[&str], input: &[u8]) -> (String, String) {
        use std::io::Write;
        let mut c = Command::new("gpg")
            .arg("--homedir")
            .arg(self.0.path())
            .args(["--batch", "--yes", "--passphrase", "", "--pinentry-mode"])
            .args(["loopback", "--trust-model", "always"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input).unwrap();
        let o = c.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "gpg {args:?}: {err}");
        (String::from_utf8(o.stdout).unwrap(), err)
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.0.path())
            .args(["--kill", "all"])
            .status();
    }
}

fn armored(raw: &str) -> &str {
    let a = raw.find("-----BEGIN PGP MESSAGE").unwrap();
    let end = "-----END PGP MESSAGE-----";
    &raw[a..raw.find(end).unwrap() + end.len()]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gnupg_on_the_other_side() {
    let Some(gpg) = Gpg::new("bob@ext.test") else {
        eprintln!("gpg is not installed; skipped");
        return;
    };
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = gpg.run(&["--armor", "--export", "bob@ext.test"], b"").0;
    let mut c = Contact::new("Bob", vec!["bob@ext.test".into()]);
    c.pgp_key = bob;
    ann.save_contact(None, &c).await.unwrap();

    // Ours to theirs, visible and as Bcc.
    let ours = ann.public_key().to_armored().unwrap();
    gpg.run(&["--import"], ours.as_bytes());
    send(&ann, "ann@onyx.test", &["bob@ext.test"], &[], "to gpg").await;
    let raw = queued(&h).await.remove(0).1;
    let (text, log) = gpg.run(&["--decrypt"], armored(&raw).as_bytes());
    assert!(text.contains("the secret text"), "{text}");
    assert!(log.contains("Good signature"), "{log}");
    send(&ann, "ann@onyx.test", &[], &["bob@ext.test"], "bcc").await;
    let raw = queued(&h).await.remove(0).1;
    assert!(!raw.contains("bob@ext.test"));
    let packets = gpg.run(&["--list-packets"], armored(&raw).as_bytes());
    assert!(packets.0.contains("keyid 0000000000000000"), "{packets:?}");
    let (text, _) = gpg.run(&["--decrypt"], armored(&raw).as_bytes());
    assert!(text.contains("the secret text"));

    // Theirs to ours: encrypted and signed, and only signed.
    let inner = "Content-Type: text/plain\r\n\r\nfrom gnupg\r\n";
    let ct = gpg
        .run(
            &["--armor", "--sign", "--encrypt", "-r", "ann@onyx.test"],
            inner.as_bytes(),
        )
        .0;
    let head = "From: bob@ext.test\r\nTo: ann@onyx.test\r\nSubject: s\r\n";
    let msg = format!(
        "{head}Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n{ct}\r\n--b--\r\n"
    );
    let o = ann.open_mail(msg.as_bytes()).await;
    assert!(matches!(o.verdict, Verdict::Valid(_)), "{:?}", o.verdict);
    assert_eq!(o.inner.as_deref(), Some(inner.as_bytes()));

    let sig = gpg
        .run(&["--armor", "--detach-sign"], inner.trim_end().as_bytes())
        .0;
    let signed = |text: &str| {
        format!(
            "{head}Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=b\r\n\r\n--b\r\n{}\r\n--b\r\nContent-Type: application/pgp-signature\r\n\r\n{sig}\r\n--b--\r\n",
            text.trim_end()
        )
    };
    let o = ann.open_mail(signed(inner).as_bytes()).await;
    assert!(matches!(o.verdict, Verdict::Valid(_)), "{:?}", o.verdict);
    let bad = signed(&inner.replace("gnupg", "mallory"));
    let o = ann.open_mail(bad.as_bytes()).await;
    assert_eq!(o.verdict, Verdict::Invalid);
}
