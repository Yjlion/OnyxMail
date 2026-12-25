//! Notifications of new mail, with a push service of our own.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use onyx_client::Session;
use onyx_proto::*;
use p256::elliptic_curve::sec1::ToEncodedPoint;

type Received = Arc<Mutex<Vec<(String, HeaderMap, Vec<u8>)>>>;

/// Accepts everything, except for the browser "gone".
async fn push_service() -> (String, Received) {
    let got: Received = Default::default();
    let app = axum::Router::new()
        .route(
            "/{id}",
            axum::routing::post(
                async |State(got): State<Received>,
                       Path(id): Path<String>,
                       h: HeaderMap,
                       body: axum::body::Bytes| {
                    let gone = id == "gone";
                    got.lock().unwrap().push((id, h, body.to_vec()));
                    if gone {
                        StatusCode::GONE
                    } else {
                        StatusCode::CREATED
                    }
                },
            ),
        )
        .with_state(got.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, got)
}

struct Browser {
    key: p256::SecretKey,
    auth: [u8; 16],
    req: PushSubscribeRequest,
}

impl Browser {
    fn new(endpoint: String, show_sender: bool) -> Self {
        let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let auth: [u8; 16] = rand::random();
        let point = key.public_key().to_encoded_point(false);
        let req = PushSubscribeRequest {
            endpoint,
            p256dh: B64URL.encode(point.as_bytes()),
            auth: B64URL.encode(auth),
            show_sender,
            label: "Test".into(),
        };
        Self { key, auth, req }
    }

    /// Decrypt as a browser does (RFC 8291).
    fn open(&self, body: &[u8]) -> serde_json::Value {
        let (salt, theirs, ct) = (&body[..16], &body[21..86], &body[86..]);
        let hkdf = |salt: &[u8], ikm: &[u8], info: &[u8], n: usize| {
            let mut out = vec![0u8; n];
            hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
                .expand(info, &mut out)
                .unwrap();
            out
        };
        let pk = p256::PublicKey::from_sec1_bytes(theirs).unwrap();
        let shared = p256::ecdh::diffie_hellman(self.key.to_nonzero_scalar(), pk.as_affine());
        let own = self.key.public_key().to_encoded_point(false);
        let info = [b"WebPush: info\0", own.as_bytes(), theirs].concat();
        let ikm = hkdf(&self.auth, shared.raw_secret_bytes(), &info, 32);
        let cek = hkdf(salt, &ikm, b"Content-Encoding: aes128gcm\0", 16);
        let nonce = hkdf(salt, &ikm, b"Content-Encoding: nonce\0", 12);
        let plain = aes_gcm::Aes128Gcm::new_from_slice(&cek)
            .unwrap()
            .decrypt(nonce.as_slice().into(), ct)
            .unwrap();
        serde_json::from_slice(plain.strip_suffix(&[2]).unwrap()).unwrap()
    }
}

async fn wait(got: &Received, n: usize) -> Vec<(String, HeaderMap, Vec<u8>)> {
    for _ in 0..80 {
        if got.lock().unwrap().len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    std::mem::take(&mut *got.lock().unwrap())
}

/// The token names the push service and is signed with the offered key.
fn check_vapid(h: &HeaderMap, key: &str, aud: &str) {
    use p256::ecdsa::signature::Verifier;
    let auth = h["authorization"].to_str().unwrap();
    let (t, k) = auth
        .strip_prefix("vapid t=")
        .unwrap()
        .split_once(", k=")
        .unwrap();
    assert_eq!(k, key);
    let (text, sig) = t.rsplit_once('.').unwrap();
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&B64URL.decode(k).unwrap()).unwrap();
    let sig = p256::ecdsa::Signature::from_slice(&B64URL.decode(sig).unwrap()).unwrap();
    vk.verify(text.as_bytes(), &sig).unwrap();
    let claims = B64URL.decode(text.split_once('.').unwrap().1).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(claims["aud"], aud);
    assert_eq!(claims["sub"], "mailto:postmaster@onyx.test");
}

fn letter(i: u32) -> String {
    format!(
        "From: Zoe <zoe@ext.test>\r\nTo: ann@onyx.test\r\nSubject: secret plans {i}\r\nMessage-ID: <{i}@x>\r\n\r\nhidden words\r\n"
    )
}

async fn send(from: &Session, to: &str) {
    let raw = format!(
        "From: <{}>\r\nTo: <{to}>\r\nSubject: secret\r\n\r\nhi\r\n",
        from.account.username
    );
    from.send_raw(&from.account.username, &[to.to_string()], raw.as_bytes())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_mail_is_announced() {
    let h = common::start(&[], "[push]\nallow_private_endpoints = true").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let (base, got) = push_service().await;
    let key = ann.push_key().await.unwrap().unwrap();
    let full = Browser::new(format!("{base}/full"), true);
    let discreet = Browser::new(format!("{base}/discreet"), false);
    let gone = Browser::new(format!("{base}/gone"), true);
    for b in [&full, &discreet, &gone] {
        ann.push_subscribe(&b.req).await.unwrap();
        ann.push_subscribe(&b.req).await.unwrap(); // renewing changes nothing
    }
    assert_eq!(ann.push_devices().await.unwrap().len(), 3);

    // Three at once make one notification.
    for i in 0..3 {
        h.smtp("zoe@ext.test", &["ann@onyx.test"], &letter(i)).await;
    }
    let inbox = common::mailbox(&ann, role::INBOX).await;
    let newest = ann.list_messages(inbox, None, 1).await.unwrap().messages[0].id;
    let r = wait(&got, 3).await;
    assert_eq!(r.len(), 3);
    for (id, head, body) in &r {
        check_vapid(head, &key, &base);
        assert_eq!(head["content-encoding"], "aes128gcm");
        assert!(head.contains_key("ttl"));
        let b = match id.as_str() {
            "full" => &full,
            "discreet" => &discreet,
            _ => continue,
        };
        let v = b.open(body);
        assert_eq!(v["n"], 3);
        assert_eq!(v["mailbox"], inbox);
        assert_eq!(v["id"], newest);
        let sender = (id == "full").then_some("zoe@ext.test");
        assert_eq!(v["from"].as_str(), sender);
        let text = v.to_string();
        assert!(!text.contains("secret") && !text.contains("hidden") && !text.contains("Zoe"));
    }
    // A browser that no longer exists is forgotten.
    for _ in 0..30 {
        if ann.push_devices().await.unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left = ann.push_devices().await.unwrap();
    assert_eq!(left.len(), 2);

    // Mail between users of this server, too; nothing for the sender.
    bob.push_subscribe(&Browser::new(format!("{base}/bob"), true).req)
        .await
        .unwrap();
    send(&bob, "ann@onyx.test").await;
    let r = wait(&got, 2).await;
    assert_eq!(r.len(), 2);
    let (_, _, body) = r.iter().find(|(id, ..)| id == "full").unwrap();
    assert_eq!(full.open(body)["from"], "bob@onyx.test");

    // Spam is silent, and so is everything after a password change.
    h.st.push.as_ref().unwrap().new_mail(
        ann.account_id(&h).await,
        role::SPAM,
        &ann.list_messages(inbox, None, 1).await.unwrap().messages[0],
        "x@y.test",
    );
    let mut ann = ann;
    ann.change_password("ann@onyx.test's long passphrase", "another password")
        .await
        .unwrap();
    assert!(ann.push_devices().await.unwrap().is_empty());
    h.smtp("zoe@ext.test", &["ann@onyx.test"], &letter(9)).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(got.lock().unwrap().is_empty());
}

trait AccountId {
    async fn account_id(&self, h: &common::Harness) -> i64;
}

impl AccountId for Session {
    async fn account_id(&self, h: &common::Harness) -> i64 {
        sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
            .bind(&self.account.username)
            .fetch_one(&h.st.db)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_unsafe_addresses() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    for url in [
        "http://push.example/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://10.0.0.1/x",
        "https://2130706433/x",
        "https://push.example:8443/x",
        "https://user@push.example/x",
        "file:///etc/passwd",
        "nonsense",
    ] {
        let r = ann
            .push_subscribe(&Browser::new(url.into(), true).req)
            .await;
        assert!(r.is_err(), "{url}");
    }
    let mut bad = Browser::new("https://push.example/x".into(), true).req;
    bad.auth = "short".into();
    assert!(ann.push_subscribe(&bad).await.is_err());

    let good = Browser::new("https://push.example/x".into(), true).req;
    let d = ann.push_subscribe(&good).await.unwrap();
    // Others neither see nor remove it.
    assert!(bob.push_devices().await.unwrap().is_empty());
    assert!(bob.push_unsubscribe(&d.id).await.is_err());
    assert_eq!(ann.push_devices().await.unwrap().len(), 1);
    ann.push_unsubscribe(&d.id).await.unwrap();
    assert!(ann.push_devices().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn can_be_turned_off() {
    let h = common::start(&[], "[push]\nenabled = false").await;
    let ann = h.user("ann@onyx.test", false).await;
    assert_eq!(ann.push_key().await.unwrap(), None);
    let b = Browser::new("https://push.example/x".into(), true);
    assert!(ann.push_subscribe(&b.req).await.is_err());
}

/// The next reminder is pushed with the time only, and those of changed or
/// removed occurrences are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_reminders() {
    use onyx_calendar::{Event, Rule, When, edit};
    let (base, got) = push_service().await;
    let h = common::start(&[], "[push]\nallow_private_endpoints = true\n").await;
    let ann = h.user("ann@onyx.test", false).await;
    let b = Browser::new(format!("{base}/ann"), true);
    ann.push_subscribe(&b.req).await.unwrap();
    let info = onyx_client::calendar::CalendarInfo::default();
    let cal = ann.create_calendar(&info).await.unwrap();

    let start = onyx_server::util::now() + 601;
    let mut e = Event::new("a", When::utc(start), When::utc(start + 60));
    e.title = "Secret dinner".into();
    e.reminders = vec![10];
    e.rule = Some(Rule::parse("FREQ=DAILY").unwrap());
    // Another one whose next occurrence is removed, and one that moved.
    let mut gone = e.clone();
    gone.uid = "b".into();
    let gone = edit::remove_one(&[gone], &When::utc(start), "UTC").save;
    let mut series = e.clone();
    series.uid = "c".into();
    let mut moved = series.clone();
    moved.rule = None;
    moved.recurrence_id = Some(When::utc(start));
    moved.start = When::utc(start + 7200);
    moved.end = None;
    let all = [vec![e, series, moved], gone].concat();
    ann.change_events(&cal, &all, &[]).await.unwrap();

    assert_eq!(onyx_server::reminders::send_due(&h.st).await.unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(onyx_server::reminders::send_due(&h.st).await.unwrap(), 1);
    assert_eq!(onyx_server::reminders::send_due(&h.st).await.unwrap(), 0);
    let r = wait(&got, 1).await;
    let p = b.open(&r[0].2);
    assert_eq!(p, serde_json::json!({"t": "reminder", "n": 1, "at": start}));
    // Tomorrow's is planned.
    let next: Vec<i64> =
        sqlx::query_scalar("SELECT remind_at FROM items WHERE kind = 'event' ORDER BY remind_at")
            .fetch_all(&h.st.db)
            .await
            .unwrap();
    let day = start - 600 + 86400;
    assert_eq!(next, [start + 6600, day, day, day]);
}
