//! Two real nodes on localhost replicating to each other. The pullers are
//! driven by hand (`pull_once`) so concurrent changes can be staged
//! deterministically; one test also runs the background task.

use onyx_client::{Client, Session};
use onyx_proto::{Mailbox, UpdateMessageRequest, role};
use onyx_server::config::Config;
use onyx_server::replication::{self, peer};
use onyx_server::state::State;
use onyx_server::{admin, server};
use tokio::net::TcpListener;

const KEY: &str = "4f6e79784d61696c207265706c69636174696f6e2074657374206b657920313233";

struct Node {
    st: State,
    base: String,
    _dir: tempfile::TempDir,
}

/// Start nodes; each pulls from the one before it in a ring (with two
/// nodes: from each other).
async fn nodes(ids: &[&str]) -> Vec<Node> {
    let repl: Vec<TcpListener> = futures_join(ids.len()).await;
    let ports: Vec<u16> = repl
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    let mut out = vec![];
    for (i, (id, l)) in ids.iter().zip(repl).enumerate() {
        let peer_port = ports[(i + ports.len() - 1) % ports.len()];
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("replication.key"), KEY).unwrap();
        let cfg_text = format!(
            "hostname = \"mx-{id}.onyx.test\"\ndomains = [\"onyx.test\"]\ndata_dir = \"{}\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n\
             [replication]\nnode_id = \"{id}\"\npeer_url = \"http://127.0.0.1:{peer_port}\"\n\
             listen = \"127.0.0.1:{}\"\ntls = false\n",
            dir.path().display(),
            ports[i]
        );
        let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
        cfg.normalize();
        cfg.validate().unwrap();
        // Both nodes share the server secret (export-secrets / import-secrets).
        std::fs::write(cfg.secret_path(), [7u8; 32]).unwrap();
        let st = server::build_state(cfg, false).await.unwrap();
        tokio::spawn(server::serve_replication(st.clone(), l, None));
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", http.local_addr().unwrap());
        tokio::spawn(server::serve_http(st.clone(), http, None));
        out.push(Node {
            st,
            base,
            _dir: dir,
        });
    }
    out
}

async fn futures_join(n: usize) -> Vec<TcpListener> {
    let mut v = vec![];
    for _ in 0..n {
        v.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    v
}

/// Pull until nothing is left.
async fn sync(n: &Node) -> usize {
    let p = peer::Peer::new(&n.st).unwrap();
    let mut total = 0;
    loop {
        let k = peer::pull_once(&n.st, &p, 0).await.unwrap();
        if k == 0 {
            return total;
        }
        total += k;
    }
}

async fn sync_both(a: &Node, b: &Node) {
    for _ in 0..3 {
        sync(a).await;
        sync(b).await;
    }
}

async fn invite(st: &State, addr: &str) -> String {
    let inv = admin::add_user(&st.db, &st.cfg, addr, false, 7)
        .await
        .unwrap();
    inv.url.rsplit('/').next().unwrap().to_string()
}

fn by_role<'a>(boxes: &'a [Mailbox], r: &str) -> &'a Mailbox {
    boxes.iter().find(|m| m.role.as_deref() == Some(r)).unwrap()
}

async fn subjects(s: &Session, mailbox: i64) -> Vec<(i64, String, Vec<String>)> {
    let list = s.list_messages(mailbox, None, 100).await.unwrap();
    list.messages
        .iter()
        .map(|m| (m.id, s.decrypt_summary(m).unwrap().subject, m.flags.clone()))
        .collect()
}

async fn login(n: &Node, user: &str, pw: &str) -> Session {
    Client::new(&n.base).login(user, pw, "test").await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_converge() {
    let v = nodes(&["a", "b"]).await;
    let (a, b) = (&v[0], &v[1]);

    // Users made on A (CLI/admin) can sign up on A and log in on B.
    let token = invite(&a.st, "alice@onyx.test").await;
    let bob_token = invite(&a.st, "bob@onyx.test").await;
    sync_both(a, b).await;
    // The signup link works on the other node too.
    let alice_a = Client::new(&b.base)
        .signup(&token, "alice password!", Some("Alice"))
        .await
        .unwrap();
    let bob_a = Client::new(&a.base)
        .signup(&bob_token, "bob password!!", None)
        .await
        .unwrap();
    sync_both(a, b).await;
    let alice_b = login(b, "alice@onyx.test", "alice password!").await;
    let alice_a2 = login(a, "alice@onyx.test", "alice password!").await;
    assert_eq!(alice_b.account.fingerprint, alice_a.account.fingerprint);
    drop(alice_a);

    // Bob (on A) writes to Alice: the message and its blob reach B.
    bob_a
        .send_simple(
            &["alice@onyx.test".into()],
            &[],
            &[],
            "Cabin keys",
            "under the blue pot",
            None,
        )
        .await
        .unwrap();
    sync_both(a, b).await;
    let boxes_b = alice_b.mailboxes().await.unwrap();
    let inbox_b = by_role(&boxes_b, role::INBOX).id;
    let msgs_b = subjects(&alice_b, inbox_b).await;
    assert_eq!(msgs_b.len(), 1);
    assert_eq!(msgs_b[0].1, "Cabin keys");
    let raw = alice_b.fetch_raw(msgs_b[0].0).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("under the blue pot"));

    // Flags set on B show on A.
    alice_b
        .update_message(
            msgs_b[0].0,
            &UpdateMessageRequest {
                add_flags: vec!["\\Seen".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sync_both(a, b).await;
    let boxes_a = alice_a2.mailboxes().await.unwrap();
    let inbox_a = by_role(&boxes_a, role::INBOX).id;
    let msgs_a = subjects(&alice_a2, inbox_a).await;
    assert!(msgs_a[0].2.contains(&"\\Seen".to_string()));

    // Concurrent: A flags the message, B deletes it. The delete wins.
    alice_a2
        .update_message(
            msgs_a[0].0,
            &UpdateMessageRequest {
                add_flags: vec!["\\Flagged".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    alice_b.delete_message(msgs_b[0].0).await.unwrap();
    sync_both(a, b).await;
    assert!(subjects(&alice_a2, inbox_a).await.is_empty());
    assert!(subjects(&alice_b, inbox_b).await.is_empty());

    // Concurrent: both nodes create a folder with the same name. Both end
    // up with "Trips" and "Trips (2)", the same folder under each name.
    alice_a2.create_mailbox("Trips").await.unwrap();
    alice_b.create_mailbox("Trips").await.unwrap();
    sync_both(a, b).await;
    let names = |boxes: Vec<Mailbox>| {
        let mut v: Vec<String> = boxes
            .into_iter()
            .filter(|m| m.role.is_none())
            .map(|m| m.name)
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        names(alice_a2.mailboxes().await.unwrap()),
        ["Trips", "Trips (2)"]
    );
    assert_eq!(
        names(alice_b.mailboxes().await.unwrap()),
        ["Trips", "Trips (2)"]
    );

    // A message moved on A into a folder; B deletes the folder at the same
    // time: the message is gone on both.
    bob_a
        .send_simple(
            &["alice@onyx.test".into()],
            &[],
            &[],
            "Photos",
            "attached",
            None,
        )
        .await
        .unwrap();
    sync_both(a, b).await;
    let folder_a = alice_a2
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.name == "Trips")
        .unwrap();
    let folder_b = alice_b
        .mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.name == "Trips")
        .unwrap();
    let photo = subjects(&alice_a2, inbox_a).await[0].0;
    alice_a2
        .update_message(
            photo,
            &UpdateMessageRequest {
                mailbox_id: Some(folder_a.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    alice_b.delete_mailbox(folder_b.id).await.unwrap();
    sync_both(a, b).await;
    for s in [&alice_a2, &alice_b] {
        let boxes = s.mailboxes().await.unwrap();
        assert_eq!(names(boxes.clone()), ["Trips (2)"]);
        let total: u32 = boxes.iter().map(|m| m.total).sum();
        assert_eq!(total, 0, "the moved message went with the folder");
    }

    // Password change on B: the new password works on A, the old does not.
    let mut alice_b = alice_b;
    alice_b
        .change_password("alice password!", "new alice password")
        .await
        .unwrap();
    sync_both(a, b).await;
    login(a, "alice@onyx.test", "new alice password").await;
    assert!(
        Client::new(&a.base)
            .login("alice@onyx.test", "alice password!", "t")
            .await
            .is_err()
    );

    // Nothing is replicated back and forth forever.
    assert_eq!(sync(a).await + sync(b).await, 0);

    // The admin overview reports the link.
    let st = replication::status(&a.st).await.unwrap().unwrap();
    assert_eq!(st.node_id, "a");
    assert!(st.connected);
    assert_eq!(st.behind, 0);
    assert!(st.conflicts >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_peer_catches_up_and_resync() {
    let v = nodes(&["a", "b"]).await;
    let (a, b) = (&v[0], &v[1]);
    let token = invite(&a.st, "carol@onyx.test").await;
    let carol = Client::new(&a.base)
        .signup(&token, "carol password", None)
        .await
        .unwrap();
    // B is "offline": nothing is pulled while A keeps working.
    for i in 0..5 {
        carol
            .send_simple(
                &["carol@onyx.test".into()],
                &[],
                &[],
                &format!("note {i}"),
                "x",
                None,
            )
            .await
            .unwrap();
    }
    // B comes back and catches up (and A gets nothing new from B).
    sync(b).await;
    let carol_b = login(b, "carol@onyx.test", "carol password").await;
    let inbox = by_role(&carol_b.mailboxes().await.unwrap(), role::INBOX).id;
    assert_eq!(subjects(&carol_b, inbox).await.len(), 5);

    // A brand-new node C joins as A's peer with a resync instead of the log.
    let mut w = nodes(&["b"]).await;
    let c = w.pop().unwrap();
    // Point C at A (its own config points at itself in a one-node ring).
    let mut cfg = c.st.cfg.clone();
    cfg.replication.as_mut().unwrap().peer_url =
        a.st.repl
            .as_ref()
            .map(|_| format!("http://{}", repl_addr(a)))
            .unwrap();
    let c_st = server::build_state(cfg, false).await.unwrap();
    let report = replication::snapshot::resync(&c_st).await.unwrap();
    assert!(report.applied >= 6, "{report:?}");
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c_base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(c_st.clone(), http, None));
    let carol_c = Client::new(&c_base)
        .login("carol@onyx.test", "carol password", "t")
        .await
        .unwrap();
    let inbox = by_role(&carol_c.mailboxes().await.unwrap(), role::INBOX).id;
    assert_eq!(subjects(&carol_c, inbox).await.len(), 5);
    // After the snapshot, C continues from A's log: nothing to apply twice.
    let p = peer::Peer::new(&c_st).unwrap();
    assert_eq!(peer::pull_once(&c_st, &p, 0).await.unwrap(), 0);
}

fn repl_addr(n: &Node) -> std::net::SocketAddr {
    n.st.repl.as_ref().unwrap().cfg.listen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_task_and_bad_key() {
    let v = nodes(&["a", "b"]).await;
    let (a, b) = (&v[0], &v[1]);
    tokio::spawn(peer::run(b.st.clone()));
    let token = invite(&a.st, "dave@onyx.test").await;
    Client::new(&a.base)
        .signup(&token, "dave password", None)
        .await
        .unwrap();
    // The long-polling task picks the change up within a few seconds.
    let mut ok = false;
    for _ in 0..40 {
        if Client::new(&b.base)
            .login("dave@onyx.test", "dave password", "t")
            .await
            .is_ok()
        {
            ok = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(ok, "the background puller did not deliver the signup");

    // A request signed with another key is refused.
    let url = format!("http://{}/repl/status", repl_addr(a));
    let r = reqwest::Client::new()
        .get(&url)
        .header(
            "x-onyx-repl",
            replication::server::sign(
                b"wrong key",
                "GET",
                "/repl/status",
                onyx_server::util::now(),
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = reqwest::Client::new().get(&url).send().await.unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contacts_masked_and_allowed_senders_replicate() {
    let v = nodes(&["a", "b"]).await;
    let (a, b) = (&v[0], &v[1]);
    let token = invite(&a.st, "dana@onyx.test").await;
    let dana_a = Client::new(&a.base)
        .signup(&token, "dana password", None)
        .await
        .unwrap();
    let c = onyx_client::Contact {
        note: "private note".into(),
        ..onyx_client::Contact::new("Erin", vec!["erin@ext.test".into()])
    };
    let saved = dana_a.save_contact(None, &c).await.unwrap();
    dana_a.allow_add("@bank.test").await.unwrap();
    let label = onyx_proto::MaskedLabel {
        for_domain: "shop.example".into(),
        description: String::new(),
    };
    let mask = dana_a.create_masked(&label, true).await.unwrap();
    sync_both(a, b).await;

    let dana_b = login(b, "dana@onyx.test", "dana password").await;
    let on_b = dana_b.contacts().await.unwrap();
    assert_eq!(on_b.len(), 1);
    assert!(on_b[0].verified);
    assert_eq!(on_b[0].contact, c);
    assert_eq!(dana_b.allow_list().await.unwrap(), vec!["@bank.test"]);
    let id = |st: &State| {
        let db = st.db.clone();
        async move {
            onyx_server::store::user_by_address(&db, "dana@onyx.test")
                .await
                .unwrap()
                .unwrap()
                .id
        }
    };
    assert!(
        onyx_server::contacts::sender_trusted(&b.st.db, id(&b.st).await, "erin@ext.test")
            .await
            .unwrap()
    );

    // The masked address works on B, and turning it off there reaches A.
    let on_b_masks = dana_b.masked().await.unwrap();
    assert_eq!(on_b_masks.len(), 1);
    assert_eq!(on_b_masks[0].label, label);
    assert!(
        onyx_server::store::user_by_address(&b.st.db, &mask.address.address)
            .await
            .unwrap()
            .is_some()
    );
    dana_b
        .update_masked(on_b_masks[0].address.id, Some("deleted"), None)
        .await
        .unwrap();

    // Edited on B, seen on A.
    let mut c2 = c.clone();
    c2.emails = vec!["erin@new.test".into()];
    dana_b.save_contact(Some(on_b[0].id), &c2).await.unwrap();
    sync_both(a, b).await;
    let on_a = dana_a.contacts().await.unwrap();
    assert_eq!(on_a.len(), 1);
    assert_eq!(dana_a.masked().await.unwrap()[0].address.state, "deleted");
    assert!(
        onyx_server::store::user_by_address(&a.st.db, &mask.address.address)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(on_a[0].contact.emails, vec!["erin@new.test"]);

    // So do keys learned from mail, and forgetting them.
    let bob = onyx_crypto::PrivateKey::generate("bob@ext.test").unwrap();
    let mut raw = b"From: bob@ext.test\r\n".to_vec();
    let ac = onyx_crypto::pgpmail::autocrypt_header("bob@ext.test", &bob.public_key()).unwrap();
    raw.extend_from_slice(ac.as_bytes());
    raw.extend_from_slice(b"\r\nhi\r\n");
    let now = onyx_client::now_secs();
    dana_a
        .learn_key(&raw, &Default::default(), now)
        .await
        .unwrap();
    sync_both(a, b).await;
    let on_b = dana_b.peer_key("bob@ext.test").await.unwrap();
    assert_eq!(
        on_b.unwrap().public_key().unwrap().fingerprint(),
        bob.fingerprint()
    );
    dana_b.forget_peer_key("bob@ext.test").await.unwrap();
    sync_both(a, b).await;
    assert!(dana_a.peer_key("bob@ext.test").await.unwrap().is_none());
    dana_a
        .learn_key(&raw, &Default::default(), now)
        .await
        .unwrap();
    sync_both(a, b).await;
    assert_eq!(dana_b.peer_keys().await.unwrap().len(), 1);

    // Calendars and events, and a deleted event.
    use onyx_calendar::{Event, When};
    let info = onyx_client::calendar::CalendarInfo::default();
    let cal = dana_a.create_calendar(&info).await.unwrap();
    let at = |uid: &str| Event::new(uid, When::utc(1_800_000_000), When::utc(1_800_000_060));
    let two = [at("one"), at("two")];
    dana_a.change_events(&cal, &two, &[]).await.unwrap();
    sync_both(a, b).await;
    let on_b = dana_b.calendars().await.unwrap().list.remove(0);
    assert_eq!(dana_b.all_events(&on_b).await.unwrap().list.len(), 2);
    dana_b.change_events(&on_b, &[], &two[..1]).await.unwrap();
    sync_both(a, b).await;
    let left = dana_a
        .events(&cal, 1_799_999_000, 1_800_000_010)
        .await
        .unwrap();
    assert_eq!(left.list, two[1..]);

    // A full resync onto a new node carries contacts too.
    let mut w = nodes(&["b"]).await;
    let n = w.pop().unwrap();
    let mut cfg = n.st.cfg.clone();
    cfg.replication.as_mut().unwrap().peer_url = format!("http://{}", repl_addr(a));
    let c_st = server::build_state(cfg, false).await.unwrap();
    replication::snapshot::resync(&c_st).await.unwrap();
    let uid = id(&c_st).await;
    assert!(
        onyx_server::contacts::sender_trusted(&c_st.db, uid, "erin@new.test")
            .await
            .unwrap()
    );
    assert!(
        onyx_server::contacts::sender_trusted(&c_st.db, uid, "x@bank.test")
            .await
            .unwrap()
    );
    assert!(
        onyx_server::masked::exists(&c_st.db, &mask.address.address)
            .await
            .unwrap()
    );

    let mut conn = c_st.db.acquire().await.unwrap();
    let keys = onyx_server::items::count(&mut conn, uid, "peer-key").await;
    assert_eq!(keys.unwrap(), 1);
    let events = onyx_server::items::count(&mut conn, uid, "event").await;
    assert_eq!(events.unwrap(), 1);
    drop(conn);

    // Deleted on A, gone on B.
    dana_a.delete_contact(saved.id).await.unwrap();
    sync_both(a, b).await;
    assert!(dana_b.contacts().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_protected_links_replicate() {
    let v = nodes(&["a", "b"]).await;
    let (a, b) = (&v[0], &v[1]);
    let token = invite(&a.st, "ann@onyx.test").await;
    let ann = Client::new(&a.base)
        .signup(&token, "ann password", None)
        .await
        .unwrap();
    let rcpts = vec!["bob@ext.test".to_string()];
    let raw = ann.build_message(&rcpts, &[], &[], "Plans", "secret plans", None, None, &[]);
    let p = onyx_client::Protection {
        password: "long enough password",
        hint: None,
        days: 3,
        notice: "Open {link}",
    };
    ann.send_raw_with(
        "ann@onyx.test",
        &rcpts,
        &raw,
        &onyx_client::SendOptions {
            protect: Some(&p),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM outbound")
        .fetch_one(&a.st.db)
        .await
        .unwrap();
    let notice = onyx_server::smtp::outbound::unseal(&a.st.secret, &sealed).unwrap();
    let notice = mail_parser::MessageParser::default()
        .parse(&notice)
        .unwrap()
        .body_text(0)
        .unwrap()
        .into_owned();
    let link = &notice[notice.find("/#/secure/").unwrap() + 10..];
    let link: String = link
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();

    // The link works on the other server too.
    sync_both(a, b).await;
    let o = Client::new(&b.base).secure_open(&link).await.unwrap();
    let plain =
        onyx_crypto::message::decrypt_with_password("long enough password", &o.ciphertext.0)
            .unwrap();
    assert!(String::from_utf8_lossy(&plain).contains("secret plans"));
    let blob: String = sqlx::query_scalar("SELECT blob_hash FROM external_messages")
        .fetch_one(&b.st.db)
        .await
        .unwrap();
    assert!(b.st.blobs.get(&blob).await.is_ok());

    // Revoked on one server, it is gone on both, blob included.
    let id = ann.external_messages().await.unwrap()[0].id;
    ann.revoke_external(id).await.unwrap();
    sync_both(a, b).await;
    assert!(Client::new(&b.base).secure_open(&link).await.is_err());
    assert!(b.st.blobs.get(&blob).await.is_err());
}
