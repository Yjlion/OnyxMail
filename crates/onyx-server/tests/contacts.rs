//! Address book end to end: the real client seals and signs cards, the
//! server indexes only the readable part, and trusted senders follow.

use onyx_client::{Client, Contact};
use onyx_proto::{B64, ContactRequest};
use onyx_server::config::Config;
use onyx_server::{server, store};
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

fn grep_dir(dir: &std::path::Path, needle: &[u8]) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(data) = std::fs::read(&p)
                && data.windows(needle.len()).any(|w| w == needle)
            {
                eprintln!("found plaintext in {}", p.display());
                return true;
            }
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_book() {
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

    let inv = invite(&st, "ann@onyx.test").await;
    let ann = Client::new(&base)
        .signup(&inv, "ann's long passphrase", None)
        .await
        .unwrap();
    let inv = invite(&st, "ben@onyx.test").await;
    let ben = Client::new(&base)
        .signup(&inv, "ben's long passphrase", None)
        .await
        .unwrap();
    let ann_id = store::user_by_address(&st.db, "ann@onyx.test")
        .await
        .unwrap()
        .unwrap()
        .id;

    // --- create ---
    let secret_phone = "+1 555 0199 7731";
    let secret_note = "Allergic to walnuts 4471";
    let c = Contact {
        phones: vec![secret_phone.into()],
        note: secret_note.into(),
        ..Contact::new("Carol Example", vec!["Carol@External.test".into()])
    };
    let saved = ann.save_contact(None, &c).await.unwrap();
    assert!(saved.verified);
    assert_eq!(saved.contact, c);

    // The server can read the name and address but not the private fields.
    assert!(
        onyx_server::contacts::sender_trusted(&st.db, ann_id, "carol@external.test")
            .await
            .unwrap()
    );
    assert!(!grep_dir(dir.path(), secret_phone.as_bytes()));
    assert!(!grep_dir(dir.path(), secret_note.as_bytes()));

    // --- list, update, re-create by UID ---
    let all = ann.contacts().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].contact, c);
    let mut c2 = c.clone();
    c2.emails = vec!["carol@new.test".into()];
    let up = ann.save_contact(Some(saved.id), &c2).await.unwrap();
    assert_eq!(up.id, saved.id);
    assert!(
        !onyx_server::contacts::sender_trusted(&st.db, ann_id, "carol@external.test")
            .await
            .unwrap()
    );
    assert!(
        onyx_server::contacts::sender_trusted(&st.db, ann_id, "carol@new.test")
            .await
            .unwrap()
    );
    // Same UID again (an import): replaces, does not duplicate.
    let again = ann.save_contact(None, &c).await.unwrap();
    assert_eq!(again.id, saved.id);
    assert_eq!(ann.contacts().await.unwrap().len(), 1);

    // --- others cannot see or touch it ---
    assert!(ben.contacts().await.unwrap().is_empty());
    assert!(ben.delete_contact(saved.id).await.is_err());
    assert!(ben.save_contact(Some(saved.id), &c).await.is_err());

    // --- a card not signed by the owner is refused ---
    let sealed = c.seal(ben.private_key()).unwrap();
    let forged = ContactRequest {
        signed_card: sealed.signed_card,
        signed_sig: B64(sealed.signed_sig),
        encrypted_card: B64(sealed.encrypted_card),
        encrypted_sig: B64(sealed.encrypted_sig),
    };
    let resp = reqwest::Client::new()
        .post(format!("{base}{}/contacts", onyx_proto::API_PREFIX))
        .bearer_auth(ann.client.token().unwrap())
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // --- allow-list ---
    assert_eq!(
        ann.allow_add("Bank.test").await.unwrap(),
        vec!["@bank.test".to_string()]
    );
    ann.allow_add("boss@work.test").await.unwrap();
    assert!(ann.allow_add("not a pattern").await.is_err());
    assert!(
        onyx_server::contacts::sender_trusted(&st.db, ann_id, "alerts@bank.test")
            .await
            .unwrap()
    );
    assert_eq!(
        ann.allow_delete("@bank.test").await.unwrap(),
        vec!["boss@work.test".to_string()]
    );
    assert!(
        !onyx_server::contacts::sender_trusted(&st.db, ann_id, "alerts@bank.test")
            .await
            .unwrap()
    );
    // Ben's list is his own.
    assert!(ben.allow_list().await.unwrap().is_empty());

    // --- delete ---
    ann.delete_contact(saved.id).await.unwrap();
    assert!(ann.contacts().await.unwrap().is_empty());
    assert!(
        !onyx_server::contacts::sender_trusted(&st.db, ann_id, "carol@new.test")
            .await
            .unwrap()
    );

    // An app that has the current list is told so.
    let (all, tag) = ann.stored_contacts("").await.unwrap().unwrap();
    assert!(ann.stored_contacts(&tag).await.unwrap().is_none());
    ann.save_contact(None, &Contact::new("New", vec![]))
        .await
        .unwrap();
    let (more, _) = ann.stored_contacts(&tag).await.unwrap().unwrap();
    assert_eq!(more.len(), all.len() + 1);
}
