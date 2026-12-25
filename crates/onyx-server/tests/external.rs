//! Password-protected mail for outside recipients: the notice, the upload,
//! opening the link, revoking, expiry, limits.

mod common;

use onyx_client::{Client, Protection, external_id};
use onyx_crypto::message::decrypt_with_password;
use onyx_proto::*;

const PW: &str = "blue river 77";

fn protection(days: i64) -> Protection<'static> {
    Protection {
        password: PW,
        hint: Some("the river, then the bus"),
        days,
        notice: "Ann sent you a protected message. Open it here:\n{link}\n",
    }
}

/// Queued external mail, unsealed.
async fn queued(h: &common::Harness) -> Vec<(Vec<String>, String)> {
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT rcpts, sealed FROM outbound ORDER BY id")
            .fetch_all(&h.st.db)
            .await
            .unwrap();
    rows.into_iter()
        .map(|(r, s)| {
            let raw = onyx_server::smtp::outbound::unseal(&h.st.secret, &s).unwrap();
            // Headers as they are, then the decoded text (the link may be
            // quoted-printable).
            let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
            let head = &raw[..onyx_crypto::mime::find_header_end(&raw)];
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(head),
                m.body_text(0).unwrap_or_default()
            );
            (serde_json::from_str(&r).unwrap(), text)
        })
        .collect()
}

fn token_of(notice: &str) -> String {
    let i = notice.find("/#/secure/").expect("link in notice") + "/#/secure/".len();
    notice[i..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_mail_for_outside_recipients() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let cal = h.user("cal@onyx.test", false).await;
    let rcpts = vec!["bob@ext.test".to_string(), "cal@onyx.test".to_string()];
    let raw = ann.build_message(
        &rcpts,
        &[],
        &[],
        "Quarterly figures",
        "The numbers: 42",
        None,
        None,
        &[(
            "figures.csv".into(),
            "text/csv".into(),
            b"a,b\n1,2\n".to_vec(),
        )],
    );
    let before = ann.usage().await.unwrap().used;
    ann.send_raw_with(
        "ann@onyx.test",
        &rcpts,
        &raw,
        &onyx_client::SendOptions {
            protect: Some(&protection(7)),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // The outside recipient gets only the notice, with the same subject.
    let q = queued(&h).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, vec!["bob@ext.test".to_string()]);
    let notice = &q[0].1;
    assert!(notice.contains("Subject: Quarterly figures"), "{notice}");
    assert!(notice.contains("Ann sent you a protected message"));
    assert!(!notice.contains("The numbers") && !notice.contains("figures.csv"));
    assert!(!notice.contains(PW));
    let token = token_of(notice);
    assert!(token.len() >= 40, "{token}");

    // The recipient on this server gets the real message, end to end.
    let inbox = common::mailbox(&cal, "inbox").await;
    let m = cal.list_messages(inbox, None, 10).await.unwrap().messages;
    let got = String::from_utf8(cal.fetch_raw(m[0].id).await.unwrap()).unwrap();
    assert!(got.contains("The numbers: 42"));

    // The sender's copy remembers the upload.
    let sent = common::mailbox(&ann, "sent").await;
    let m = ann.list_messages(sent, None, 10).await.unwrap().messages;
    let copy = ann.fetch_raw(m[0].id).await.unwrap();
    let id = external_id(&copy).expect("X-Onyx-External in the Sent copy");
    let list = ann.external_messages().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, id);
    assert_eq!(list[0].hint.as_deref(), Some("the river, then the bus"));
    assert!(list[0].opened_at.is_none());
    let days = (list[0].expires_at - list[0].created_at) as f64 / 86400.0;
    assert!((days - 7.0).abs() < 0.01, "{days}");
    assert!(ann.usage().await.unwrap().used >= before + list[0].size as u64);

    // Opening the link needs no account; the password decrypts it.
    let anon = Client::new(&h.base);
    let o = anon.secure_open(&token).await.unwrap();
    assert_eq!(o.sender, "ann@onyx.test");
    assert_eq!(o.hint.as_deref(), Some("the river, then the bus"));
    let plain = decrypt_with_password(PW, &o.ciphertext.0).unwrap();
    let plain = String::from_utf8_lossy(&plain);
    assert!(plain.contains("The numbers: 42") && plain.contains("figures.csv"));
    assert!(decrypt_with_password("blue river 78", &o.ciphertext.0).is_err());
    assert!(
        ann.external_messages().await.unwrap()[0]
            .opened_at
            .is_some()
    );
    // Unknown tokens, and other users' revocations, get nowhere.
    assert!(anon.secure_open("nope").await.is_err());
    assert!(cal.revoke_external(id).await.is_err());

    // Revoking stops the link and frees the space.
    let blob: String = sqlx::query_scalar("SELECT blob_hash FROM external_messages WHERE id = ?")
        .bind(id)
        .fetch_one(&h.st.db)
        .await
        .unwrap();
    ann.revoke_external(id).await.unwrap();
    let err = anon.secure_open(&token).await.err().unwrap();
    assert!(matches!(err, onyx_client::Error::Api { status: 404, .. }));
    assert!(ann.external_messages().await.unwrap().is_empty());
    assert!(h.st.blobs.get(&blob).await.is_err());

    // Expired links stop at once and are swept.
    ann.send_raw_with(
        "ann@onyx.test",
        &rcpts[..1],
        &raw,
        &onyx_client::SendOptions {
            protect: Some(&protection(1)),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let token2 = token_of(&queued(&h).await[1].1);
    anon.secure_open(&token2).await.unwrap();
    sqlx::query("UPDATE external_messages SET expires_at = ?")
        .bind(onyx_server::util::now() - 1)
        .execute(&h.st.db)
        .await
        .unwrap();
    assert!(anon.secure_open(&token2).await.is_err());
    assert_eq!(onyx_server::external::sweep(&h.st).await.unwrap(), 1);
    assert_eq!(onyx_server::external::sweep(&h.st).await.unwrap(), 0);

    // Cancelling a scheduled message revokes its link.
    let r = ann
        .send_raw_with(
            "ann@onyx.test",
            &rcpts[..1],
            &raw,
            &onyx_client::SendOptions {
                send_at: Some(onyx_server::util::now() + 3600),
                protect: Some(&protection(28)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(r.scheduled.is_some());
    assert_eq!(ann.external_messages().await.unwrap().len(), 1);
    let item = &ann.scheduled().await.unwrap()[0];
    let draft = ann.cancel_scheduled(item.id).await.unwrap();
    assert!(external_id(&draft).is_some());
    assert!(ann.external_messages().await.unwrap().is_empty());

    // Without protection, outside recipients get the message itself.
    ann.send_raw("ann@onyx.test", &rcpts[..1], &raw)
        .await
        .unwrap();
    assert!(
        queued(&h)
            .await
            .last()
            .unwrap()
            .1
            .contains("The numbers: 42")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_checks_and_rate_limit() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let ct = onyx_crypto::message::encrypt_with_password(PW, b"Subject: x\r\n\r\nx\r\n").unwrap();
    let now = onyx_server::util::now();
    let up = |from: &str, data: Vec<u8>, expires_at: i64, hint: Option<&str>| ExternalUpload {
        from: from.into(),
        ciphertext: B64(data),
        hint: hint.map(str::to_string),
        expires_at,
    };
    let post = |u: ExternalUpload| {
        let c = ann.client.clone();
        async move {
            let r = reqwest::Client::new()
                .post(format!("{}{}/external", c.base(), API_PREFIX))
                .bearer_auth(c.token().unwrap())
                .json(&u)
                .send()
                .await
                .unwrap();
            r.status().as_u16()
        }
    };
    let day = 86400;
    assert_eq!(
        post(up("ann@onyx.test", ct.clone(), now + day, None)).await,
        200
    );
    // Someone else's address, not OpenPGP, too long, already over.
    assert_eq!(
        post(up("cal@onyx.test", ct.clone(), now + day, None)).await,
        403
    );
    assert_eq!(
        post(up("ann@onyx.test", b"hello".to_vec(), now + day, None)).await,
        400
    );
    assert_eq!(
        post(up("ann@onyx.test", ct.clone(), now + 400 * day, None)).await,
        400
    );
    assert_eq!(
        post(up("ann@onyx.test", ct.clone(), now - 1, None)).await,
        400
    );
    let long = "x".repeat(201);
    assert_eq!(
        post(up("ann@onyx.test", ct.clone(), now + day, Some(&long))).await,
        400
    );
    assert_eq!(
        post(up("ann@onyx.test", ct.clone(), now + day, Some("a\nb"))).await,
        400
    );

    // Opening is limited per IP.
    let anon = Client::new(&h.base);
    let mut limited = false;
    for _ in 0..70 {
        if let Err(onyx_client::Error::Api { status: 429, .. }) = anon.secure_open("nope").await {
            limited = true;
            break;
        }
    }
    assert!(limited);
}
