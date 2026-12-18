//! Vacation auto-reply: who gets one (once per interval, from the address
//! the mail came to) and who does not (lists, robots, automatic mail, Bcc,
//! outside the dates).

mod common;

use common::{count, mailbox};
use onyx_proto::{AutoReply, MaskedLabel, role};

fn msg(from: &str, to: &str, subject: &str, extra: &str) -> String {
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@ext.test>\r\n{extra}\r\nhello\r\n"
    )
}

async fn outbound(h: &common::Harness) -> Vec<(String, String)> {
    sqlx::query_as("SELECT mail_from, rcpts FROM outbound ORDER BY id")
        .fetch_all(&h.st.db)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vacation_replies() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let carol = h.user("carol@onyx.test", false).await;

    // Nothing is sent before it is turned on.
    assert_eq!(ann.autoreply().await.unwrap(), AutoReply::default());
    h.smtp(
        "x@ext.test",
        &["ann@onyx.test"],
        &msg("x@ext.test", "ann@onyx.test", "m0", ""),
    )
    .await;
    assert!(outbound(&h).await.is_empty());

    // Validation.
    let mut a = AutoReply {
        enabled: true,
        body: String::new(),
        ..Default::default()
    };
    assert!(ann.set_autoreply(&a).await.is_err(), "empty text");
    a.body = "I am away until Monday.".into();
    a.subject = "Away".into();
    a.interval_days = 0;
    assert!(ann.set_autoreply(&a).await.is_err(), "interval");
    a.interval_days = 4;
    a.subject = "Away\r\nBcc: x@y".into();
    assert!(ann.set_autoreply(&a).await.is_err(), "header injection");
    a.subject = "Away".into();
    assert_eq!(ann.set_autoreply(&a).await.unwrap(), a);

    // --- an external sender gets one reply, from the address written to ---
    h.smtp(
        "x@ext.test",
        &["ann@onyx.test"],
        &msg("x@ext.test", "ann@onyx.test", "m1", ""),
    )
    .await;
    assert_eq!(
        outbound(&h).await,
        vec![("ann@onyx.test".into(), "[\"x@ext.test\"]".into())]
    );
    h.smtp(
        "x@ext.test",
        &["ann@onyx.test"],
        &msg("x@ext.test", "ann@onyx.test", "m2", ""),
    )
    .await;
    assert_eq!(outbound(&h).await.len(), 1, "once per interval");

    // --- no reply to lists, robots, automatic mail, or when only Bcc'd ---
    for (from, extra) in [
        ("y1@ext.test", "List-Id: <news.ext.test>\r\n"),
        ("y2@ext.test", "Precedence: bulk\r\n"),
        ("y3@ext.test", "Auto-Submitted: auto-generated\r\n"),
        ("y4@ext.test", "List-Unsubscribe: <mailto:u@ext.test>\r\n"),
        ("noreply@ext.test", ""),
        ("MAILER-DAEMON@ext.test", ""),
    ] {
        let r = h
            .smtp(
                from,
                &["ann@onyx.test"],
                &msg(from, "ann@onyx.test", "auto", extra),
            )
            .await;
        assert_eq!(r[5], "250", "{r:?}");
    }
    h.smtp(
        "z@ext.test",
        &["ann@onyx.test"],
        &msg("z@ext.test", "someone@ext.test", "bcc", ""),
    )
    .await;
    h.smtp(
        "",
        &["ann@onyx.test"],
        &msg("bounce@ext.test", "ann@onyx.test", "null", ""),
    )
    .await;
    assert_eq!(outbound(&h).await.len(), 1);
    assert_eq!(count(&ann, role::INBOX).await, 11);

    // --- a local sender gets the reply in their inbox; check it ---
    let r = h
        .lmtp(
            "bob@onyx.test",
            &["ann+travel@onyx.test"],
            &msg("bob@onyx.test", "ann+travel@onyx.test", "q1", ""),
        )
        .await;
    assert_eq!(r[5], "250", "{r:?}");
    assert_eq!(count(&bob, role::INBOX).await, 1);
    let inbox = mailbox(&bob, role::INBOX).await;
    let m = bob
        .list_messages(inbox, None, 5)
        .await
        .unwrap()
        .messages
        .remove(0);
    let raw = String::from_utf8(bob.fetch_raw(m.id).await.unwrap()).unwrap();
    assert!(raw.contains("Auto-Submitted: auto-replied"), "{raw}");
    assert!(raw.contains("Subject: Away"), "{raw}");
    assert!(raw.contains("In-Reply-To: <q1@ext.test>"), "{raw}");
    assert!(raw.contains("I am away until Monday."), "{raw}");
    assert!(
        raw.contains("<ann@onyx.test>"),
        "from the base address: {raw}"
    );

    // --- internal mail through the API ---
    carol
        .send_simple(&["ann@onyx.test".into()], &[], &[], "lunch?", "hi", None)
        .await
        .unwrap();
    assert_eq!(count(&carol, role::INBOX).await, 1);

    // --- a masked address answers as itself, without a name ---
    let m = ann
        .create_masked(
            &MaskedLabel {
                for_domain: "shop.example".into(),
                description: String::new(),
            },
            true,
        )
        .await
        .unwrap();
    let masked = m.address.address;
    h.smtp(
        "shop@ext.test",
        &[&masked],
        &msg("shop@ext.test", &masked, "order", ""),
    )
    .await;
    let out = outbound(&h).await;
    assert_eq!(out.len(), 2);
    assert_eq!(out[1].0, masked);

    // --- outside the dates, or turned off: nothing ---
    let now = onyx_client::now_secs();
    a.start_at = Some(now + 86400);
    ann.set_autoreply(&a).await.unwrap();
    h.smtp(
        "w@ext.test",
        &["ann@onyx.test"],
        &msg("w@ext.test", "ann@onyx.test", "early", ""),
    )
    .await;
    a.start_at = Some(now - 2 * 86400);
    a.end_at = Some(now - 86400);
    ann.set_autoreply(&a).await.unwrap();
    h.smtp(
        "w@ext.test",
        &["ann@onyx.test"],
        &msg("w@ext.test", "ann@onyx.test", "late", ""),
    )
    .await;
    a.end_at = None;
    a.enabled = false;
    ann.set_autoreply(&a).await.unwrap();
    h.smtp(
        "w@ext.test",
        &["ann@onyx.test"],
        &msg("w@ext.test", "ann@onyx.test", "off", ""),
    )
    .await;
    assert_eq!(outbound(&h).await.len(), 2);

    // Saving again starts the intervals afresh.
    a.enabled = true;
    ann.set_autoreply(&a).await.unwrap();
    h.smtp(
        "x@ext.test",
        &["ann@onyx.test"],
        &msg("x@ext.test", "ann@onyx.test", "m3", ""),
    )
    .await;
    assert_eq!(outbound(&h).await.len(), 3);

    // The settings replicate with the account.
    let mut conn = h.st.db.acquire().await.unwrap();
    let s = onyx_server::replication::user_state(&mut conn, ann.account.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.autoreply, Some(a));
}
