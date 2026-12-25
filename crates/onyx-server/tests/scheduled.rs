//! Scheduled sending and undo send: holding, listing, rescheduling,
//! cancelling (getting the message back), delivery when due, and what
//! happens when a scheduled message can no longer be sent.

mod common;

use common::{count, mailbox};
use onyx_proto::role;
use onyx_server::{admin, scheduled};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_sending() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let carol = h.user("carol@onyx.test", false).await;
    let now = onyx_client::now_secs();
    let send = |to: &str, subject: &str, at: Option<i64>| {
        let raw = ann.build_message(
            &[to.to_string()],
            &[],
            &["bcc@ext.test".into()],
            subject,
            "hello",
            None,
            None,
            &[],
        );
        let all = vec![to.to_string(), "bcc@ext.test".to_string()];
        let ann = &ann;
        async move {
            let opts = onyx_client::SendOptions {
                send_at: at,
                ..Default::default()
            };
            ann.send_raw_with("ann@onyx.test", &all, &raw, &opts).await
        }
    };

    // --- held, listed, not delivered yet ---
    let r = send("bob@onyx.test", "later", Some(now + 3600))
        .await
        .unwrap();
    let item = r.scheduled.expect("scheduled");
    assert_eq!(r.delivered_internal, 0);
    assert_eq!(item.send_at, now + 3600);
    scheduled::run_once(&h.st).await.unwrap();
    assert_eq!(count(&bob, role::INBOX).await, 0);
    assert_eq!(count(&ann, role::SENT).await, 0);
    let list = ann.scheduled().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(ann.scheduled_summary(&list[0]).unwrap().subject, "later");
    assert!(bob.scheduled().await.unwrap().is_empty());
    let outbound = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM outbound")
            .fetch_one(&h.st.db)
            .await
            .unwrap()
    };
    assert_eq!(outbound().await, 0, "the external Bcc is held too");

    // --- rescheduled to now: sent by the worker, with Date = send time ---
    assert!(
        bob.reschedule(item.id, now).await.is_err(),
        "someone else's"
    );
    let moved = ann.reschedule(item.id, now - 100).await.unwrap();
    assert!(moved.send_at >= now);
    scheduled::run_once(&h.st).await.unwrap();
    assert_eq!(count(&bob, role::INBOX).await, 1);
    assert_eq!(count(&ann, role::SENT).await, 1);
    assert_eq!(outbound().await, 1);
    assert!(ann.scheduled().await.unwrap().is_empty());
    let inbox = mailbox(&bob, role::INBOX).await;
    let m = bob
        .list_messages(inbox, None, 10)
        .await
        .unwrap()
        .messages
        .remove(0);
    let raw = String::from_utf8(bob.fetch_raw(m.id).await.unwrap()).unwrap();
    let date = onyx_crypto::mime::summarize(raw.as_bytes(), 0).date;
    assert_eq!(date, now + 3600, "Date header is the scheduled time");
    assert!(!raw.contains("bcc@ext.test"), "Bcc is not delivered");

    // --- undo: cancelled before it is due, the message comes back ---
    let sent_before: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(rcpts), 0) FROM send_log")
        .fetch_one(&h.st.db)
        .await
        .unwrap();
    let r = send("bob@onyx.test", "oops", Some(now + 10)).await.unwrap();
    let id = r.scheduled.unwrap().id;
    let back = String::from_utf8(ann.cancel_scheduled(id).await.unwrap()).unwrap();
    assert!(back.contains("Subject: oops"));
    assert!(
        back.contains("bcc@ext.test"),
        "the sender's copy keeps the Bcc"
    );
    assert!(ann.cancel_scheduled(id).await.is_err());
    let sent_after: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(rcpts), 0) FROM send_log")
        .fetch_one(&h.st.db)
        .await
        .unwrap();
    assert_eq!(
        sent_before, sent_after,
        "a cancelled message does not count"
    );
    sqlx::query("UPDATE scheduled_sends SET send_at = 0")
        .execute(&h.st.db)
        .await
        .unwrap();
    scheduled::run_once(&h.st).await.unwrap();
    assert_eq!(count(&bob, role::INBOX).await, 1);

    // --- too far ahead ---
    assert!(
        send("bob@onyx.test", "x", Some(now + 400 * 86400))
            .await
            .is_err()
    );

    // --- a recipient that is gone when it is due: notice + draft ---
    send("carol@onyx.test", "to carol", Some(now + 60))
        .await
        .unwrap();
    let carol_id = carol.account.id;
    admin::set_disabled(&h.st.db, carol_id, true).await.unwrap();
    sqlx::query("UPDATE scheduled_sends SET send_at = 0")
        .execute(&h.st.db)
        .await
        .unwrap();
    scheduled::run_once(&h.st).await.unwrap();
    assert_eq!(count(&ann, role::DRAFTS).await, 1);
    assert_eq!(count(&ann, role::INBOX).await, 1);
    let inbox = mailbox(&ann, role::INBOX).await;
    let m = ann
        .list_messages(inbox, None, 10)
        .await
        .unwrap()
        .messages
        .remove(0);
    assert_eq!(
        ann.decrypt_summary(&m).unwrap().subject,
        "Scheduled message not sent"
    );
    assert!(ann.scheduled().await.unwrap().is_empty());
}
