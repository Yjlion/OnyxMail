//! Storage quotas: the server default, per-user quotas set by an admin,
//! refusal over SMTP (RCPT and DATA), LMTP and the API, and the usage
//! endpoint.

mod common;

use common::{count, mail, mailbox};
use onyx_proto::role;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quotas() {
    // Every user gets 40 KiB by default.
    let h = common::start(&[], "[limits]\ndefault_quota = \"40K\"").await;
    let ann = h.user("ann@onyx.test", true).await;
    let bob = h.user("bob@onyx.test", false).await;
    let ann_id = ann.account.id;
    let bob_id = bob.account.id;

    let u = bob.usage().await.unwrap();
    assert_eq!(
        u,
        onyx_proto::Usage {
            used: 0,
            quota: Some(40 << 10)
        }
    );

    // A small message fits.
    let ok = ["220", "250", "250", "250", "354", "250", "221"];
    let r = h
        .smtp(
            "x@ext.test",
            &["bob@onyx.test"],
            &mail("x@ext.test", "bob@onyx.test", "small"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
    let used = bob.usage().await.unwrap().used;
    assert!(used > 0 && used < 40 << 10, "{used}");

    // A message larger than what is left: 552 after DATA (SMTP), per
    // recipient over LMTP.
    let big = format!(
        "{}{}",
        mail("x@ext.test", "bob@onyx.test", "big"),
        "x".repeat(60 << 10)
    );
    let r = h.smtp("x@ext.test", &["bob@onyx.test"], &big).await;
    assert_eq!(r[5], "552", "{r:?}");
    let r = h
        .lmtp("x@ext.test", &["bob@onyx.test", "ann@onyx.test"], &big)
        .await;
    // Greeting, LHLO, MAIL, RCPT, RCPT, DATA, then one reply per recipient.
    assert_eq!(&r[6..8], ["552", "552"], "{r:?}");
    assert_eq!(count(&bob, role::INBOX).await, 1);

    // An admin raises bob's quota: the large message now fits.
    let list = ann.admin_set_quota(bob_id, Some(1 << 20)).await.unwrap();
    let b = list.iter().find(|u| u.id == bob_id).unwrap();
    assert_eq!(b.quota, Some(1 << 20));
    assert!(b.quota_custom);
    let a = list.iter().find(|u| u.id == ann_id).unwrap();
    assert_eq!(a.quota, Some(40 << 10));
    assert!(!a.quota_custom);
    assert!(
        bob.admin_set_quota(bob_id, Some(0)).await.is_err(),
        "admins only"
    );
    let r = h
        .lmtp("x@ext.test", &["bob@onyx.test", "ann@onyx.test"], &big)
        .await;
    assert_eq!(&r[6..8], ["250", "552"], "{r:?}");
    assert_eq!(count(&bob, role::INBOX).await, 2);

    // Down to almost nothing: bob is full, RCPT gets a temporary failure.
    ann.admin_set_quota(bob_id, Some(1000)).await.unwrap();
    let r = h
        .smtp(
            "x@ext.test",
            &["bob@onyx.test"],
            &mail("x@ext.test", "bob@onyx.test", "full"),
        )
        .await;
    assert_eq!(r[3], "452", "{r:?}");

    // The API refuses to store more (507), for appends and internal mail.
    let inbox = mailbox(&bob, role::DRAFTS).await;
    let e = bob
        .append(inbox, b"Subject: draft\r\n\r\nx", &[], None)
        .await
        .unwrap_err();
    assert!(
        matches!(e, onyx_client::Error::Api { status: 507, .. }),
        "{e:?}"
    );
    let e = ann
        .send_simple(&["bob@onyx.test".into()], &[], &[], "hi", "hello", None)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, onyx_client::Error::Api { status: 507, message, .. } if message.contains("bob@onyx.test")),
        "{e:?}"
    );

    // Unlimited.
    ann.admin_set_quota(bob_id, Some(0)).await.unwrap();
    assert_eq!(bob.usage().await.unwrap().quota, None);
    bob.append(inbox, b"Subject: draft\r\n\r\nx", &[], None)
        .await
        .unwrap();
    // Back to the default.
    ann.admin_set_quota(bob_id, None).await.unwrap();
    assert_eq!(bob.usage().await.unwrap().quota, Some(40 << 10));

    // The quota replicates with the account.
    ann.admin_set_quota(bob_id, Some(12345)).await.unwrap();
    let mut conn = h.st.db.acquire().await.unwrap();
    let s = onyx_server::replication::user_state(&mut conn, bob_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.quota_bytes, Some(12345));
}
