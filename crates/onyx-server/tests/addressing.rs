//! Sub-addressing (`user+tag@`) and catch-all addresses, over SMTP, LMTP and
//! internal mail, and their interplay with aliases and masked addresses.

mod common;

use common::{count, mail};
use onyx_proto::{MaskedLabel, masked_state as ms, role};
use onyx_server::store;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plus_addressing_and_catchall() {
    let h = common::start(&["other.test"], "").await;
    let ann = h.user("ann@onyx.test", true).await;
    let bob = h.user("bob@onyx.test", false).await;
    ann.add_alias("sales@onyx.test").await.unwrap();
    let ok = ["220", "250", "250", "250", "354", "250", "221"];

    // --- tags on the primary address, an alias and a masked address ---
    let r = h
        .smtp(
            "x@ext.test",
            &["ann+news@onyx.test"],
            &mail("x@ext.test", "ann+news@onyx.test", "t1"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
    let r = h
        .lmtp(
            "x@ext.test",
            &["sales+q3@onyx.test"],
            &mail("x@ext.test", "sales+q3@onyx.test", "t2"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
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
    let (local, domain) = m.address.address.split_once('@').unwrap();
    let tagged = format!("{local}+promo@{domain}");
    let r = h
        .smtp("x@ext.test", &[&tagged], &mail("x@ext.test", &tagged, "t3"))
        .await;
    assert_eq!(r, ok, "{r:?}");
    assert_eq!(count(&ann, role::INBOX).await, 3);
    // The masked address saw the message (its base address, not the tag).
    let now = ann.masked().await.unwrap().remove(0).address;
    assert!(now.last_message_at.is_some());

    // The resolver reports the tag and the base address.
    let r = store::resolve(&h.st.db, "+", "ANN+Lists@onyx.test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.address, "ann@onyx.test");
    assert_eq!(r.tag.as_deref(), Some("lists"));
    assert_eq!(r.via, store::Via::Primary);

    // Unknown addresses are refused without a catch-all.
    let r = h
        .smtp(
            "x@ext.test",
            &["nobody@onyx.test"],
            &mail("x@ext.test", "nobody@onyx.test", "t4"),
        )
        .await;
    assert_eq!(r[3], "550", "{r:?}");

    // --- internal mail to a tagged address ---
    bob.send_simple(
        &["ann+bob@onyx.test".into()],
        &[],
        &[],
        "internal",
        "hi",
        None,
    )
    .await
    .unwrap();
    assert_eq!(count(&ann, role::INBOX).await, 4);

    // --- catch-all ---
    ann.admin_set_catchall("other.test", "bob@onyx.test")
        .await
        .unwrap();
    assert!(bob.admin_catchall().await.is_err(), "admins only");
    assert_eq!(
        ann.admin_catchall().await.unwrap(),
        vec![onyx_proto::CatchAll {
            domain: "other.test".into(),
            user: "bob@onyx.test".into()
        }]
    );
    assert!(
        ann.admin_set_catchall("elsewhere.test", "bob@onyx.test")
            .await
            .is_err()
    );
    let r = h
        .smtp(
            "x@ext.test",
            &["anything@other.test"],
            &mail("x@ext.test", "anything@other.test", "c1"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
    assert_eq!(count(&bob, role::INBOX).await, 1);
    // Known addresses on the domain are unaffected; other domains still refuse.
    let r = h
        .smtp(
            "x@ext.test",
            &["who@onyx.test"],
            &mail("x@ext.test", "who@onyx.test", "c2"),
        )
        .await;
    assert_eq!(r[3], "550", "{r:?}");

    // --- a deleted masked address is never caught ---
    ann.admin_set_catchall(domain, "bob@onyx.test")
        .await
        .unwrap();
    ann.update_masked(m.address.id, Some(ms::DELETED), None)
        .await
        .unwrap();
    for to in [m.address.address.clone(), tagged.clone()] {
        let r = h
            .smtp("x@ext.test", &[&to], &mail("x@ext.test", &to, "gone"))
            .await;
        assert_eq!(r[3], "550", "{to}: {r:?}");
    }
    // Other unknown addresses on that domain are caught.
    let r = h
        .smtp(
            "x@ext.test",
            &["random@onyx.test"],
            &mail("x@ext.test", "random@onyx.test", "c3"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
    assert_eq!(count(&bob, role::INBOX).await, 2);

    // --- postmaster@ still reaches the admin, not the catch-all ---
    let r = h
        .smtp(
            "x@ext.test",
            &["postmaster@onyx.test"],
            &mail("x@ext.test", "postmaster@onyx.test", "pm"),
        )
        .await;
    assert_eq!(r, ok, "{r:?}");
    assert_eq!(count(&ann, role::INBOX).await, 5);

    // --- the catch-all is part of the owner's replicated state ---
    let mut conn = h.st.db.acquire().await.unwrap();
    let bob_id = store::user_by_address(&h.st.db, "bob@onyx.test")
        .await
        .unwrap()
        .unwrap()
        .id;
    let state = onyx_server::replication::user_state(&mut conn, bob_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        state.catchall,
        vec!["onyx.test".to_string(), "other.test".to_string()]
    );
    drop(conn);

    ann.admin_clear_catchall("onyx.test").await.unwrap();
    let r = h
        .smtp(
            "x@ext.test",
            &["random2@onyx.test"],
            &mail("x@ext.test", "random2@onyx.test", "c4"),
        )
        .await;
    assert_eq!(r[3], "550", "{r:?}");
    assert!(ann.admin_clear_catchall("onyx.test").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn separator_can_be_turned_off() {
    let h = common::start(&[], "[addressing]\nseparator = \"\"").await;
    let _ann = h.user("ann@onyx.test", false).await;
    let r = h
        .smtp(
            "x@ext.test",
            &["ann+news@onyx.test"],
            &mail("x@ext.test", "ann+news@onyx.test", "t"),
        )
        .await;
    assert_eq!(r[3], "550", "{r:?}");
}

#[test]
fn split_tag() {
    assert_eq!(
        store::split_tag("ann+news@x.test", "+"),
        Some(("ann@x.test".into(), "news".into()))
    );
    assert_eq!(
        store::split_tag("ann+a+b@x.test", "+"),
        Some(("ann@x.test".into(), "a+b".into()))
    );
    assert_eq!(store::split_tag("+news@x.test", "+"), None);
    assert_eq!(store::split_tag("ann@x.test", "+"), None);
    assert_eq!(store::split_tag("ann+news@x.test", ""), None);
    assert_eq!(
        store::split_tag("ann-news@x.test", "-"),
        Some(("ann@x.test".into(), "news".into()))
    );
}
