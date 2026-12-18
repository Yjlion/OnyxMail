//! Filter rules: envelope rules applied by the server on delivery (SMTP
//! and internal mail), header rules stored encrypted and applied by the
//! client, and the `$Filtered` marker.

mod common;

use common::{count, mail, mailbox};
use onyx_proto::filter::FILTERED;
use onyx_proto::{Action, Condition, Rule, flag, role};

fn rule(name: &str, conds: &[(&str, &str, &str)], actions: Vec<Action>, stop: bool) -> Rule {
    Rule {
        id: name.into(),
        name: name.into(),
        enabled: true,
        match_all: true,
        conditions: conds
            .iter()
            .map(|(f, o, v)| Condition {
                field: f.to_string(),
                op: o.to_string(),
                value: v.to_string(),
            })
            .collect(),
        actions,
        stop,
    }
}

async fn folder_id(s: &onyx_client::Session, name: &str) -> i64 {
    s.mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.name == name)
        .unwrap()
        .id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filter_rules() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    ann.create_mailbox("Lists").await.unwrap();
    ann.create_mailbox("Bills").await.unwrap();

    // Mail from before the rules exist.
    h.smtp(
        "shop@ext.test",
        &["ann@onyx.test"],
        &mail("shop@ext.test", "ann@onyx.test", "Old-invoice"),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let rules = vec![
        rule(
            "lists",
            &[("tag", "is", "lists")],
            vec![
                Action::Move {
                    folder: "Lists".into(),
                },
                Action::Label {
                    label: "list".into(),
                },
            ],
            true,
        ),
        rule(
            "junk",
            &[("sender", "ends_with", "@spam.test")],
            vec![Action::Trash],
            false,
        ),
        rule(
            "from bob",
            &[("sender", "is", "bob@onyx.test")],
            vec![Action::Flag],
            false,
        ),
        rule(
            "gone",
            &[("recipient", "starts_with", "ann+gone")],
            vec![Action::Move {
                folder: "Nope".into(),
            }],
            false,
        ),
        rule(
            "bills",
            &[("subject", "contains", "invoice")],
            vec![
                Action::Move {
                    folder: "Bills".into(),
                },
                Action::MarkRead,
            ],
            false,
        ),
    ];
    ann.save_rules(&rules).await.unwrap();
    let (server, client) = ann.rules().await.unwrap();
    assert_eq!(server.len(), 4);
    assert_eq!(client.rules, vec![rules[4].clone()]);
    // Header rules are not readable on the server.
    let db = std::fs::read(h.dir.path().join("onyx.db")).unwrap();
    assert!(!db.windows(7).any(|w| w == b"invoice"));
    // The server refuses header rules in its own list.
    assert!(bob.save_rules(&[]).await.is_ok());

    // --- server rules on delivery ---
    h.smtp(
        "news@ext.test",
        &["ann+lists@onyx.test"],
        &mail("news@ext.test", "ann+lists@onyx.test", "n1"),
    )
    .await;
    let lists = folder_id(&ann, "Lists").await;
    let m = ann.list_messages(lists, None, 5).await.unwrap().messages;
    assert_eq!(m.len(), 1);
    assert!(m[0].flags.contains(&"list".to_string()), "{:?}", m[0].flags);
    assert!(
        m[0].flags.contains(&FILTERED.to_string()),
        "stop marks it handled"
    );

    h.smtp(
        "x@spam.test",
        &["ann@onyx.test"],
        &mail("x@spam.test", "ann@onyx.test", "s1"),
    )
    .await;
    assert_eq!(count(&ann, role::TRASH).await, 1);

    // A folder that does not exist: the Inbox.
    h.smtp(
        "y@ext.test",
        &["ann+gone@onyx.test"],
        &mail("y@ext.test", "ann+gone@onyx.test", "g1"),
    )
    .await;

    // Internal mail goes through the same rules.
    bob.send_simple(&["ann@onyx.test".into()], &[], &[], "hello", "hi", None)
        .await
        .unwrap();
    let inbox = mailbox(&ann, role::INBOX).await;
    let msgs = ann.list_messages(inbox, None, 20).await.unwrap().messages;
    let from_bob = msgs
        .iter()
        .find(|m| ann.decrypt_summary(m).unwrap().subject == "hello")
        .unwrap();
    assert!(from_bob.flags.contains(&flag::FLAGGED.to_string()));

    // --- header rules in the client ---
    h.smtp(
        "shop@ext.test",
        &["ann@onyx.test"],
        &mail("shop@ext.test", "ann@onyx.test", "Your-invoice"),
    )
    .await;
    assert_eq!(count(&ann, role::INBOX).await, 4);
    assert_eq!(ann.apply_client_rules(None).await.unwrap(), 1);
    let bills = folder_id(&ann, "Bills").await;
    let m = ann.list_messages(bills, None, 5).await.unwrap().messages;
    assert_eq!(m.len(), 1);
    assert!(m[0].flags.contains(&flag::SEEN.to_string()));
    assert!(m[0].flags.contains(&FILTERED.to_string()));
    // Nothing left to do; the older invoice is left alone...
    assert_eq!(ann.apply_client_rules(None).await.unwrap(), 0);
    assert_eq!(count(&ann, role::INBOX).await, 3);
    // ...unless asked to apply the rules to older mail.
    assert_eq!(ann.apply_client_rules(Some(0)).await.unwrap(), 1);
    assert_eq!(count(&ann, role::INBOX).await, 2);

    // A message moved back by hand stays where it is put.
    let back = ann
        .list_messages(bills, None, 5)
        .await
        .unwrap()
        .messages
        .remove(0);
    ann.update_message(
        back.id,
        &onyx_proto::UpdateMessageRequest {
            mailbox_id: Some(inbox),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ann.apply_client_rules(Some(0)).await.unwrap(), 0);

    // Rules replicate with the account.
    let mut conn = h.st.db.acquire().await.unwrap();
    let s = onyx_server::replication::user_state(&mut conn, ann.account.id)
        .await
        .unwrap()
        .unwrap();
    let srv: Vec<Rule> = serde_json::from_str(&s.filter_rules).unwrap();
    assert_eq!(srv.len(), 4);
    assert!(s.client_rules.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_refuses_header_rules() {
    let h = common::start(&[], "").await;
    let _ann = h.user("ann@onyx.test", false).await;
    let token = {
        let c = onyx_client::Client::new(&h.base)
            .login("ann@onyx.test", "ann@onyx.test's long passphrase", "t")
            .await
            .unwrap();
        c.save().unwrap().token
    };
    let r = reqwest::Client::new()
        .put(format!("{}/api/v1/filters", h.base))
        .bearer_auth(token)
        .json(&vec![rule(
            "x",
            &[("subject", "contains", "x")],
            vec![Action::Flag],
            false,
        )])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}
