//! Filter rules that need the decrypted headers, run by the client (the
//! web client while it is open, and the bridge). The rule set is stored on
//! the server encrypted to the user's key. Rules apply to Inbox messages
//! received since the set was saved; a message they acted on gets the
//! `$Filtered` keyword so no client handles it twice.

use onyx_crypto::message::Summary;
use onyx_proto::filter::{self, Facts, Outcome, RunsOn};
use onyx_proto::{B64, ClientRuleSet, ClientRules, Mailbox, MessageMeta, Rule, role};

use crate::{Error, Result, Session};

/// The facts a rule can see in a decrypted summary.
pub fn facts(s: &Summary) -> Facts<'_> {
    Facts {
        sender: None,
        recipient: None,
        tag: None,
        from: Some(&s.from),
        to_cc: Some(s.to.iter().chain(s.cc.iter()).map(String::as_str).collect()),
        subject: Some(&s.subject),
        list_id: s.list_id.as_deref(),
        has_attachment: Some(s.has_attachments),
    }
}

/// What applying `out` to a message means: the target folder (None: stay)
/// and the flags to add.
pub fn target(out: &Outcome, mailboxes: &[Mailbox]) -> (Option<i64>, Vec<String>) {
    let by_role = |r: &str| {
        mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some(r))
            .map(|m| m.id)
    };
    let folder = if out.trash {
        by_role(role::TRASH)
    } else {
        out.folder
            .as_ref()
            .and_then(|n| mailboxes.iter().find(|m| &m.name == n).map(|m| m.id))
    };
    let mut flags = out.add_flags.clone();
    flags.push(filter::FILTERED.to_string());
    (folder, flags)
}

impl Session {
    /// The server rules (envelope only) and the client rules, in the order
    /// they run.
    pub async fn rules(&self) -> Result<(Vec<Rule>, ClientRuleSet)> {
        let server: Vec<Rule> = self.client.get("/filters").await?;
        let stored: ClientRules = self.client.get("/account/client-rules").await?;
        let client = match stored.data {
            Some(d) => serde_json::from_slice(&onyx_crypto::message::decrypt(&self.key, &d.0)?)
                .map_err(|e| Error::Other(format!("the stored rules are unreadable: {e}")))?,
            None => ClientRuleSet::default(),
        };
        Ok((server, client))
    }

    /// Save a list of rules: those on the envelope go to the server, the
    /// rest are encrypted and stored for the client. Client rules apply to
    /// mail received from now on.
    pub async fn save_rules(&self, rules: &[Rule]) -> Result<()> {
        for r in rules {
            r.validate().map_err(Error::Other)?;
        }
        let (server, client): (Vec<Rule>, Vec<Rule>) = rules
            .iter()
            .cloned()
            .partition(|r| r.runs_on() == RunsOn::Server);
        let _: Vec<Rule> = self
            .client
            .send_json(reqwest::Method::PUT, "/filters", &server)
            .await?;
        let set = ClientRuleSet {
            rules: client,
            since: crate::now_secs(),
        };
        let data = if set.rules.is_empty() {
            None
        } else {
            Some(B64(onyx_crypto::message::encrypt(
                &[&self.public_key()],
                &serde_json::to_vec(&set).map_err(|e| Error::Other(e.to_string()))?,
            )?))
        };
        let _: serde_json::Value = self
            .client
            .send_json(
                reqwest::Method::PUT,
                "/account/client-rules",
                &ClientRules { data },
            )
            .await?;
        Ok(())
    }

    /// Run the client rules over Inbox messages received since they were
    /// saved (or since `since`, to apply them to older mail too). Returns
    /// the number of messages acted on.
    pub async fn apply_client_rules(&self, since: Option<i64>) -> Result<usize> {
        let (_, set) = self.rules().await?;
        let active: Vec<&Rule> = set.rules.iter().filter(|r| r.enabled).collect();
        if active.is_empty() {
            return Ok(0);
        }
        let since = since.unwrap_or(set.since);
        let mailboxes = self.mailboxes().await?;
        let Some(inbox) = mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some(role::INBOX))
        else {
            return Ok(0);
        };
        let mut todo: Vec<MessageMeta> = Vec::new();
        let mut before = None;
        'pages: loop {
            let page = self.list_messages(inbox.id, before, 200).await?;
            for m in page.messages {
                if m.received_at < since {
                    break 'pages;
                }
                if !m.flags.iter().any(|f| f == filter::FILTERED) {
                    todo.push(m);
                }
            }
            match page.next_before_uid {
                Some(b) => before = Some(b),
                None => break,
            }
        }
        let mut n = 0;
        for m in todo {
            let Ok(s) = self.decrypt_summary(&m) else {
                continue;
            };
            let out = filter::evaluate(active.iter().copied(), &facts(&s));
            if !out.matched {
                continue;
            }
            let (folder, flags) = target(&out, &mailboxes);
            self.update_message(
                m.id,
                &onyx_proto::UpdateMessageRequest {
                    flags: None,
                    add_flags: flags,
                    remove_flags: vec![],
                    mailbox_id: folder.filter(|f| *f != inbox.id),
                },
            )
            .await?;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_proto::{Action, Condition};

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

    fn summary() -> Summary {
        Summary {
            from: "Rust Weekly <news@rust.example>".into(),
            to: vec!["ann@onyx.test".into()],
            cc: vec!["Bob <bob@onyx.test>".into()],
            subject: "This Week in Rust 600".into(),
            list_id: Some("twir.rust.example".into()),
            has_attachments: false,
            ..Default::default()
        }
    }

    #[test]
    fn matching() {
        let s = summary();
        let f = facts(&s);
        let cases = [
            (("from", "contains", "rust.example"), true),
            (("from", "contains", "RUST.EXAMPLE"), true),
            (("from", "is", "news@rust.example"), false),
            (("subject", "starts_with", "this week"), true),
            (("subject", "ends_with", "600"), true),
            (("subject", "not_contains", "invoice"), true),
            (("list_id", "is", "twir.rust.example"), true),
            (("to_cc", "contains", "bob@"), true),
            (("to_cc", "not_contains", "bob@"), false),
            (("has_attachment", "is", "yes"), false),
            (("has_attachment", "is", "no"), true),
            // Envelope fields are unknown to the client.
            (("sender", "contains", "rust"), false),
        ];
        for ((field, op, v), want) in cases {
            let r = rule("r", &[(field, op, v)], vec![Action::Flag], false);
            assert_eq!(r.matches(&f), want, "{field} {op} {v}");
        }
        let any = Rule {
            match_all: false,
            ..rule(
                "any",
                &[
                    ("subject", "contains", "nope"),
                    ("from", "contains", "rust"),
                ],
                vec![Action::Flag],
                false,
            )
        };
        assert!(any.matches(&f));
        let disabled = Rule {
            enabled: false,
            ..rule(
                "d",
                &[("from", "contains", "rust")],
                vec![Action::Flag],
                false,
            )
        };
        assert!(!disabled.matches(&f));
    }

    #[test]
    fn evaluation_order_and_stop() {
        let s = summary();
        let rules = vec![
            rule(
                "lists",
                &[("list_id", "contains", "rust")],
                vec![
                    Action::Move {
                        folder: "Rust".into(),
                    },
                    Action::Label {
                        label: "newsletter".into(),
                    },
                ],
                true,
            ),
            rule(
                "never",
                &[("from", "contains", "rust")],
                vec![Action::Trash],
                false,
            ),
        ];
        let out = filter::evaluate(&rules, &facts(&s));
        assert_eq!(out.folder.as_deref(), Some("Rust"));
        assert!(!out.trash, "stopped before the second rule");
        assert!(out.stopped);
        assert_eq!(out.add_flags, vec!["newsletter".to_string()]);
        let boxes = vec![
            Mailbox {
                id: 1,
                name: "Inbox".into(),
                role: Some("inbox".into()),
                ..Default::default()
            },
            Mailbox {
                id: 7,
                name: "Rust".into(),
                role: None,
                ..Default::default()
            },
        ];
        let (folder, flags) = target(&out, &boxes);
        assert_eq!(folder, Some(7));
        assert!(flags.contains(&filter::FILTERED.to_string()));
    }

    #[test]
    fn where_rules_run_and_validation() {
        let server = rule(
            "s",
            &[("recipient", "ends_with", "+lists@onyx.test")],
            vec![Action::MarkRead],
            false,
        );
        assert_eq!(server.runs_on(), RunsOn::Server);
        let client = rule(
            "c",
            &[("recipient", "contains", "x"), ("subject", "contains", "y")],
            vec![Action::MarkRead],
            false,
        );
        assert_eq!(client.runs_on(), RunsOn::Client);
        assert!(server.validate().is_ok());
        let bad = rule(
            "b",
            &[("subject", "matches", "x")],
            vec![Action::Flag],
            false,
        );
        assert!(bad.validate().is_err());
        let bad = rule("b", &[("subject", "contains", "x")], vec![], false);
        assert!(bad.validate().is_err());
        let bad = rule(
            "b",
            &[("subject", "contains", "x")],
            vec![Action::Label {
                label: "has space".into(),
            }],
            false,
        );
        assert!(bad.validate().is_err());
        assert!(filter::valid_label("work-2026"));
        assert!(!filter::valid_label("$Junk"));
        assert!(!filter::valid_label("\\Seen"));
    }
}
