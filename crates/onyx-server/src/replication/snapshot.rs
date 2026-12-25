//! Full resynchronisation, for a new second node or a peer that was away
//! longer than the log is kept. The receiver pages through the sender's
//! accounts, folders and messages, applies them with the usual conflict
//! rules, and logs whatever only it has so that flows back. Then it carries
//! on with the log from where the snapshot started.

use std::collections::HashSet;

use onyx_proto::B64;
use serde::{Deserialize, Serialize};

use super::{MsgInsert, Op, apply, log, user_state};
use crate::error::Result;
use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageQuery {
    /// users, mailboxes, messages, contacts, masked, items, external or deleted.
    pub kind: String,
    #[serde(default)]
    pub after: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    500
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Page {
    pub ops: Vec<Op>,
    /// Guids of deleted rows (kind = deleted).
    pub deleted: Vec<String>,
    /// Pass as `after` for the next page; `None` at the end.
    pub next: Option<i64>,
}

pub async fn page(st: &AppState, q: &PageQuery) -> Result<Page> {
    let limit = q.limit.clamp(1, 2000);
    let mut out = Page::default();
    let mut conn = st.db.acquire().await?;
    let last = match q.kind.as_str() {
        "users" => {
            let ids: Vec<i64> =
                sqlx::query_scalar("SELECT id FROM users WHERE id > ? ORDER BY id LIMIT ?")
                    .bind(q.after)
                    .bind(limit)
                    .fetch_all(&mut *conn)
                    .await?;
            for id in &ids {
                if let Some(u) = user_state(&mut conn, *id).await? {
                    out.ops.push(Op::UserState(Box::new(u)));
                }
            }
            ids.last().copied()
        }
        "mailboxes" => {
            let rows: Vec<(i64, String, String, String, i64)> = sqlx::query_as(
                "SELECT m.id, m.guid, u.guid, m.name, m.name_hlc FROM mailboxes m JOIN users u ON u.id = m.user_id
                 WHERE m.id > ? AND m.role IS NULL ORDER BY m.id LIMIT ?",
            )
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            let last = rows.last().map(|r| r.0);
            for (_, guid, user, name, hlc) in rows {
                out.ops.push(Op::MailboxCreate {
                    guid,
                    user,
                    name,
                    hlc,
                });
            }
            last
        }
        "messages" => {
            type Row = (
                i64,
                String,
                String,
                String,
                String,
                i64,
                i64,
                String,
                Vec<u8>,
                i64,
                i64,
            );
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT m.id, m.guid, u.guid, b.guid, m.flags, m.size, m.received_at, m.blob_hash, m.summary,
                        m.flags_hlc, m.place_hlc
                 FROM messages m JOIN users u ON u.id = m.user_id JOIN mailboxes b ON b.id = m.mailbox_id
                 WHERE m.id > ? ORDER BY m.id LIMIT ?",
            )
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            let last = rows.last().map(|r| r.0);
            for r in rows {
                out.ops.push(Op::MsgInsert(Box::new(MsgInsert {
                    guid: r.1,
                    user: r.2,
                    mailbox: r.3,
                    flags: serde_json::from_str(&r.4).unwrap_or_default(),
                    size: r.5,
                    received_at: r.6,
                    blob: r.7,
                    summary: B64(r.8),
                    hlc: r.9.min(r.10),
                    flags_hlc: Some(r.9),
                    place_hlc: Some(r.10),
                })));
            }
            last
        }
        "contacts" => {
            let rows: Vec<(i64, String)> =
                sqlx::query_as("SELECT id, guid FROM contacts WHERE id > ? ORDER BY id LIMIT ?")
                    .bind(q.after)
                    .bind(limit)
                    .fetch_all(&mut *conn)
                    .await?;
            let last = rows.last().map(|r| r.0);
            for (_, guid) in rows {
                if let Some((user, row)) = crate::contacts::row(&mut conn, &guid).await? {
                    out.ops
                        .push(Op::ContactPut(Box::new(super::ContactPut { user, row })));
                }
            }
            last
        }
        "masked" => {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT id, guid FROM masked_addresses WHERE id > ? ORDER BY id LIMIT ?",
            )
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            let last = rows.last().map(|r| r.0);
            for (_, guid) in rows {
                if let Some((user, row)) = crate::masked::row(&mut conn, &guid).await? {
                    out.ops
                        .push(Op::MaskedPut(Box::new(super::MaskedPut { user, row })));
                }
            }
            last
        }
        "items" => {
            let rows = crate::items::page(&mut conn, q.after, limit).await?;
            let last = rows.last().map(|r| r.0);
            out.ops
                .extend(rows.into_iter().map(|r| Op::ItemPut(Box::new(r.1))));
            last
        }
        "external" => {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT id, guid FROM external_messages WHERE id > ? ORDER BY id LIMIT ?",
            )
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            let last = rows.last().map(|r| r.0);
            for (_, guid) in rows {
                if let Some(e) = crate::external::row(&mut conn, &guid).await? {
                    out.ops.push(Op::ExternalPut(Box::new(e)));
                }
            }
            last
        }
        "deleted" => {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT rowid, guid FROM repl_deleted WHERE rowid > ? ORDER BY rowid LIMIT ?",
            )
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            let last = rows.last().map(|r| r.0);
            out.deleted = rows.into_iter().map(|r| r.1).collect();
            last
        }
        _ => {
            return Err(crate::error::Error::BadRequest(
                "unknown snapshot kind".into(),
            ));
        }
    };
    out.next = last.filter(|_| out.ops.len() as i64 + out.deleted.len() as i64 == limit);
    Ok(out)
}

/// Statistics of a resync.
#[derive(Debug, Default)]
pub struct ResyncReport {
    pub applied: usize,
    pub deletions: usize,
    pub sent_back: usize,
}

/// Pull a full snapshot from the peer and merge it.
pub async fn resync(st: &AppState) -> anyhow::Result<ResyncReport> {
    let peer = super::peer::Peer::new(st)?;
    let head = peer.status().await?.head;
    let mut report = ResyncReport::default();
    let mut seen: HashSet<String> = HashSet::new();
    let mut peer_deleted: HashSet<String> = HashSet::new();

    // Deletions first: a delete wins, and it must not come back below.
    let mut after = 0;
    loop {
        let p = peer.snapshot("deleted", after).await?;
        for g in &p.deleted {
            delete_any(st, g).await?;
            peer_deleted.insert(g.clone());
            report.deletions += 1;
        }
        match p.next {
            Some(n) => after = n,
            None => break,
        }
    }
    for kind in [
        "users",
        "mailboxes",
        "messages",
        "contacts",
        "masked",
        "items",
        "external",
    ] {
        let mut after = 0;
        loop {
            let p = peer.snapshot(kind, after).await?;
            for op in &p.ops {
                match op {
                    Op::UserState(u) => seen.insert(u.guid.clone()),
                    Op::MailboxCreate { guid, .. } => seen.insert(guid.clone()),
                    Op::ContactPut(c) => seen.insert(c.row.guid.clone()),
                    Op::MaskedPut(m) => seen.insert(m.row.guid.clone()),
                    Op::ItemPut(i) => seen.insert(i.key()),
                    Op::MsgInsert(m) => {
                        if !peer.ensure_blob(st, &m.blob).await? {
                            continue;
                        }
                        seen.insert(m.guid.clone())
                    }
                    Op::ExternalPut(e) => {
                        if !peer.ensure_blob(st, &e.blob).await? {
                            continue;
                        }
                        seen.insert(e.guid.clone())
                    }
                    _ => false,
                };
                super::hlc_observe(op.hlc());
                peer.apply_one(st, op).await?;
                report.applied += 1;
            }
            match p.next {
                Some(n) => after = n,
                None => break,
            }
        }
    }

    // What only this node has goes back to the peer through the log.
    let mut tx = st.db.begin().await?;
    let users: Vec<(i64, String)> = sqlx::query_as("SELECT id, guid FROM users")
        .fetch_all(&mut *tx)
        .await?;
    for (id, guid) in users {
        if !seen.contains(&guid) && !peer_deleted.contains(&guid) {
            super::log_user(&mut tx, id).await?;
            report.sent_back += 1;
        }
    }
    let boxes: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT m.guid, u.guid, m.name, m.name_hlc FROM mailboxes m JOIN users u ON u.id = m.user_id WHERE m.role IS NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (guid, user, name, hlc) in boxes {
        if !seen.contains(&guid) && !peer_deleted.contains(&guid) {
            log(
                &mut tx,
                &Op::MailboxCreate {
                    guid,
                    user,
                    name,
                    hlc,
                },
            )
            .await?;
            report.sent_back += 1;
        }
    }
    let mut after = 0;
    loop {
        let p = page(
            st,
            &PageQuery {
                kind: "messages".into(),
                after,
                limit: 500,
            },
        )
        .await?;
        for op in p.ops {
            if let Op::MsgInsert(m) = &op
                && !seen.contains(&m.guid)
                && !peer_deleted.contains(&m.guid)
            {
                log(&mut tx, &op).await?;
                report.sent_back += 1;
            }
        }
        match p.next {
            Some(n) => after = n,
            None => break,
        }
    }
    let contacts: Vec<String> = sqlx::query_scalar("SELECT guid FROM contacts")
        .fetch_all(&mut *tx)
        .await?;
    for guid in contacts {
        if !seen.contains(&guid) && !peer_deleted.contains(&guid) {
            crate::contacts::log_put(&mut tx, &guid).await?;
            report.sent_back += 1;
        }
    }
    let masked: Vec<String> = sqlx::query_scalar("SELECT guid FROM masked_addresses")
        .fetch_all(&mut *tx)
        .await?;
    for guid in masked {
        if !seen.contains(&guid) {
            crate::masked::log_put(&mut tx, &guid).await?;
            report.sent_back += 1;
        }
    }
    let mut after = 0;
    loop {
        let rows = crate::items::page(&mut tx, after, 500).await?;
        let Some(last) = rows.last().map(|r| r.0) else {
            break;
        };
        after = last;
        for (_, i) in rows {
            if !seen.contains(&i.key()) {
                log(&mut tx, &Op::ItemPut(Box::new(i))).await?;
                report.sent_back += 1;
            }
        }
    }
    let external: Vec<String> = sqlx::query_scalar("SELECT guid FROM external_messages")
        .fetch_all(&mut *tx)
        .await?;
    for guid in external {
        if !seen.contains(&guid) && !peer_deleted.contains(&guid) {
            crate::external::log_put(&mut tx, &guid).await?;
            report.sent_back += 1;
        }
    }
    super::set_state(&mut tx, super::key::PEER_CURSOR, &head.to_string()).await?;
    super::set_state(&mut tx, super::key::LAST_ERROR, "").await?;
    tx.commit().await?;
    Ok(report)
}

/// Remove whatever row has this guid (user, mailbox, message or contact).
async fn delete_any(st: &AppState, guid: &str) -> anyhow::Result<()> {
    let mut tx = st.db.begin().await?;
    let mut fx = apply::Effects::default();
    for op in [
        Op::MsgDelete {
            guid: guid.into(),
            hlc: 0,
        },
        Op::MailboxDelete {
            guid: guid.into(),
            hlc: 0,
        },
        Op::UserDelete {
            guid: guid.into(),
            hlc: 0,
        },
        Op::ContactDelete {
            guid: guid.into(),
            hlc: 0,
        },
        Op::ExternalDelete {
            guid: guid.into(),
            hlc: 0,
        },
    ] {
        let f = apply::apply(&mut tx, &op).await?;
        fx.notify.extend(f.notify);
        fx.gc.extend(f.gc);
    }
    tx.commit().await?;
    super::peer::finish(st, fx).await;
    Ok(())
}
