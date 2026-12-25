//! Applying the peer's operations. Every operation is idempotent (keyed by
//! guid) and settles conflicts the same way on both nodes:
//!
//! - accounts, flags, folder names and a message's folder: last writer wins
//!   by hybrid logical clock;
//! - a delete wins over any concurrent change (deleted guids are remembered
//!   in `repl_deleted`), and moving a message into a deleted folder deletes
//!   the message;
//! - the same user name or folder name created on both nodes: the lower
//!   guid keeps the name, the other is renamed the same way on both sides.
//!
//! Nothing applied here is logged again, so changes never echo back.

use sqlx::SqliteConnection;

use super::{MsgInsert, Op, UserState, add_state_i64, key, mark_deleted, role_mailbox_guid};
use crate::error::Result;
use crate::store::{self, NewMessage};
use crate::util::now;

/// What to do once the transaction has committed.
#[derive(Default, Debug)]
pub struct Effects {
    /// (user id, modseq) for live-update notifications.
    pub notify: Vec<(i64, i64)>,
    /// Blob hashes that may have lost their last reference.
    pub gc: Vec<String>,
}

async fn deleted(conn: &mut SqliteConnection, guid: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT 1 FROM repl_deleted WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?
            .is_some(),
    )
}

async fn user_id_of(conn: &mut SqliteConnection, guid: &str) -> Result<Option<i64>> {
    Ok(sqlx::query_scalar("SELECT id FROM users WHERE guid = ?")
        .bind(guid)
        .fetch_optional(conn)
        .await?)
}

async fn conflict(conn: &mut SqliteConnection, what: &str) -> Result<()> {
    tracing::warn!("replication conflict: {what}");
    add_state_i64(conn, key::CONFLICTS, 1).await
}

/// Apply one operation inside `conn`'s transaction.
pub async fn apply(conn: &mut SqliteConnection, op: &Op) -> Result<Effects> {
    let mut fx = Effects::default();
    match op {
        Op::UserState(u) => user_state(conn, u).await?,
        Op::UserDelete { guid, .. } => {
            if let Some(id) = user_id_of(conn, guid).await? {
                fx.gc = sqlx::query_scalar(
                    "SELECT blob_hash FROM messages WHERE user_id = ?
                     UNION SELECT blob_hash FROM external_messages WHERE user_id = ?",
                )
                .bind(id)
                .bind(id)
                .fetch_all(&mut *conn)
                .await?;
                sqlx::query("DELETE FROM users WHERE id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
            }
            mark_deleted(conn, guid).await?;
        }
        Op::UserReset { guid, hlc } => {
            if let Some(id) = user_id_of(conn, guid).await? {
                fx.gc = sqlx::query_scalar(
                    "SELECT blob_hash FROM messages WHERE user_id = ?
                     UNION SELECT blob_hash FROM external_messages WHERE user_id = ?",
                )
                .bind(id)
                .bind(id)
                .fetch_all(&mut *conn)
                .await?;
                // Password-protected links of the old account stop working.
                sqlx::query(
                    "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM external_messages WHERE user_id = ?",
                )
                .bind(now())
                .bind(id)
                .execute(&mut *conn)
                .await?;
                sqlx::query("DELETE FROM external_messages WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                // Remember the wiped messages so a resync cannot bring them back.
                sqlx::query(
                    "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM messages WHERE user_id = ?",
                )
                .bind(now())
                .bind(id)
                .execute(&mut *conn)
                .await?;
                sqlx::query("DELETE FROM messages WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                crate::items::wipe(conn, id, *hlc).await?;
                // Contacts were encrypted and signed with the old key.
                sqlx::query(
                    "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM contacts WHERE user_id = ?",
                )
                .bind(now())
                .bind(id)
                .execute(&mut *conn)
                .await?;
                sqlx::query("DELETE FROM contacts WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("UPDATE masked_addresses SET label = NULL WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query(
                    "UPDATE users SET tombstone_floor = modseq + 1, modseq = modseq + 1 WHERE id = ?",
                )
                .bind(id)
                .execute(&mut *conn)
                .await?;
            }
        }
        Op::MailboxCreate {
            guid,
            user,
            name,
            hlc,
        } => {
            if mailbox_exists(conn, guid).await? || deleted(conn, guid).await? {
                return Ok(fx);
            }
            let Some(uid) = user_id_of(conn, user).await? else {
                return Ok(fx);
            };
            let name = free_mailbox_name(conn, uid, guid, name).await?;
            store::insert_mailbox_tx(conn, uid, guid, &name, *hlc).await?;
            let m = store::record_mailbox_change(conn, uid).await?;
            fx.notify.push((uid, m));
        }
        Op::MailboxRename { guid, name, hlc } => {
            let row: Option<(i64, i64, i64)> =
                sqlx::query_as("SELECT id, user_id, name_hlc FROM mailboxes WHERE guid = ?")
                    .bind(guid)
                    .fetch_optional(&mut *conn)
                    .await?;
            if let Some((id, uid, cur)) = row
                && *hlc > cur
            {
                let name = free_mailbox_name(conn, uid, guid, name).await?;
                sqlx::query("UPDATE mailboxes SET name = ?, name_hlc = ? WHERE id = ?")
                    .bind(&name)
                    .bind(hlc)
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                let m = store::record_mailbox_change(conn, uid).await?;
                fx.notify.push((uid, m));
            }
        }
        Op::MailboxDelete { guid, .. } => {
            let row: Option<(i64, i64)> =
                sqlx::query_as("SELECT id, user_id FROM mailboxes WHERE guid = ? AND role IS NULL")
                    .bind(guid)
                    .fetch_optional(&mut *conn)
                    .await?;
            if let Some((id, uid)) = row {
                sqlx::query(
                    "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM messages WHERE mailbox_id = ?",
                )
                .bind(now())
                .bind(id)
                .execute(&mut *conn)
                .await?;
                let (m, hashes) = store::delete_mailbox_tx(conn, uid, id).await?;
                fx.notify.push((uid, m));
                fx.gc = hashes;
            }
            mark_deleted(conn, guid).await?;
        }
        Op::MsgInsert(mi) => msg_insert(conn, mi, &mut fx).await?,
        Op::MsgFlags { guid, flags, hlc } => {
            if let Some((id, uid, cur, _)) = message_of(conn, guid).await?
                && *hlc > cur
            {
                let flags = store::normalize_flags(flags);
                let m = store::set_flags_tx(conn, uid, id, &flags, *hlc).await?;
                fx.notify.push((uid, m));
            }
        }
        Op::MsgMove { guid, mailbox, hlc } => {
            msg_move(conn, guid, mailbox, *hlc, &mut fx).await?;
        }
        Op::MsgDelete { guid, .. } => {
            if let Some((id, uid, _, _)) = message_of(conn, guid).await? {
                let (m, hash) = store::delete_message_tx(conn, uid, id).await?;
                fx.notify.push((uid, m));
                fx.gc.push(hash);
            }
            mark_deleted(conn, guid).await?;
        }
        Op::ContactPut(c) => {
            if deleted(conn, &c.row.guid).await? {
                return Ok(fx);
            }
            let Some(uid) = user_id_of(conn, &c.user).await? else {
                return Ok(fx);
            };
            let cur: Option<i64> = sqlx::query_scalar("SELECT hlc FROM contacts WHERE guid = ?")
                .bind(&c.row.guid)
                .fetch_optional(&mut *conn)
                .await?;
            if cur.is_none_or(|h| c.row.hlc > h) {
                crate::contacts::upsert(conn, uid, &c.row).await?;
                fx.notify.push((uid, store::bump_modseq(conn, uid).await?));
            }
        }
        Op::MaskedPut(m) => {
            let Some(uid) = user_id_of(conn, &m.user).await? else {
                return Ok(fx);
            };
            let cur: Option<i64> =
                sqlx::query_scalar("SELECT hlc FROM masked_addresses WHERE guid = ?")
                    .bind(&m.row.guid)
                    .fetch_optional(&mut *conn)
                    .await?;
            if cur.is_none_or(|h| m.row.hlc > h) {
                // The same address made on both nodes at once (very unlikely
                // with random names): the lower guid keeps it.
                let clash: Option<String> = sqlx::query_scalar(
                    "SELECT guid FROM masked_addresses WHERE address = ? AND guid != ?",
                )
                .bind(crate::util::normalize_address(&m.row.address))
                .bind(&m.row.guid)
                .fetch_optional(&mut *conn)
                .await?;
                match clash {
                    Some(other) if other < m.row.guid => {
                        conflict(
                            conn,
                            &format!("masked address {} made twice", m.row.address),
                        )
                        .await?;
                        return Ok(fx);
                    }
                    Some(other) => {
                        conflict(
                            conn,
                            &format!("masked address {} made twice", m.row.address),
                        )
                        .await?;
                        sqlx::query("DELETE FROM masked_addresses WHERE guid = ?")
                            .bind(other)
                            .execute(&mut *conn)
                            .await?;
                    }
                    None => {}
                }
                crate::masked::upsert(conn, uid, &m.row).await?;
                fx.notify.push((uid, store::bump_modseq(conn, uid).await?));
            }
        }
        Op::ContactDelete { guid, .. } => {
            if let Some(uid) = crate::contacts::delete(conn, guid).await? {
                fx.notify.push((uid, store::bump_modseq(conn, uid).await?));
            }
            mark_deleted(conn, guid).await?;
        }
        Op::ItemPut(i) => {
            if let Some(uid) = user_id_of(conn, &i.user).await?
                && let Some(m) = crate::items::apply(conn, uid, &i.item).await?
            {
                fx.notify.push((uid, m));
            }
        }
        Op::ExternalPut(e) => crate::external::apply_put(conn, e).await?,
        Op::ExternalDelete { guid, .. } => {
            fx.gc
                .extend(crate::external::apply_delete(conn, guid).await?);
        }
    }
    Ok(fx)
}

async fn mailbox_exists(conn: &mut SqliteConnection, guid: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT 1 FROM mailboxes WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?
            .is_some(),
    )
}

/// A name for mailbox `guid` that does not clash. When another mailbox of
/// the user already has the name, the lower guid keeps it: the other one
/// (whichever it is) becomes "Name (2)". Both nodes reach the same result.
async fn free_mailbox_name(
    conn: &mut SqliteConnection,
    user_id: i64,
    guid: &str,
    name: &str,
) -> Result<String> {
    let other: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, guid FROM mailboxes WHERE user_id = ? AND name = ? AND guid != ?",
    )
    .bind(user_id)
    .bind(name)
    .bind(guid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((other_id, other_guid)) = other else {
        return Ok(name.to_string());
    };
    conflict(conn, &format!("two folders named {name:?}")).await?;
    let alt = unused_name(conn, user_id, name).await?;
    if guid < other_guid.as_str() {
        sqlx::query("UPDATE mailboxes SET name = ? WHERE id = ?")
            .bind(&alt)
            .bind(other_id)
            .execute(&mut *conn)
            .await?;
        Ok(name.to_string())
    } else {
        Ok(alt)
    }
}

async fn unused_name(conn: &mut SqliteConnection, user_id: i64, name: &str) -> Result<String> {
    for n in 2.. {
        let cand = format!("{name} ({n})");
        let taken: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM mailboxes WHERE user_id = ? AND name = ?")
                .bind(user_id)
                .bind(&cand)
                .fetch_optional(&mut *conn)
                .await?;
        if taken.is_none() {
            return Ok(cand);
        }
    }
    unreachable!()
}

/// (id, user id, flags clock, place clock) of a message.
async fn message_of(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<Option<(i64, i64, i64, i64)>> {
    Ok(
        sqlx::query_as("SELECT id, user_id, flags_hlc, place_hlc FROM messages WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?,
    )
}

async fn msg_insert(conn: &mut SqliteConnection, mi: &MsgInsert, fx: &mut Effects) -> Result<()> {
    let flags_hlc = mi.flags_hlc.unwrap_or(mi.hlc);
    let place_hlc = mi.place_hlc.unwrap_or(mi.hlc);
    if message_of(conn, &mi.guid).await?.is_some() {
        // Known already (a resync): bring flags and folder up to date.
        Box::pin(apply(
            conn,
            &Op::MsgFlags {
                guid: mi.guid.clone(),
                flags: mi.flags.clone(),
                hlc: flags_hlc,
            },
        ))
        .await
        .map(|f| merge(fx, f))?;
        Box::pin(msg_move(conn, &mi.guid, &mi.mailbox, place_hlc, fx)).await?;
        return Ok(());
    }
    if deleted(conn, &mi.guid).await? {
        return Ok(());
    }
    let Some(uid) = user_id_of(conn, &mi.user).await? else {
        return Ok(());
    };
    // A folder deleted meanwhile: the message lands in the inbox.
    let mailbox: i64 = match mailbox_id_of(conn, &mi.mailbox).await? {
        Some((id, owner)) if owner == uid => id,
        _ => {
            let inbox = role_mailbox_guid(&mi.user, onyx_proto::role::INBOX);
            match mailbox_id_of(conn, &inbox).await? {
                Some((id, _)) => id,
                None => return Ok(()),
            }
        }
    };
    let flags = store::normalize_flags(&mi.flags);
    let (_, m) = store::insert_message_tx(
        conn,
        &NewMessage {
            user_id: uid,
            mailbox_id: mailbox,
            guid: &mi.guid,
            flags: &flags,
            size: mi.size,
            received_at: mi.received_at,
            blob_hash: &mi.blob,
            summary: &mi.summary.0,
            flags_hlc,
            place_hlc,
        },
    )
    .await?;
    fx.notify.push((uid, m));
    Ok(())
}

fn merge(fx: &mut Effects, f: Effects) {
    fx.notify.extend(f.notify);
    fx.gc.extend(f.gc);
}

async fn mailbox_id_of(conn: &mut SqliteConnection, guid: &str) -> Result<Option<(i64, i64)>> {
    Ok(
        sqlx::query_as("SELECT id, user_id FROM mailboxes WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?,
    )
}

async fn msg_move(
    conn: &mut SqliteConnection,
    guid: &str,
    mailbox: &str,
    hlc: i64,
    fx: &mut Effects,
) -> Result<()> {
    let Some((id, uid, _, cur)) = message_of(conn, guid).await? else {
        return Ok(());
    };
    if hlc <= cur {
        return Ok(());
    }
    let current_mailbox: i64 = sqlx::query_scalar("SELECT mailbox_id FROM messages WHERE id = ?")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    match mailbox_id_of(conn, mailbox).await? {
        Some((target, owner)) if owner == uid => {
            if target == current_mailbox {
                sqlx::query("UPDATE messages SET place_hlc = ? WHERE id = ?")
                    .bind(hlc)
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
            } else {
                let (_, m) = store::move_message_tx(conn, uid, id, target, hlc).await?;
                fx.notify.push((uid, m));
            }
        }
        _ => {
            // Moved into a folder that was deleted here: the delete wins.
            let (m, hash) = store::delete_message_tx(conn, uid, id).await?;
            mark_deleted(conn, guid).await?;
            fx.notify.push((uid, m));
            fx.gc.push(hash);
        }
    }
    Ok(())
}

async fn user_state(conn: &mut SqliteConnection, u: &UserState) -> Result<()> {
    let existing: Option<(i64, i64, Option<String>, i64)> =
        sqlx::query_as("SELECT id, state_hlc, auth_hash, totp_last_step FROM users WHERE guid = ?")
            .bind(&u.guid)
            .fetch_optional(&mut *conn)
            .await?;
    let id = match existing {
        Some((id, cur, auth_hash, last_step)) => {
            if u.hlc <= cur {
                // Older state; a used TOTP step still counts on both nodes.
                if u.totp_last_step > last_step {
                    sqlx::query("UPDATE users SET totp_last_step = ? WHERE id = ?")
                        .bind(u.totp_last_step)
                        .bind(id)
                        .execute(&mut *conn)
                        .await?;
                }
                return Ok(());
            }
            // A new password (or a reset) signs the user out here too.
            if auth_hash != u.auth_hash || u.disabled {
                sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
            }
            id
        }
        None => {
            if deleted(conn, &u.guid).await? {
                return Ok(());
            }
            // Same address created on both nodes: the lower guid keeps it.
            let clash: Option<(i64, String)> =
                sqlx::query_as("SELECT id, guid FROM users WHERE username = ?")
                    .bind(&u.username)
                    .fetch_optional(&mut *conn)
                    .await?;
            if let Some((other, other_guid)) = clash {
                conflict(conn, &format!("{} created on both nodes", u.username)).await?;
                if u.guid > other_guid {
                    return Ok(());
                }
                sqlx::query("UPDATE users SET username = ?, disabled = 1 WHERE id = ?")
                    .bind(format!("{}.conflict-{}", u.username, &other_guid[..8]))
                    .bind(other)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("DELETE FROM aliases WHERE user_id = ?")
                    .bind(other)
                    .execute(&mut *conn)
                    .await?;
            }
            store::create_user_tx(conn, &u.guid, &u.username, u.is_admin, u.created_at).await?
        }
    };
    sqlx::query(
        "UPDATE users SET username = ?, display_name = ?, salt = ?, kdf_m = ?, kdf_t = ?, kdf_p = ?, auth_hash = ?,
            public_key = ?, fingerprint = ?, locked_key = ?, is_admin = ?, disabled = ?, prefs = ?, totp_secret = ?,
            totp_pending = ?, totp_last_step = MAX(totp_last_step, ?), quota_bytes = ?, filter_rules = ?,
            client_rules = ?, state_hlc = ? WHERE id = ?",
    )
    .bind(&u.username)
    .bind(&u.display_name)
    .bind(u.salt.as_ref().map(|b| &b.0))
    .bind(u.kdf_m)
    .bind(u.kdf_t)
    .bind(u.kdf_p)
    .bind(&u.auth_hash)
    .bind(u.public_key.as_ref().map(|b| &b.0))
    .bind(&u.fingerprint)
    .bind(u.locked_key.as_ref().map(|b| &b.0))
    .bind(u.is_admin)
    .bind(u.disabled)
    .bind(&u.prefs)
    .bind(u.totp_secret.as_ref().map(|b| &b.0))
    .bind(u.totp_pending.as_ref().map(|b| &b.0))
    .bind(u.totp_last_step)
    .bind(u.quota_bytes)
    .bind(&u.filter_rules)
    .bind(u.client_rules.as_ref().map(|b| &b.0))
    .bind(u.hlc)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    for table in [
        "aliases",
        "recovery_codes",
        "invites",
        "sender_allow",
        "catchall",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE user_id = ?"
        )))
        .bind(id)
        .execute(&mut *conn)
        .await?;
    }
    for a in &u.aliases {
        // An alias taken by someone else here: the existing owner keeps it.
        let n = sqlx::query("INSERT OR IGNORE INTO aliases (address, user_id) VALUES (?, ?)")
            .bind(a)
            .bind(id)
            .execute(&mut *conn)
            .await?
            .rows_affected();
        if n == 0 {
            conflict(conn, &format!("alias {a} taken on both nodes")).await?;
        }
    }
    for p in &u.allow_senders {
        sqlx::query("INSERT OR IGNORE INTO sender_allow (user_id, pattern) VALUES (?, ?)")
            .bind(id)
            .bind(p)
            .execute(&mut *conn)
            .await?;
    }
    crate::autoreply::store_tx(conn, id, u.autoreply.as_ref()).await?;
    for d in &u.catchall {
        // The newer state wins a domain claimed on both nodes.
        sqlx::query("INSERT OR REPLACE INTO catchall (domain, user_id) VALUES (?, ?)")
            .bind(d)
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    // Passkeys: drop the ones the state no longer has, upsert the rest.
    let have: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT cred_id FROM webauthn_credentials WHERE user_id = ?")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?;
    for c in have {
        if !u.passkeys.iter().any(|p| p.cred_id == c) {
            sqlx::query("DELETE FROM webauthn_credentials WHERE user_id = ? AND cred_id = ?")
                .bind(id)
                .bind(&c)
                .execute(&mut *conn)
                .await?;
        }
    }
    for p in &u.passkeys {
        sqlx::query(
            "INSERT INTO webauthn_credentials
             (user_id, cred_id, public_key, alg, sign_count, name, created_at, last_used)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(cred_id) DO UPDATE SET
               name = excluded.name,
               sign_count = MAX(sign_count, excluded.sign_count),
               last_used = MAX(COALESCE(last_used, 0), COALESCE(excluded.last_used, 0))
             WHERE user_id = excluded.user_id",
        )
        .bind(id)
        .bind(&p.cred_id)
        .bind(&p.public_key)
        .bind(p.alg)
        .bind(p.sign_count)
        .bind(&p.name)
        .bind(p.created_at)
        .bind(p.last_used)
        .execute(&mut *conn)
        .await?;
    }
    for c in &u.recovery_codes {
        sqlx::query("INSERT OR IGNORE INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(id)
            .bind(c)
            .execute(&mut *conn)
            .await?;
    }
    for (t, exp) in &u.invites {
        sqlx::query(
            "INSERT OR REPLACE INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        )
        .bind(t)
        .bind(id)
        .bind(exp)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}
