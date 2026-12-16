//! Data access: users, mailboxes, messages. All message content handled
//! here is already encrypted.

use onyx_proto::{B64, Mailbox, MessageMeta, role};
use sqlx::{AssertSqlSafe, Row, Sqlite, SqlitePool, Transaction};

use crate::error::{Error, Result};
use crate::state::AppState;
use crate::util::now;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub salt: Option<Vec<u8>>,
    pub kdf_m: Option<i64>,
    pub kdf_t: Option<i64>,
    pub kdf_p: Option<i64>,
    pub auth_hash: Option<String>,
    pub public_key: Option<Vec<u8>>,
    pub fingerprint: Option<String>,
    pub locked_key: Option<Vec<u8>>,
    pub is_admin: bool,
    pub disabled: bool,
    /// JSON, see `onyx_proto::Prefs`.
    pub prefs: String,
    /// Sealed TOTP secret (see `totp::seal`) when 2FA is enabled.
    pub totp_secret: Option<Vec<u8>>,
    pub totp_last_step: i64,
}

impl User {
    /// True once the user completed signup (has keys).
    pub fn is_active(&self) -> bool {
        !self.disabled && self.public_key.is_some() && self.auth_hash.is_some()
    }

    pub fn prefs(&self) -> onyx_proto::Prefs {
        serde_json::from_str(&self.prefs).unwrap_or_default()
    }
}

const USER_COLS: &str = "id, username, display_name, salt, kdf_m, kdf_t, kdf_p, auth_hash, public_key, fingerprint, locked_key, is_admin, disabled, prefs, totp_secret, totp_last_step";

pub async fn user_by_id(db: &SqlitePool, id: i64) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>(AssertSqlSafe(format!(
        "SELECT {USER_COLS} FROM users WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

pub async fn user_by_name(db: &SqlitePool, username: &str) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>(AssertSqlSafe(format!(
        "SELECT {USER_COLS} FROM users WHERE username = ?"
    )))
    .bind(username.trim().to_lowercase())
    .fetch_optional(db)
    .await?)
}

/// Resolve a primary address or alias to its user.
pub async fn user_by_address(db: &SqlitePool, addr: &str) -> Result<Option<User>> {
    let addr = crate::util::normalize_address(addr);
    if let Some(u) = user_by_name(db, &addr).await? {
        return Ok(Some(u));
    }
    let id: Option<i64> = sqlx::query_scalar("SELECT user_id FROM aliases WHERE address = ?")
        .bind(&addr)
        .fetch_optional(db)
        .await?;
    match id {
        Some(id) => user_by_id(db, id).await,
        None => Ok(None),
    }
}

pub async fn addresses(db: &SqlitePool, user: &User) -> Result<Vec<String>> {
    let mut v = vec![user.username.clone()];
    let aliases: Vec<String> =
        sqlx::query_scalar("SELECT address FROM aliases WHERE user_id = ? ORDER BY address")
            .bind(user.id)
            .fetch_all(db)
            .await?;
    v.extend(aliases);
    Ok(v)
}

/// Create a user placeholder (before signup) with default mailboxes.
pub async fn create_user(db: &SqlitePool, username: &str, is_admin: bool) -> Result<i64> {
    let mut tx = db.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, is_admin, created_at) VALUES (?, ?, ?) RETURNING id",
    )
    .bind(username.trim().to_lowercase())
    .bind(is_admin)
    .bind(now())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            Error::Conflict("user already exists".into())
        }
        e => e.into(),
    })?;
    for r in role::ALL {
        sqlx::query(
            "INSERT INTO mailboxes (user_id, name, role, uid_validity) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind(role::display_name(r))
        .bind(r)
        .bind(new_uid_validity())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(id)
}

fn new_uid_validity() -> i64 {
    // Seconds since 2020 keeps it in u32 range for a long time and unique per creation.
    (now() - 1_577_836_800).max(1) & 0xFFFF_FFFF
}

/// Increment and return the user's modseq.
pub async fn bump_modseq(tx: &mut Transaction<'_, Sqlite>, user_id: i64) -> Result<i64> {
    Ok(
        sqlx::query_scalar("UPDATE users SET modseq = modseq + 1 WHERE id = ? RETURNING modseq")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub async fn current_modseq(db: &SqlitePool, user_id: i64) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT modseq FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(db)
        .await?)
}

// ---------- mailboxes ----------

pub async fn mailboxes(db: &SqlitePool, user_id: i64) -> Result<Vec<Mailbox>> {
    let rows = sqlx::query(
        "SELECT m.id, m.name, m.role, m.uid_validity, m.uid_next,
                (SELECT COUNT(*) FROM messages WHERE mailbox_id = m.id) AS total,
                (SELECT COUNT(*) FROM messages WHERE mailbox_id = m.id AND flags NOT LIKE '%\\Seen%') AS unread
         FROM mailboxes m WHERE m.user_id = ? ORDER BY m.role IS NULL, m.id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Mailbox {
            id: r.get("id"),
            name: r.get("name"),
            role: r.get("role"),
            uid_validity: r.get::<i64, _>("uid_validity") as u32,
            uid_next: r.get::<i64, _>("uid_next") as u32,
            total: r.get::<i64, _>("total") as u32,
            unread: r.get::<i64, _>("unread") as u32,
        })
        .collect())
}

pub async fn mailbox_owned(
    db: &SqlitePool,
    user_id: i64,
    mailbox_id: i64,
) -> Result<(i64, Option<String>)> {
    sqlx::query_as::<_, (i64, Option<String>)>(
        "SELECT id, role FROM mailboxes WHERE id = ? AND user_id = ?",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or(Error::NotFound)
}

pub async fn mailbox_by_role(db: &SqlitePool, user_id: i64, r: &str) -> Result<i64> {
    sqlx::query_scalar("SELECT id FROM mailboxes WHERE user_id = ? AND role = ?")
        .bind(user_id)
        .bind(r)
        .fetch_optional(db)
        .await?
        .ok_or(Error::NotFound)
}

fn validate_mailbox_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 200
        || name.chars().any(|c| c.is_control())
        || name.eq_ignore_ascii_case("inbox")
    {
        return Err(Error::BadRequest("invalid mailbox name".into()));
    }
    Ok(name.to_string())
}

async fn record_mailbox_change(tx: &mut Transaction<'_, Sqlite>, user_id: i64) -> Result<i64> {
    let m = bump_modseq(tx, user_id).await?;
    sqlx::query("INSERT INTO mailbox_changes (user_id, modseq) VALUES (?, ?)")
        .bind(user_id)
        .bind(m)
        .execute(&mut **tx)
        .await?;
    Ok(m)
}

pub async fn create_mailbox(st: &AppState, user_id: i64, name: &str) -> Result<i64> {
    let name = validate_mailbox_name(name)?;
    let mut tx = st.db.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO mailboxes (user_id, name, uid_validity) VALUES (?, ?, ?) RETURNING id",
    )
    .bind(user_id)
    .bind(&name)
    .bind(new_uid_validity())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            Error::Conflict("mailbox exists".into())
        }
        e => e.into(),
    })?;
    let m = record_mailbox_change(&mut tx, user_id).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(id)
}

pub async fn rename_mailbox(st: &AppState, user_id: i64, id: i64, name: &str) -> Result<()> {
    let name = validate_mailbox_name(name)?;
    let (_, r) = mailbox_owned(&st.db, user_id, id).await?;
    if r.as_deref() == Some(role::INBOX) {
        return Err(Error::BadRequest("cannot rename INBOX".into()));
    }
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE mailboxes SET name = ? WHERE id = ?")
        .bind(&name)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                Error::Conflict("mailbox exists".into())
            }
            e => e.into(),
        })?;
    let m = record_mailbox_change(&mut tx, user_id).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(())
}

pub async fn delete_mailbox(st: &AppState, user_id: i64, id: i64) -> Result<()> {
    let (_, r) = mailbox_owned(&st.db, user_id, id).await?;
    if r.is_some() {
        return Err(Error::BadRequest("cannot delete a system mailbox".into()));
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM messages WHERE mailbox_id = ?")
        .bind(id)
        .fetch_all(&st.db)
        .await?;
    for mid in ids {
        delete_message(st, user_id, mid).await?;
    }
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM mailboxes WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let m = record_mailbox_change(&mut tx, user_id).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(())
}

// ---------- messages ----------

#[derive(sqlx::FromRow)]
struct MsgRow {
    id: i64,
    mailbox_id: i64,
    uid: i64,
    flags: String,
    size: i64,
    received_at: i64,
    summary: Vec<u8>,
    modseq: i64,
}

impl From<MsgRow> for MessageMeta {
    fn from(r: MsgRow) -> Self {
        MessageMeta {
            id: r.id,
            mailbox_id: r.mailbox_id,
            uid: r.uid as u32,
            flags: serde_json::from_str(&r.flags).unwrap_or_default(),
            size: r.size as u64,
            received_at: r.received_at,
            summary: B64(r.summary),
            modseq: r.modseq,
        }
    }
}

const MSG_COLS: &str = "id, mailbox_id, uid, flags, size, received_at, summary, modseq";

pub async fn message(db: &SqlitePool, user_id: i64, id: i64) -> Result<MessageMeta> {
    sqlx::query_as::<_, MsgRow>(AssertSqlSafe(format!(
        "SELECT {MSG_COLS} FROM messages WHERE id = ? AND user_id = ?"
    )))
    .bind(id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .map(Into::into)
    .ok_or(Error::NotFound)
}

pub async fn message_blob_hash(db: &SqlitePool, user_id: i64, id: i64) -> Result<String> {
    sqlx::query_scalar("SELECT blob_hash FROM messages WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .fetch_optional(db)
        .await?
        .ok_or(Error::NotFound)
}

pub async fn list_messages(
    db: &SqlitePool,
    user_id: i64,
    mailbox_id: i64,
    before_uid: Option<u32>,
    limit: u32,
) -> Result<Vec<MessageMeta>> {
    mailbox_owned(db, user_id, mailbox_id).await?;
    let rows = sqlx::query_as::<_, MsgRow>(AssertSqlSafe(format!(
        "SELECT {MSG_COLS} FROM messages WHERE mailbox_id = ? AND uid < ? ORDER BY uid DESC LIMIT ?"
    )))
    .bind(mailbox_id)
    .bind(before_uid.map(i64::from).unwrap_or(i64::MAX))
    .bind(limit.clamp(1, 1000) as i64)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

pub fn normalize_flags(flags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in flags {
        let f = f.trim();
        if f.is_empty()
            || f.len() > 100
            || f.chars()
                .any(|c| c.is_whitespace() || c.is_control() || "(){]%*\"".contains(c))
        {
            continue;
        }
        // Canonical case for system flags.
        let canon = match f.to_ascii_lowercase().as_str() {
            "\\seen" => "\\Seen".to_string(),
            "\\answered" => "\\Answered".to_string(),
            "\\flagged" => "\\Flagged".to_string(),
            "\\deleted" => "\\Deleted".to_string(),
            "\\draft" => "\\Draft".to_string(),
            _ if f.starts_with('\\') => continue, // unknown system flag / \Recent
            _ => f.to_string(),
        };
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&canon)) {
            out.push(canon);
        }
    }
    out
}

/// Store a new, already-encrypted message.
pub async fn insert_message(
    st: &AppState,
    user_id: i64,
    mailbox_id: i64,
    flags: &[String],
    received_at: i64,
    body: &[u8],
    summary: &[u8],
) -> Result<MessageMeta> {
    let hash = st.blobs.put(body).await?;
    let flags = serde_json::to_string(&normalize_flags(flags)).unwrap();
    let mut tx = st.db.begin().await?;
    let m = bump_modseq(&mut tx, user_id).await?;
    let uid: i64 = sqlx::query_scalar("UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ? AND user_id = ? RETURNING uid_next - 1")
        .bind(mailbox_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
    let row = sqlx::query_as::<_, MsgRow>(AssertSqlSafe(format!(
        "INSERT INTO messages (user_id, mailbox_id, uid, flags, size, received_at, blob_hash, summary, modseq)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {MSG_COLS}"
    )))
    .bind(user_id)
    .bind(mailbox_id)
    .bind(uid)
    .bind(&flags)
    .bind(body.len() as i64)
    .bind(received_at)
    .bind(&hash)
    .bind(summary)
    .bind(m)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(row.into())
}

pub async fn update_flags(
    st: &AppState,
    user_id: i64,
    id: i64,
    set: Option<&[String]>,
    add: &[String],
    remove: &[String],
) -> Result<MessageMeta> {
    let cur = message(&st.db, user_id, id).await?;
    let mut flags = match set {
        Some(s) => normalize_flags(s),
        None => cur.flags.clone(),
    };
    for f in normalize_flags(add) {
        if !flags.iter().any(|x| x.eq_ignore_ascii_case(&f)) {
            flags.push(f);
        }
    }
    let rm = normalize_flags(remove);
    flags.retain(|f| !rm.iter().any(|r| r.eq_ignore_ascii_case(f)));
    if flags == cur.flags {
        return Ok(cur);
    }
    let mut tx = st.db.begin().await?;
    let m = bump_modseq(&mut tx, user_id).await?;
    sqlx::query("UPDATE messages SET flags = ?, modseq = ? WHERE id = ?")
        .bind(serde_json::to_string(&flags).unwrap())
        .bind(m)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    message(&st.db, user_id, id).await
}

async fn tombstone(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    msg: &MessageMeta,
    modseq: i64,
) -> Result<()> {
    sqlx::query("INSERT INTO tombstones (user_id, message_id, mailbox_id, uid, modseq, deleted_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(msg.id)
        .bind(msg.mailbox_id)
        .bind(msg.uid as i64)
        .bind(modseq)
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Move a message: it gets a new id and UID in the target mailbox (IMAP semantics).
pub async fn move_message(
    st: &AppState,
    user_id: i64,
    id: i64,
    target: i64,
) -> Result<MessageMeta> {
    let cur = message(&st.db, user_id, id).await?;
    mailbox_owned(&st.db, user_id, target).await?;
    if cur.mailbox_id == target {
        return Ok(cur);
    }
    let mut tx = st.db.begin().await?;
    let m = bump_modseq(&mut tx, user_id).await?;
    let uid: i64 = sqlx::query_scalar(
        "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ? RETURNING uid_next - 1",
    )
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    let new_id: i64 = sqlx::query_scalar(
        "INSERT INTO messages (user_id, mailbox_id, uid, flags, size, received_at, blob_hash, summary, modseq)
         SELECT user_id, ?, ?, flags, size, received_at, blob_hash, summary, ? FROM messages WHERE id = ? RETURNING id",
    )
    .bind(target)
    .bind(uid)
    .bind(m)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM messages WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tombstone(&mut tx, user_id, &cur, m).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    message(&st.db, user_id, new_id).await
}

pub async fn copy_message(
    st: &AppState,
    user_id: i64,
    id: i64,
    target: i64,
) -> Result<MessageMeta> {
    message(&st.db, user_id, id).await?;
    mailbox_owned(&st.db, user_id, target).await?;
    let mut tx = st.db.begin().await?;
    let m = bump_modseq(&mut tx, user_id).await?;
    let uid: i64 = sqlx::query_scalar(
        "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ? RETURNING uid_next - 1",
    )
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    let new_id: i64 = sqlx::query_scalar(
        "INSERT INTO messages (user_id, mailbox_id, uid, flags, size, received_at, blob_hash, summary, modseq)
         SELECT user_id, ?, ?, flags, size, received_at, blob_hash, summary, ? FROM messages WHERE id = ? RETURNING id",
    )
    .bind(target)
    .bind(uid)
    .bind(m)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    message(&st.db, user_id, new_id).await
}

pub async fn delete_message(st: &AppState, user_id: i64, id: i64) -> Result<()> {
    let cur = message(&st.db, user_id, id).await?;
    let hash = message_blob_hash(&st.db, user_id, id).await?;
    let mut tx = st.db.begin().await?;
    let m = bump_modseq(&mut tx, user_id).await?;
    sqlx::query("DELETE FROM messages WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tombstone(&mut tx, user_id, &cur, m).await?;
    tx.commit().await?;
    gc_blob(st, &hash).await?;
    st.events.notify(user_id, m);
    Ok(())
}

async fn gc_blob(st: &AppState, hash: &str) -> Result<()> {
    let refs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE blob_hash = ?")
        .bind(hash)
        .fetch_one(&st.db)
        .await?;
    if refs == 0 {
        st.blobs.delete(hash).await;
    }
    Ok(())
}

pub async fn changes_since(
    db: &SqlitePool,
    user_id: i64,
    since: i64,
) -> Result<onyx_proto::Changes> {
    let (modseq, floor): (i64, i64) =
        sqlx::query_as("SELECT modseq, tombstone_floor FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(db)
            .await?;
    if since < floor || since > modseq {
        return Ok(onyx_proto::Changes {
            modseq,
            updated: vec![],
            deleted: vec![],
            mailboxes_changed: true,
            reset: true,
        });
    }
    let updated = sqlx::query_as::<_, MsgRow>(AssertSqlSafe(format!("SELECT {MSG_COLS} FROM messages WHERE user_id = ? AND modseq > ? ORDER BY modseq LIMIT 5000")))
        .bind(user_id)
        .bind(since)
        .fetch_all(db)
        .await?;
    if updated.len() == 5000 {
        return Ok(onyx_proto::Changes {
            modseq,
            updated: vec![],
            deleted: vec![],
            mailboxes_changed: true,
            reset: true,
        });
    }
    let deleted = sqlx::query_as::<_, (i64, i64, i64)>("SELECT message_id, mailbox_id, uid FROM tombstones WHERE user_id = ? AND modseq > ? ORDER BY modseq")
        .bind(user_id)
        .bind(since)
        .fetch_all(db)
        .await?
        .into_iter()
        .map(|(id, mailbox_id, uid)| onyx_proto::DeletedMessage { id, mailbox_id, uid: uid as u32 })
        .collect();
    let mb: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mailbox_changes WHERE user_id = ? AND modseq > ?")
            .bind(user_id)
            .bind(since)
            .fetch_one(db)
            .await?;
    Ok(onyx_proto::Changes {
        modseq,
        updated: updated.into_iter().map(Into::into).collect(),
        deleted,
        mailboxes_changed: mb > 0,
        reset: false,
    })
}

/// Drop tombstones older than `days`, raising each user's floor.
pub async fn prune_tombstones(db: &SqlitePool, days: i64) -> Result<()> {
    let cutoff = now() - days * 86400;
    let mut tx = db.begin().await?;
    sqlx::query(
        "UPDATE users SET tombstone_floor = MAX(tombstone_floor,
            COALESCE((SELECT MAX(modseq) FROM tombstones t WHERE t.user_id = users.id AND t.deleted_at < ?), 0))",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM tombstones WHERE deleted_at < ?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM mailbox_changes WHERE modseq <= (SELECT tombstone_floor FROM users WHERE users.id = mailbox_changes.user_id)",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
