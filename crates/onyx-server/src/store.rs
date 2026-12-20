//! Data access: users, mailboxes, messages. All message content handled
//! here is already encrypted.

use onyx_proto::{B64, Mailbox, MessageMeta, role};
use sqlx::{AssertSqlSafe, Row, SqliteConnection, SqlitePool};

use crate::error::{Error, Result};
use crate::replication as repl;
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
    /// Own storage quota: None follows the server default, 0 is unlimited.
    pub quota_bytes: Option<i64>,
}

impl User {
    /// True once the user completed signup (has keys).
    pub fn is_active(&self) -> bool {
        !self.disabled && self.public_key.is_some() && self.auth_hash.is_some()
    }

    /// The storage quota that applies, in bytes; None when unlimited.
    pub fn quota(&self, cfg: &crate::config::Config) -> Option<u64> {
        let q = match self.quota_bytes {
            Some(q) => q.max(0) as u64,
            None => cfg.limits.default_quota,
        };
        (q > 0).then_some(q)
    }

    pub fn prefs(&self) -> onyx_proto::Prefs {
        serde_json::from_str(&self.prefs).unwrap_or_default()
    }
}

const USER_COLS: &str = "id, username, display_name, salt, kdf_m, kdf_t, kdf_p, auth_hash, public_key, fingerprint, locked_key, is_admin, disabled, prefs, totp_secret, totp_last_step, quota_bytes";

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

/// Resolve a primary address, alias or masked address (exactly) to its user.
pub async fn user_by_address(db: &SqlitePool, addr: &str) -> Result<Option<User>> {
    Ok(lookup_exact(db, &crate::util::normalize_address(addr))
        .await?
        .map(|(u, _)| u))
}

/// How a recipient address reached its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Primary,
    Alias,
    Masked,
    CatchAll,
    /// postmaster@ or abuse@ without a mailbox of their own.
    Postmaster,
}

/// A recipient address resolved to a local user.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub user: User,
    /// The address that matched, without its tag (for a catch-all: the
    /// address as sent).
    pub address: String,
    /// The `+tag` part, if the address had one.
    pub tag: Option<String>,
    pub via: Via,
    /// The address as given (normalized).
    pub original: String,
}

async fn lookup_exact(db: &SqlitePool, addr: &str) -> Result<Option<(User, Via)>> {
    if let Some(u) = user_by_name(db, addr).await? {
        return Ok(Some((u, Via::Primary)));
    }
    let alias: Option<i64> = sqlx::query_scalar("SELECT user_id FROM aliases WHERE address = ?")
        .bind(addr)
        .fetch_optional(db)
        .await?;
    if let Some(id) = alias {
        return Ok(user_by_id(db, id).await?.map(|u| (u, Via::Alias)));
    }
    // A masked address, unless it was deleted.
    let masked: Option<i64> = sqlx::query_scalar(
        "SELECT user_id FROM masked_addresses WHERE address = ? AND state != 'deleted'",
    )
    .bind(addr)
    .fetch_optional(db)
    .await?;
    match masked {
        Some(id) => Ok(user_by_id(db, id).await?.map(|u| (u, Via::Masked))),
        None => Ok(None),
    }
}

async fn masked_deleted(db: &SqlitePool, addr: &str) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM masked_addresses WHERE address = ? AND state = 'deleted'",
    )
    .bind(addr)
    .fetch_optional(db)
    .await?
    .is_some())
}

/// Split `local+tag@domain` into (`local@domain`, `tag`). None when the
/// address has no tag (or `separator` is empty).
pub fn split_tag(addr: &str, separator: &str) -> Option<(String, String)> {
    if separator.is_empty() {
        return None;
    }
    let (local, domain) = addr.rsplit_once('@')?;
    let (base, tag) = local.split_once(separator)?;
    if base.is_empty() {
        return None;
    }
    Some((format!("{base}@{domain}"), tag.to_string()))
}

/// Find the user that receives mail for `addr`, in this order: the exact
/// address (a user, alias or masked address); the address without its
/// `+tag`; postmaster@ and abuse@ (the first admin); the domain's
/// catch-all. A deleted masked address (with or without a tag) is never
/// caught by anything. The user may be inactive: callers check.
pub async fn resolve(db: &SqlitePool, separator: &str, addr: &str) -> Result<Option<Resolved>> {
    let addr = crate::util::normalize_address(addr);
    let original = addr.clone();
    let found = |(user, via): (User, Via), address: String, tag: Option<String>| Resolved {
        user,
        address,
        tag,
        via,
        original: original.clone(),
    };
    if let Some(hit) = lookup_exact(db, &addr).await? {
        return Ok(Some(found(hit, addr, None)));
    }
    if masked_deleted(db, &addr).await? {
        return Ok(None);
    }
    let mut base = addr.clone();
    let mut tag = None;
    if let Some((b, t)) = split_tag(&addr, separator) {
        if let Some(hit) = lookup_exact(db, &b).await? {
            return Ok(Some(found(hit, b, Some(t))));
        }
        if masked_deleted(db, &b).await? {
            return Ok(None);
        }
        base = b;
        tag = Some(t);
    }
    let Some((local, domain)) = base.rsplit_once('@') else {
        return Ok(None);
    };
    if local == "postmaster" || local == "abuse" {
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM users WHERE is_admin = 1 AND public_key IS NOT NULL AND disabled = 0 ORDER BY id LIMIT 1",
        )
        .fetch_optional(db)
        .await?;
        if let Some(u) = match id {
            Some(id) => user_by_id(db, id).await?,
            None => None,
        } {
            return Ok(Some(found((u, Via::Postmaster), base, tag)));
        }
    }
    let catch: Option<i64> = sqlx::query_scalar("SELECT user_id FROM catchall WHERE domain = ?")
        .bind(domain)
        .fetch_optional(db)
        .await?;
    match catch {
        Some(id) => Ok(user_by_id(db, id)
            .await?
            .map(|u| found((u, Via::CatchAll), addr, None))),
        None => Ok(None),
    }
}

/// Bytes of (encrypted) mail the user stores.
/// Bytes stored for a user: their messages and their password-protected
/// messages for outside recipients.
pub async fn usage(db: &SqlitePool, user_id: i64) -> Result<u64> {
    let n: i64 = sqlx::query_scalar(
        "SELECT (SELECT COALESCE(SUM(size), 0) FROM messages WHERE user_id = ?)
              + (SELECT COALESCE(SUM(size), 0) FROM external_messages WHERE user_id = ?)",
    )
    .bind(user_id)
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(n.max(0) as u64)
}

/// Refuse to store `extra` more bytes for `user` when that would exceed
/// their quota. `whose` names the mailbox in the error ("your", or the
/// recipient's address).
pub async fn check_quota(
    st: &AppState,
    user: &User,
    extra: u64,
    whose: Option<&str>,
) -> Result<()> {
    let Some(quota) = user.quota(&st.cfg) else {
        return Ok(());
    };
    if usage(&st.db, user.id).await? + extra > quota {
        return Err(Error::QuotaExceeded(match whose {
            None => "your mailbox is full: delete some mail (and empty the Trash) first".into(),
            Some(a) => format!("the mailbox of {a} is full"),
        }));
    }
    Ok(())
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
    let id = create_user_tx(&mut tx, &repl::new_guid(), username, is_admin, now()).await?;
    repl::log_user(&mut tx, id).await?;
    tx.commit().await?;
    Ok(id)
}

/// Insert a user row and its system mailboxes.
pub(crate) async fn create_user_tx(
    conn: &mut SqliteConnection,
    guid: &str,
    username: &str,
    is_admin: bool,
    created_at: i64,
) -> Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (guid, username, is_admin, created_at) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(guid)
    .bind(username.trim().to_lowercase())
    .bind(is_admin)
    .bind(created_at)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            Error::Conflict("user already exists".into())
        }
        e => e.into(),
    })?;
    for r in role::ALL {
        sqlx::query(
            "INSERT INTO mailboxes (guid, user_id, name, role, uid_validity) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(repl::role_mailbox_guid(guid, r))
        .bind(id)
        .bind(role::display_name(r))
        .bind(r)
        .bind(new_uid_validity())
        .execute(&mut *conn)
        .await?;
    }
    Ok(id)
}

pub(crate) async fn user_guid(conn: &mut SqliteConnection, user_id: i64) -> Result<String> {
    sqlx::query_scalar("SELECT guid FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(conn)
        .await?
        .ok_or(Error::NotFound)
}

pub(crate) async fn mailbox_guid(conn: &mut SqliteConnection, mailbox_id: i64) -> Result<String> {
    sqlx::query_scalar("SELECT guid FROM mailboxes WHERE id = ?")
        .bind(mailbox_id)
        .fetch_optional(conn)
        .await?
        .ok_or(Error::NotFound)
}

fn new_uid_validity() -> i64 {
    // Seconds since 2020 keeps it in u32 range for a long time and unique per creation.
    (now() - 1_577_836_800).max(1) & 0xFFFF_FFFF
}

/// Increment and return the user's modseq.
pub async fn bump_modseq(conn: &mut SqliteConnection, user_id: i64) -> Result<i64> {
    Ok(
        sqlx::query_scalar("UPDATE users SET modseq = modseq + 1 WHERE id = ? RETURNING modseq")
            .bind(user_id)
            .fetch_one(conn)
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

pub(crate) async fn record_mailbox_change(
    conn: &mut SqliteConnection,
    user_id: i64,
) -> Result<i64> {
    let m = bump_modseq(conn, user_id).await?;
    sqlx::query("INSERT INTO mailbox_changes (user_id, modseq) VALUES (?, ?)")
        .bind(user_id)
        .bind(m)
        .execute(&mut *conn)
        .await?;
    Ok(m)
}

pub async fn create_mailbox(st: &AppState, user_id: i64, name: &str) -> Result<i64> {
    let name = validate_mailbox_name(name)?;
    let guid = repl::new_guid();
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    let id = insert_mailbox_tx(&mut tx, user_id, &guid, &name, hlc).await?;
    let m = record_mailbox_change(&mut tx, user_id).await?;
    let user = user_guid(&mut tx, user_id).await?;
    repl::log(
        &mut tx,
        &repl::Op::MailboxCreate {
            guid,
            user,
            name,
            hlc,
        },
    )
    .await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(id)
}

pub(crate) async fn insert_mailbox_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    guid: &str,
    name: &str,
    hlc: i64,
) -> Result<i64> {
    sqlx::query_scalar(
        "INSERT INTO mailboxes (guid, user_id, name, uid_validity, name_hlc) VALUES (?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(guid)
    .bind(user_id)
    .bind(name)
    .bind(new_uid_validity())
    .bind(hlc)
    .fetch_one(conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            Error::Conflict("mailbox exists".into())
        }
        e => e.into(),
    })
}

pub async fn rename_mailbox(st: &AppState, user_id: i64, id: i64, name: &str) -> Result<()> {
    let name = validate_mailbox_name(name)?;
    let (_, r) = mailbox_owned(&st.db, user_id, id).await?;
    if r.as_deref() == Some(role::INBOX) {
        return Err(Error::BadRequest("cannot rename INBOX".into()));
    }
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE mailboxes SET name = ?, name_hlc = ? WHERE id = ?")
        .bind(&name)
        .bind(hlc)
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
    let guid = mailbox_guid(&mut tx, id).await?;
    repl::log(&mut tx, &repl::Op::MailboxRename { guid, name, hlc }).await?;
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
    let guid = mailbox_guid(&mut tx, id).await?;
    let (m, hashes) = delete_mailbox_tx(&mut tx, user_id, id).await?;
    repl::mark_deleted(&mut tx, &guid).await?;
    repl::log(
        &mut tx,
        &repl::Op::MailboxDelete {
            guid,
            hlc: repl::hlc_now(),
        },
    )
    .await?;
    tx.commit().await?;
    for h in hashes {
        gc_blob(st, &h).await?;
    }
    st.events.notify(user_id, m);
    Ok(())
}

/// Delete a mailbox and whatever messages are still in it. Returns the new
/// modseq and the blob hashes to garbage-collect after commit.
pub(crate) async fn delete_mailbox_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
) -> Result<(i64, Vec<String>)> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM messages WHERE mailbox_id = ?")
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
    let mut hashes = vec![];
    for mid in ids {
        let (_, h) = delete_message_tx(conn, user_id, mid).await?;
        hashes.push(h);
    }
    sqlx::query("DELETE FROM mailboxes WHERE id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let m = record_mailbox_change(conn, user_id).await?;
    Ok((m, hashes))
}

// ---------- messages ----------

#[derive(sqlx::FromRow)]
pub(crate) struct MsgRow {
    pub id: i64,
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
    let flags = normalize_flags(flags);
    let guid = repl::new_guid();
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    let (row, m) = insert_message_tx(
        &mut tx,
        &NewMessage {
            user_id,
            mailbox_id,
            guid: &guid,
            flags: &flags,
            size: body.len() as i64,
            received_at,
            blob_hash: &hash,
            summary,
            flags_hlc: hlc,
            place_hlc: hlc,
        },
    )
    .await?;
    let op = repl::Op::MsgInsert(Box::new(repl::MsgInsert {
        guid,
        user: user_guid(&mut tx, user_id).await?,
        mailbox: mailbox_guid(&mut tx, mailbox_id).await?,
        flags,
        size: body.len() as i64,
        received_at,
        blob: hash,
        summary: B64(summary.to_vec()),
        hlc,
        flags_hlc: None,
        place_hlc: None,
    }));
    repl::log(&mut tx, &op).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(row.into())
}

pub(crate) struct NewMessage<'a> {
    pub user_id: i64,
    pub mailbox_id: i64,
    pub guid: &'a str,
    pub flags: &'a [String],
    pub size: i64,
    pub received_at: i64,
    pub blob_hash: &'a str,
    pub summary: &'a [u8],
    pub flags_hlc: i64,
    pub place_hlc: i64,
}

/// Insert a message row with the next UID of its mailbox. Returns the row
/// and the new modseq.
pub(crate) async fn insert_message_tx(
    conn: &mut SqliteConnection,
    n: &NewMessage<'_>,
) -> Result<(MsgRow, i64)> {
    let m = bump_modseq(conn, n.user_id).await?;
    let uid: i64 = sqlx::query_scalar("UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ? AND user_id = ? RETURNING uid_next - 1")
        .bind(n.mailbox_id)
        .bind(n.user_id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(Error::NotFound)?;
    let row = sqlx::query_as::<_, MsgRow>(AssertSqlSafe(format!(
        "INSERT INTO messages (guid, user_id, mailbox_id, uid, flags, size, received_at, blob_hash, summary, modseq, flags_hlc, place_hlc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {MSG_COLS}"
    )))
    .bind(n.guid)
    .bind(n.user_id)
    .bind(n.mailbox_id)
    .bind(uid)
    .bind(serde_json::to_string(n.flags).unwrap())
    .bind(n.size)
    .bind(n.received_at)
    .bind(n.blob_hash)
    .bind(n.summary)
    .bind(m)
    .bind(n.flags_hlc)
    .bind(n.place_hlc)
    .fetch_one(&mut *conn)
    .await?;
    Ok((row, m))
}

fn merge_flags(
    cur: &[String],
    set: Option<&[String]>,
    add: &[String],
    remove: &[String],
) -> Vec<String> {
    let mut flags = match set {
        Some(s) => normalize_flags(s),
        None => cur.to_vec(),
    };
    for f in normalize_flags(add) {
        if !flags.iter().any(|x| x.eq_ignore_ascii_case(&f)) {
            flags.push(f);
        }
    }
    let rm = normalize_flags(remove);
    flags.retain(|f| !rm.iter().any(|r| r.eq_ignore_ascii_case(f)));
    flags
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
    let flags = merge_flags(&cur.flags, set, add, remove);
    if flags == cur.flags {
        return Ok(cur);
    }
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    let m = set_flags_tx(&mut tx, user_id, id, &flags, hlc).await?;
    let guid = message_guid(&mut tx, id).await?;
    repl::log(&mut tx, &repl::Op::MsgFlags { guid, flags, hlc }).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    message(&st.db, user_id, id).await
}

pub(crate) async fn set_flags_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
    flags: &[String],
    hlc: i64,
) -> Result<i64> {
    let m = bump_modseq(conn, user_id).await?;
    sqlx::query("UPDATE messages SET flags = ?, modseq = ?, flags_hlc = ? WHERE id = ?")
        .bind(serde_json::to_string(flags).unwrap())
        .bind(m)
        .bind(hlc)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(m)
}

pub(crate) async fn message_guid(conn: &mut SqliteConnection, id: i64) -> Result<String> {
    sqlx::query_scalar("SELECT guid FROM messages WHERE id = ?")
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or(Error::NotFound)
}

async fn tombstone(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
    mailbox_id: i64,
    uid: i64,
    modseq: i64,
) -> Result<()> {
    sqlx::query("INSERT INTO tombstones (user_id, message_id, mailbox_id, uid, modseq, deleted_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(id)
        .bind(mailbox_id)
        .bind(uid)
        .bind(modseq)
        .bind(now())
        .execute(conn)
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
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    let (new_id, m) = move_message_tx(&mut tx, user_id, id, target, hlc).await?;
    let guid = message_guid(&mut tx, new_id).await?;
    let mailbox = mailbox_guid(&mut tx, target).await?;
    repl::log(&mut tx, &repl::Op::MsgMove { guid, mailbox, hlc }).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    message(&st.db, user_id, new_id).await
}

/// Move within a transaction; the message keeps its guid. Returns the new
/// local id and modseq.
pub(crate) async fn move_message_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
    target: i64,
    hlc: i64,
) -> Result<(i64, i64)> {
    #[derive(sqlx::FromRow)]
    struct Full {
        guid: String,
        mailbox_id: i64,
        uid: i64,
        flags: String,
        size: i64,
        received_at: i64,
        blob_hash: String,
        summary: Vec<u8>,
        flags_hlc: i64,
    }
    let f: Full = sqlx::query_as(
        "SELECT guid, mailbox_id, uid, flags, size, received_at, blob_hash, summary, flags_hlc FROM messages WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(Error::NotFound)?;
    sqlx::query("DELETE FROM messages WHERE id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let flags: Vec<String> = serde_json::from_str(&f.flags).unwrap_or_default();
    let (row, m) = insert_message_tx(
        conn,
        &NewMessage {
            user_id,
            mailbox_id: target,
            guid: &f.guid,
            flags: &flags,
            size: f.size,
            received_at: f.received_at,
            blob_hash: &f.blob_hash,
            summary: &f.summary,
            flags_hlc: f.flags_hlc,
            place_hlc: hlc,
        },
    )
    .await?;
    tombstone(conn, user_id, id, f.mailbox_id, f.uid, m).await?;
    Ok((row.id, m))
}

pub async fn copy_message(
    st: &AppState,
    user_id: i64,
    id: i64,
    target: i64,
) -> Result<MessageMeta> {
    let cur = message(&st.db, user_id, id).await?;
    mailbox_owned(&st.db, user_id, target).await?;
    let hash = message_blob_hash(&st.db, user_id, id).await?;
    let guid = repl::new_guid();
    let hlc = repl::hlc_now();
    let mut tx = st.db.begin().await?;
    let (row, m) = insert_message_tx(
        &mut tx,
        &NewMessage {
            user_id,
            mailbox_id: target,
            guid: &guid,
            flags: &cur.flags,
            size: cur.size as i64,
            received_at: cur.received_at,
            blob_hash: &hash,
            summary: &cur.summary.0,
            flags_hlc: hlc,
            place_hlc: hlc,
        },
    )
    .await?;
    let op = repl::Op::MsgInsert(Box::new(repl::MsgInsert {
        guid,
        user: user_guid(&mut tx, user_id).await?,
        mailbox: mailbox_guid(&mut tx, target).await?,
        flags: cur.flags.clone(),
        size: cur.size as i64,
        received_at: cur.received_at,
        blob: hash,
        summary: cur.summary.clone(),
        hlc,
        flags_hlc: None,
        place_hlc: None,
    }));
    repl::log(&mut tx, &op).await?;
    tx.commit().await?;
    st.events.notify(user_id, m);
    Ok(row.into())
}

pub async fn delete_message(st: &AppState, user_id: i64, id: i64) -> Result<()> {
    message(&st.db, user_id, id).await?;
    let mut tx = st.db.begin().await?;
    let guid = message_guid(&mut tx, id).await?;
    let (m, hash) = delete_message_tx(&mut tx, user_id, id).await?;
    repl::mark_deleted(&mut tx, &guid).await?;
    repl::log(
        &mut tx,
        &repl::Op::MsgDelete {
            guid,
            hlc: repl::hlc_now(),
        },
    )
    .await?;
    tx.commit().await?;
    gc_blob(st, &hash).await?;
    st.events.notify(user_id, m);
    Ok(())
}

/// Delete a message row (with a tombstone for clients). Returns the new
/// modseq and the blob hash to garbage-collect after commit.
pub(crate) async fn delete_message_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
) -> Result<(i64, String)> {
    let (mailbox_id, uid, hash): (i64, i64, String) = sqlx::query_as(
        "SELECT mailbox_id, uid, blob_hash FROM messages WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(Error::NotFound)?;
    let m = bump_modseq(conn, user_id).await?;
    sqlx::query("DELETE FROM messages WHERE id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    tombstone(conn, user_id, id, mailbox_id, uid, m).await?;
    Ok((m, hash))
}

/// Whether a blob is still in use; bind the hash twice.
pub(crate) const BLOB_REFERENCED: &str = "SELECT 1 FROM messages WHERE blob_hash = ?
     UNION ALL SELECT 1 FROM external_messages WHERE blob_hash = ? LIMIT 1";

pub(crate) async fn gc_blob(st: &AppState, hash: &str) -> Result<()> {
    let used: Option<i64> = sqlx::query_scalar(BLOB_REFERENCED)
        .bind(hash)
        .bind(hash)
        .fetch_optional(&st.db)
        .await?;
    if used.is_none() {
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
