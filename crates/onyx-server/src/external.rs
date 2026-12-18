//! Password-protected mail for people outside OnyxMail.
//!
//! The sender's browser encrypts the message with a password and uploads
//! it here; the recipients get an ordinary email with a link to
//! `#/secure/<token>`, where their browser fetches the ciphertext and
//! decrypts it with the password, which they were told some other way. The
//! server stores the ciphertext, the hash of the link token, the sender
//! address, an optional hint and the expiry. It never sees the password or
//! the content. Rows replicate (so the link works on either node) and are
//! deleted when they expire or the sender revokes them.

use onyx_proto::*;
use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::{Error, Result};
use crate::replication as repl;
use crate::state::AppState;
use crate::store::{self, User};
use crate::util::{normalize_address, now, sha256_hex};

/// Live password-protected messages per account.
pub const MAX_PER_USER: i64 = 500;

/// Replicated form of a row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExternalPut {
    pub guid: String,
    /// Owner's guid.
    pub user: String,
    pub token_hash: String,
    pub blob: String,
    pub size: i64,
    pub sender: String,
    pub hint: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub hlc: i64,
}

fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

fn clean_hint(hint: Option<&str>) -> Result<Option<String>> {
    let Some(h) = hint.map(str::trim).filter(|h| !h.is_empty()) else {
        return Ok(None);
    };
    if h.chars().count() > 200 || h.chars().any(char::is_control) {
        return Err(Error::BadRequest(
            "the hint must be one line of at most 200 characters".into(),
        ));
    }
    Ok(Some(h.to_string()))
}

/// Store an uploaded message; returns the link.
pub async fn create(st: &AppState, user: &User, req: &ExternalUpload) -> Result<ExternalCreated> {
    let from = normalize_address(&req.from);
    let mut addrs = store::addresses(&st.db, user).await?;
    addrs.extend(crate::masked::sendable(&st.db, user.id).await?);
    if !addrs.contains(&from) {
        return Err(Error::Forbidden("you cannot send from this address".into()));
    }
    let t = now();
    // A scheduled message may be uploaded ahead of its send time.
    let latest = t + (EXTERNAL_MAX_DAYS + st.cfg.limits.max_schedule_days as i64) * 86400;
    if req.expires_at <= t + 60 || req.expires_at > latest {
        return Err(Error::BadRequest(format!(
            "a link can be valid for at most {EXTERNAL_MAX_DAYS} days"
        )));
    }
    let data = &req.ciphertext.0;
    if data.is_empty() || !onyx_crypto::message::is_pgp_message(data) {
        return Err(Error::BadRequest("not an OpenPGP message".into()));
    }
    if data.len() > st.cfg.limits.max_message_size {
        return Err(Error::TooLarge);
    }
    let hint = clean_hint(req.hint.as_deref())?;
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM external_messages WHERE user_id = ? AND expires_at > ?",
    )
    .bind(user.id)
    .bind(t)
    .fetch_one(&st.db)
    .await?;
    if live >= MAX_PER_USER {
        return Err(Error::Conflict(format!(
            "at most {MAX_PER_USER} password-protected messages at a time: revoke some first"
        )));
    }
    store::check_quota(st, user, data.len() as u64, None).await?;

    let blob = st.blobs.put(data).await?;
    let token = crate::util::new_token();
    let guid = repl::new_guid();
    let mut tx = st.db.begin().await?;
    let id = sqlx::query(
        "INSERT INTO external_messages
         (guid, user_id, token_hash, blob_hash, size, sender, hint, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&guid)
    .bind(user.id)
    .bind(token_hash(&token))
    .bind(&blob)
    .bind(data.len() as i64)
    .bind(&from)
    .bind(&hint)
    .bind(req.expires_at)
    .bind(t)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    log_put(&mut tx, &guid).await?;
    tx.commit().await?;
    tracing::info!(
        user = user.username,
        id,
        "password-protected message stored"
    );
    Ok(ExternalCreated {
        id,
        url: format!("https://{}/#/secure/{token}", st.cfg.hostname),
        token,
        expires_at: req.expires_at,
    })
}

pub async fn list(db: &SqlitePool, user_id: i64) -> Result<Vec<ExternalInfo>> {
    type Row = (i64, i64, i64, i64, Option<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, created_at, expires_at, size, hint, opened_at FROM external_messages
         WHERE user_id = ? AND expires_at > ? ORDER BY id DESC",
    )
    .bind(user_id)
    .bind(now())
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, created_at, expires_at, size, hint, opened_at)| ExternalInfo {
                id,
                created_at,
                expires_at,
                size,
                hint,
                opened_at,
            },
        )
        .collect())
}

/// Delete one of the user's messages: the link stops working at once.
pub async fn revoke(st: &AppState, user_id: i64, id: i64) -> Result<()> {
    let mut tx = st.db.begin().await?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT guid, blob_hash FROM external_messages WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((guid, blob)) = row else {
        return Err(Error::NotFound);
    };
    sqlx::query("DELETE FROM external_messages WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    repl::mark_deleted(&mut tx, &guid).await?;
    repl::log(
        &mut tx,
        &repl::Op::ExternalDelete {
            guid,
            hlc: repl::hlc_now(),
        },
    )
    .await?;
    tx.commit().await?;
    store::gc_blob(st, &blob).await?;
    Ok(())
}

/// What the recipient's page needs, for a live token.
pub async fn open(st: &AppState, token: &str) -> Result<ExternalOpen> {
    let row: Option<(i64, String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, blob_hash, sender, hint, expires_at FROM external_messages
         WHERE token_hash = ? AND expires_at > ?",
    )
    .bind(token_hash(token))
    .bind(now())
    .fetch_optional(&st.db)
    .await?;
    let Some((id, blob, sender, hint, expires_at)) = row else {
        return Err(Error::NotFound);
    };
    let ciphertext = st.blobs.get(&blob).await.map_err(|_| Error::NotFound)?;
    sqlx::query("UPDATE external_messages SET opened_at = ? WHERE id = ? AND opened_at IS NULL")
        .bind(now())
        .bind(id)
        .execute(&st.db)
        .await?;
    Ok(ExternalOpen {
        ciphertext: B64(ciphertext),
        hint,
        sender,
        expires_at,
    })
}

/// Delete expired messages. Each node does this itself (the expiry is the
/// same on both), so nothing is logged.
pub async fn sweep(st: &AppState) -> Result<usize> {
    let blobs: Vec<String> =
        sqlx::query_scalar("SELECT blob_hash FROM external_messages WHERE expires_at <= ?")
            .bind(now())
            .fetch_all(&st.db)
            .await?;
    if blobs.is_empty() {
        return Ok(0);
    }
    sqlx::query("DELETE FROM external_messages WHERE expires_at <= ?")
        .bind(now())
        .execute(&st.db)
        .await?;
    for b in &blobs {
        store::gc_blob(st, b).await?;
    }
    Ok(blobs.len())
}

// ---------- replication ----------

pub async fn row(conn: &mut SqliteConnection, guid: &str) -> Result<Option<ExternalPut>> {
    type Row = (
        String,
        String,
        String,
        i64,
        String,
        Option<String>,
        i64,
        i64,
    );
    let r: Option<Row> = sqlx::query_as(
        "SELECT u.guid, e.token_hash, e.blob_hash, e.size, e.sender, e.hint, e.expires_at, e.created_at
         FROM external_messages e JOIN users u ON u.id = e.user_id WHERE e.guid = ?",
    )
    .bind(guid)
    .fetch_optional(conn)
    .await?;
    Ok(r.map(
        |(user, token_hash, blob, size, sender, hint, expires_at, created_at)| ExternalPut {
            guid: guid.to_string(),
            user,
            token_hash,
            blob,
            size,
            sender,
            hint,
            expires_at,
            created_at,
            hlc: repl::hlc_now(),
        },
    ))
}

pub async fn log_put(conn: &mut SqliteConnection, guid: &str) -> Result<()> {
    if let Some(p) = row(conn, guid).await? {
        repl::log(conn, &repl::Op::ExternalPut(Box::new(p))).await?;
    }
    Ok(())
}

/// Apply a peer's row. Rows never change after creation, so the first copy
/// stays.
pub async fn apply_put(conn: &mut SqliteConnection, p: &ExternalPut) -> Result<()> {
    if p.expires_at <= now() {
        return Ok(());
    }
    let deleted: Option<i64> = sqlx::query_scalar("SELECT 1 FROM repl_deleted WHERE guid = ?")
        .bind(&p.guid)
        .fetch_optional(&mut *conn)
        .await?;
    if deleted.is_some() {
        return Ok(());
    }
    let Some(uid): Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE guid = ?")
        .bind(&p.user)
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(());
    };
    sqlx::query(
        "INSERT OR IGNORE INTO external_messages
         (guid, user_id, token_hash, blob_hash, size, sender, hint, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&p.guid)
    .bind(uid)
    .bind(&p.token_hash)
    .bind(&p.blob)
    .bind(p.size)
    .bind(&p.sender)
    .bind(&p.hint)
    .bind(p.expires_at)
    .bind(p.created_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Apply a peer's revocation; returns the blob that may now be unused.
pub async fn apply_delete(conn: &mut SqliteConnection, guid: &str) -> Result<Option<String>> {
    let blob: Option<String> =
        sqlx::query_scalar("SELECT blob_hash FROM external_messages WHERE guid = ?")
            .bind(guid)
            .fetch_optional(&mut *conn)
            .await?;
    sqlx::query("DELETE FROM external_messages WHERE guid = ?")
        .bind(guid)
        .execute(&mut *conn)
        .await?;
    repl::mark_deleted(conn, guid).await?;
    Ok(blob)
}
