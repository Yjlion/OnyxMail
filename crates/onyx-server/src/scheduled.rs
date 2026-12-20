//! Scheduled sending and the undo-send delay: a send request with a future
//! `send_at` is checked, sealed with the queue key and held in
//! `scheduled_sends` until it is due. Then it is checked again and
//! delivered exactly as if it had been sent at that moment. If it can no
//! longer be sent (the sender lost the address, a recipient left), the
//! sender gets a notice and the message lands in Drafts.
//!
//! Each server keeps what it accepted (like the outbound queue), so a
//! scheduled message is never sent twice in a replicated pair.

use std::time::Duration;

use onyx_proto::{EncryptedCopy, ScheduledItem, SendRequest, flag, role};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use crate::error::{Error, Result};
use crate::state::{AppState, State};
use crate::store::{self, User};
use crate::util::now;

fn key(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"onyx-scheduled-key:");
    h.update(secret);
    h.finalize().into()
}

const AAD: &[u8] = b"onyx-scheduled";

fn check_time(st: &AppState, at: i64) -> Result<()> {
    let max = st.cfg.limits.max_schedule_days as i64 * 86400;
    if at > now() + max {
        return Err(Error::BadRequest(format!(
            "messages can be scheduled at most {} days ahead",
            st.cfg.limits.max_schedule_days
        )));
    }
    Ok(())
}

/// Hold `req` (already checked) until `at`.
pub async fn schedule(
    st: &AppState,
    user: &User,
    req: &SendRequest,
    at: i64,
    log_id: i64,
) -> Result<ScheduledItem> {
    check_time(st, at)?;
    let copy = req
        .sent_copy
        .as_ref()
        .ok_or_else(|| Error::BadRequest("a scheduled message needs a sent_copy".into()))?;
    let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_sends WHERE user_id = ?")
        .bind(user.id)
        .fetch_one(&st.db)
        .await?;
    if pending >= st.cfg.limits.max_scheduled as i64 {
        return Err(Error::Conflict(format!(
            "you already have {pending} scheduled messages"
        )));
    }
    let json = serde_json::to_vec(req).map_err(|e| Error::Internal(e.into()))?;
    let sealed = onyx_crypto::lock::seal(&key(&st.secret), &json, AAD);
    let created = now();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO scheduled_sends (user_id, send_at, created_at, summary, sealed, log_id) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(user.id)
    .bind(at)
    .bind(created)
    .bind(&copy.summary.0)
    .bind(&sealed)
    .bind(log_id)
    .fetch_one(&st.db)
    .await?;
    st.schedule_notify.notify_one();
    tracing::info!(user = user.username, id, send_at = at, "message scheduled");
    Ok(ScheduledItem {
        id,
        send_at: at,
        created_at: created,
        summary: onyx_proto::B64(copy.summary.0.clone()),
    })
}

pub async fn list(db: &SqlitePool, user_id: i64) -> Result<Vec<ScheduledItem>> {
    let rows: Vec<(i64, i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT id, send_at, created_at, summary FROM scheduled_sends WHERE user_id = ? ORDER BY send_at, id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, send_at, created_at, summary)| ScheduledItem {
            id,
            send_at,
            created_at,
            summary: onyx_proto::B64(summary),
        })
        .collect())
}

fn open(st: &AppState, sealed: &[u8]) -> Result<SendRequest> {
    let json = onyx_crypto::lock::open(&key(&st.secret), sealed, AAD)
        .map_err(|e| Error::Internal(e.into()))?;
    serde_json::from_slice(&json).map_err(|e| Error::Internal(e.into()))
}

/// Take a scheduled message back before it is sent: returns the sender's
/// copy so the client can open it for editing.
pub async fn cancel(st: &AppState, user_id: i64, id: i64) -> Result<EncryptedCopy> {
    let (sealed, log_id): (Vec<u8>, Option<i64>) = sqlx::query_as(
        "DELETE FROM scheduled_sends WHERE id = ? AND user_id = ? RETURNING sealed, log_id",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&st.db)
    .await?
    .ok_or(Error::NotFound)?;
    // Its recipients were counted when it was scheduled; give them back.
    if let Some(l) = log_id {
        forget_log(&st.db, l).await;
    }
    open(st, &sealed)?.sent_copy.ok_or(Error::NotFound)
}

/// Uncount recipients counted against the hourly limit.
pub async fn forget_log(db: &SqlitePool, log_id: i64) {
    let _ = sqlx::query("DELETE FROM send_log WHERE rowid = ?")
        .bind(log_id)
        .execute(db)
        .await;
}

pub async fn reschedule(st: &AppState, user_id: i64, id: i64, at: i64) -> Result<ScheduledItem> {
    check_time(st, at)?;
    let at = at.max(now());
    let row: (i64, i64, Vec<u8>) = sqlx::query_as(
        "UPDATE scheduled_sends SET send_at = ? WHERE id = ? AND user_id = ? RETURNING send_at, created_at, summary",
    )
    .bind(at)
    .bind(id)
    .bind(user_id)
    .fetch_optional(&st.db)
    .await?
    .ok_or(Error::NotFound)?;
    st.schedule_notify.notify_one();
    Ok(ScheduledItem {
        id,
        send_at: row.0,
        created_at: row.1,
        summary: onyx_proto::B64(row.2),
    })
}

/// Send one due message. It is removed first, so a crash cannot send it
/// twice.
async fn send_one(st: &AppState, id: i64) -> Result<()> {
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("DELETE FROM scheduled_sends WHERE id = ? RETURNING user_id, sealed")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let Some((user_id, sealed)) = row else {
        return Ok(()); // cancelled meanwhile
    };
    let Some(user) = store::user_by_id(&st.db, user_id).await? else {
        return Ok(());
    };
    let req = open(st, &sealed)?;
    let result = async {
        if !user.is_active() {
            return Err(Error::Forbidden("the account is disabled".into()));
        }
        let checked = crate::api::send::validate(st, &user, &req).await?;
        crate::api::send::dispatch(st, &user, &req, checked).await
    }
    .await;
    if let Err(e) = result {
        tracing::warn!(user = user.username, id, "scheduled message not sent: {e}");
        failed(st, &user, &req, &e.to_string()).await;
    }
    Ok(())
}

/// Tell the sender a scheduled message could not go out, and keep it in
/// Drafts.
async fn failed(st: &AppState, user: &User, req: &SendRequest, why: &str) {
    if let Some(c) = &req.sent_copy
        && let Ok(drafts) = store::mailbox_by_role(&st.db, user.id, role::DRAFTS).await
    {
        let flags = [flag::DRAFT.to_string(), flag::SEEN.to_string()];
        if let Err(e) =
            store::insert_message(st, user.id, drafts, &flags, now(), &c.body.0, &c.summary.0).await
        {
            tracing::warn!("keeping an unsent scheduled message: {e}");
        }
    }
    if user.is_active() {
        let body = format!(
            "A message you scheduled could not be sent:\n\n    {why}\n\n\
             It was put in your Drafts folder. Open it there to change it and send it again.\n"
        );
        let raw = crate::delivery::system_message(
            &st.cfg.hostname,
            &user.username,
            "Scheduled message not sent",
            &body,
        );
        if let Err(e) = crate::delivery::deliver_plaintext(st, user, raw, None, false).await {
            tracing::warn!("notice about a scheduled message: {e}");
        }
    }
}

/// Send everything due. Returns the time of the next scheduled message.
pub async fn run_once(st: &AppState) -> Result<Option<i64>> {
    let due: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM scheduled_sends WHERE send_at <= ? ORDER BY send_at LIMIT 50",
    )
    .bind(now())
    .fetch_all(&st.db)
    .await?;
    for id in due {
        if let Err(e) = send_one(st, id).await {
            tracing::error!(id, "scheduled send: {e}");
        }
    }
    Ok(
        sqlx::query_scalar("SELECT MIN(send_at) FROM scheduled_sends")
            .fetch_one(&st.db)
            .await?,
    )
}

pub async fn worker(st: State) {
    loop {
        let next = match run_once(&st).await {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("scheduled sends: {e}");
                None
            }
        };
        // Wake for the next message, a new one, or once a minute.
        let wait = next.map_or(60, |t| (t - now()).clamp(0, 60)) as u64;
        if wait == 0 {
            continue;
        }
        tokio::select! {
            _ = st.schedule_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
        }
    }
}
