use axum::Json;
use axum::extract::{Path, State as S};
use onyx_proto::*;

use super::mail::require_ciphertext;
use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::smtp::outbound;
use crate::state::{AppState, State};
use crate::store::{self, Resolved, User};
use crate::util::{domain_of, normalize_address, now};

/// A send request that passed every check, ready to deliver.
pub struct Checked<'a> {
    internal: Vec<(Resolved, &'a InternalDelivery)>,
    /// Recipients in all (for the hourly limit).
    pub n_total: usize,
}

/// The deliveries over SMTP: the plain one and the PGP/MIME one.
fn externals(req: &SendRequest) -> impl Iterator<Item = &ExternalDelivery> {
    req.external.iter().chain(&req.external_encrypted)
}

/// Check a send request without delivering anything: the sender owns the
/// From address, the recipients exist, sizes and quotas allow it.
pub async fn validate<'a>(st: &AppState, user: &User, req: &'a SendRequest) -> Result<Checked<'a>> {
    let mut addrs = store::addresses(&st.db, user).await?;
    addrs.extend(crate::masked::sendable(&st.db, user.id).await?);
    let from = normalize_address(&req.from);
    if !addrs.contains(&from) {
        return Err(Error::Forbidden("you cannot send from this address".into()));
    }
    let max = st.cfg.limits.max_message_size;
    let n_ext: usize = externals(req).map(|e| e.rcpts.len()).sum();
    let n_total = n_ext + req.internal.len();
    if n_total == 0 {
        return Err(Error::BadRequest("no recipients".into()));
    }
    if n_total > st.cfg.limits.max_recipients {
        return Err(Error::BadRequest("too many recipients".into()));
    }
    let mut internal = Vec::new();
    for d in &req.internal {
        require_ciphertext(&d.copy.body.0, &d.copy.summary.0, max)?;
        let rcpt = store::resolve(&st.db, &st.cfg.addressing.separator, &d.rcpt)
            .await?
            .filter(|r| r.user.is_active())
            .ok_or_else(|| Error::BadRequest(format!("{} is not a local user", d.rcpt)))?;
        store::check_quota(st, &rcpt.user, d.copy.body.0.len() as u64, Some(&d.rcpt)).await?;
        internal.push((rcpt, d));
    }
    for ext in externals(req) {
        if ext.raw.0.len() > max {
            return Err(Error::TooLarge);
        }
        for r in &ext.rcpts {
            let r = normalize_address(r);
            if !onyx_smtpd::valid_address(&r) {
                return Err(Error::BadRequest(format!("invalid recipient {r}")));
            }
            if domain_of(&r).is_some_and(|d| st.cfg.is_local_domain(d)) {
                return Err(Error::BadRequest(format!(
                    "{r} is local; send it as an internal delivery"
                )));
            }
        }
        let header_from = onyx_crypto::mime::from_addresses(&ext.raw.0);
        if header_from.is_empty() || !header_from.iter().all(|f| addrs.contains(f)) {
            return Err(Error::Forbidden(
                "From: header must be one of your addresses".into(),
            ));
        }
    }
    if let Some(c) = &req.sent_copy {
        require_ciphertext(&c.body.0, &c.summary.0, max)?;
        store::check_quota(st, user, c.body.0.len() as u64, None).await?;
    }
    Ok(Checked { internal, n_total })
}

/// Refuse when `n` more recipients would exceed the hourly limit.
async fn rate_limit(st: &AppState, user: &User, n: usize) -> Result<()> {
    let sent: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(rcpts), 0) FROM send_log WHERE user_id = ? AND sent_at > ?",
    )
    .bind(user.id)
    .bind(now() - 3600)
    .fetch_one(&st.db)
    .await?;
    if sent + n as i64 > st.cfg.limits.send_per_hour as i64 {
        return Err(Error::RateLimited);
    }
    Ok(())
}

/// Count `n` recipients against the hourly limit; returns the log row.
async fn log_send(st: &AppState, user: &User, n: usize) -> Result<i64> {
    Ok(
        sqlx::query("INSERT INTO send_log (user_id, sent_at, rcpts) VALUES (?, ?, ?)")
            .bind(user.id)
            .bind(now())
            .bind(n as i64)
            .execute(&st.db)
            .await?
            .last_insert_rowid(),
    )
}

/// Deliver a checked request: internal copies, the outbound queue, the
/// sender's Sent copy.
pub async fn dispatch(
    st: &AppState,
    user: &User,
    req: &SendRequest,
    checked: Checked<'_>,
) -> Result<SendResponse> {
    let from = normalize_address(&req.from);
    let mut delivered_internal = 0;
    for (rcpt, d) in checked.internal {
        // A disabled masked address files the message in Trash.
        let folder = match crate::masked::record_delivery(&st.db, &rcpt.address)
            .await?
            .as_deref()
        {
            Some(masked_state::DISABLED) => role::TRASH,
            _ => role::INBOX,
        };
        let (place, folder, mut flags) = if folder == role::INBOX {
            crate::filters::place(&st.db, Some(&from), &rcpt).await?
        } else {
            (None, folder, Vec::new())
        };
        let inbox = match place {
            Some(id) => id,
            None => store::mailbox_by_role(&st.db, rcpt.user.id, folder).await?,
        };
        flags.push(flag::INTERNAL.to_string());
        let m = store::insert_message(
            st,
            rcpt.user.id,
            inbox,
            &flags,
            now(),
            &d.copy.body.0,
            &d.copy.summary.0,
        )
        .await?;
        if let Some(p) = &st.push {
            p.new_mail(rcpt.user.id, folder, &m, &from);
        }
        delivered_internal += 1;
        crate::autoreply::maybe_reply(
            st,
            crate::autoreply::Incoming {
                mail_from: Some(&from),
                raw: None,
                verdict: None,
                junk: folder == role::TRASH,
                rcpt: &rcpt,
            },
        )
        .await;
    }
    let mut queued_external = 0;
    for ext in externals(req) {
        let rcpts: Vec<String> = ext.rcpts.iter().map(|r| normalize_address(r)).collect();
        let raw = onyx_crypto::mime::strip_bcc(&ext.raw.0);
        queued_external += outbound::enqueue(st, Some(user.id), &from, &rcpts, &raw).await?;
    }
    let sent_message = match &req.sent_copy {
        Some(c) => {
            let sent_box = store::mailbox_by_role(&st.db, user.id, role::SENT).await?;
            Some(
                store::insert_message(
                    st,
                    user.id,
                    sent_box,
                    &[flag::SEEN.to_string()],
                    now(),
                    &c.body.0,
                    &c.summary.0,
                )
                .await?,
            )
        }
        None => None,
    };
    crate::metrics::SENT.inc();
    tracing::info!(
        user = user.username,
        internal = delivered_internal,
        external = queued_external,
        "message sent"
    );
    Ok(SendResponse {
        queued_external,
        delivered_internal,
        sent_message,
        scheduled: None,
    })
}

pub async fn send(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<SendRequest>,
) -> Result<Json<SendResponse>> {
    let user = &a.user;
    let checked = validate(&st, user, &req).await?;
    let n = checked.n_total;
    rate_limit(&st, user, n).await?;
    if let Some(at) = req.send_at.filter(|t| *t > now()) {
        let log_id = log_send(&st, user, n).await?;
        let item = match crate::scheduled::schedule(&st, user, &req, at, log_id).await {
            Ok(i) => i,
            Err(e) => {
                crate::scheduled::forget_log(&st.db, log_id).await;
                return Err(e);
            }
        };
        return Ok(Json(SendResponse {
            queued_external: 0,
            delivered_internal: 0,
            sent_message: None,
            scheduled: Some(item),
        }));
    }
    let resp = dispatch(&st, user, &req, checked).await?;
    log_send(&st, user, n).await?;
    Ok(Json(resp))
}

pub async fn list_scheduled(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<ScheduledItem>>> {
    Ok(Json(crate::scheduled::list(&st.db, a.user.id).await?))
}

/// Cancel a scheduled message; returns the sender's copy to edit it again.
pub async fn cancel_scheduled(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<EncryptedCopy>> {
    Ok(Json(crate::scheduled::cancel(&st, a.user.id, id).await?))
}

pub async fn reschedule(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<RescheduleRequest>,
) -> Result<Json<ScheduledItem>> {
    Ok(Json(
        crate::scheduled::reschedule(&st, a.user.id, id, req.send_at).await?,
    ))
}
