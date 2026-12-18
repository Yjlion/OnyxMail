use axum::Json;
use axum::extract::State as S;
use onyx_proto::*;

use super::mail::require_ciphertext;
use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::smtp::outbound;
use crate::state::State;
use crate::store;
use crate::util::{domain_of, normalize_address, now};

pub async fn send(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<SendRequest>,
) -> Result<Json<SendResponse>> {
    let user = &a.user;
    let mut addrs = store::addresses(&st.db, user).await?;
    addrs.extend(crate::masked::sendable(&st.db, user.id).await?);
    let from = normalize_address(&req.from);
    if !addrs.contains(&from) {
        return Err(Error::Forbidden("you cannot send from this address".into()));
    }
    let max = st.cfg.limits.max_message_size;
    let n_ext = req.external.as_ref().map_or(0, |e| e.rcpts.len());
    let n_total = n_ext + req.internal.len();
    if n_total == 0 {
        return Err(Error::BadRequest("no recipients".into()));
    }
    if n_total > st.cfg.limits.max_recipients {
        return Err(Error::BadRequest("too many recipients".into()));
    }

    // Rate limit (recipients per hour).
    let sent: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(rcpts), 0) FROM send_log WHERE user_id = ? AND sent_at > ?",
    )
    .bind(user.id)
    .bind(now() - 3600)
    .fetch_one(&st.db)
    .await?;
    if sent + n_total as i64 > st.cfg.limits.send_per_hour as i64 {
        return Err(Error::RateLimited);
    }

    // Validate everything before delivering anything.
    let mut internal = Vec::new();
    for d in &req.internal {
        require_ciphertext(&d.copy.body.0, &d.copy.summary.0, max)?;
        let rcpt = store::resolve(&st.db, &st.cfg.addressing.separator, &d.rcpt)
            .await?
            .filter(|r| r.user.is_active())
            .ok_or_else(|| Error::BadRequest(format!("{} is not a local user", d.rcpt)))?;
        store::check_quota(&st, &rcpt.user, d.copy.body.0.len() as u64, Some(&d.rcpt)).await?;
        internal.push((rcpt, d));
    }
    if let Some(ext) = &req.external {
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
        store::check_quota(&st, user, c.body.0.len() as u64, None).await?;
    }

    let mut delivered_internal = 0;
    for (rcpt, d) in internal {
        // A disabled masked address files the message in Trash.
        let folder = match crate::masked::record_delivery(&st.db, &rcpt.address)
            .await?
            .as_deref()
        {
            Some(masked_state::DISABLED) => role::TRASH,
            _ => role::INBOX,
        };
        let inbox = store::mailbox_by_role(&st.db, rcpt.user.id, folder).await?;
        store::insert_message(
            &st,
            rcpt.user.id,
            inbox,
            &[],
            now(),
            &d.copy.body.0,
            &d.copy.summary.0,
        )
        .await?;
        delivered_internal += 1;
    }
    let mut queued_external = 0;
    if let Some(ext) = &req.external {
        let rcpts: Vec<String> = ext.rcpts.iter().map(|r| normalize_address(r)).collect();
        let raw = onyx_crypto::mime::strip_bcc(&ext.raw.0);
        queued_external = outbound::enqueue(&st, Some(user.id), &from, &rcpts, &raw).await?;
    }
    let sent_message = match &req.sent_copy {
        Some(c) => {
            let sent_box = store::mailbox_by_role(&st.db, user.id, role::SENT).await?;
            Some(
                store::insert_message(
                    &st,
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
    sqlx::query("INSERT INTO send_log (user_id, sent_at, rcpts) VALUES (?, ?, ?)")
        .bind(user.id)
        .bind(now())
        .bind(n_total as i64)
        .execute(&st.db)
        .await?;
    crate::metrics::SENT.inc();
    tracing::info!(
        user = user.username,
        internal = delivered_internal,
        external = queued_external,
        "message sent"
    );
    Ok(Json(SendResponse {
        queued_external,
        delivered_internal,
        sent_message,
    }))
}
