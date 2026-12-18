use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State as S};
use axum::http::header;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::Stream;
use onyx_crypto::message::is_pgp_message;
use onyx_proto::*;
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::state::State;
use crate::store;
use crate::util::now;

pub async fn list_mailboxes(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<Mailbox>>> {
    Ok(Json(store::mailboxes(&st.db, a.user.id).await?))
}

pub async fn create_mailbox(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<CreateMailboxRequest>,
) -> Result<Json<Vec<Mailbox>>> {
    store::create_mailbox(&st, a.user.id, &req.name).await?;
    list_mailboxes(S(st), a).await
}

pub async fn rename_mailbox(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<RenameMailboxRequest>,
) -> Result<Json<Vec<Mailbox>>> {
    store::rename_mailbox(&st, a.user.id, id, &req.name).await?;
    list_mailboxes(S(st), a).await
}

pub async fn delete_mailbox(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<Vec<Mailbox>>> {
    store::delete_mailbox(&st, a.user.id, id).await?;
    list_mailboxes(S(st), a).await
}

#[derive(Deserialize)]
pub struct ListQuery {
    before_uid: Option<u32>,
    limit: Option<u32>,
}

pub async fn list_messages(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Query(q): Query<ListQuery>,
) -> Result<Json<MessageList>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 1000);
    let messages = store::list_messages(&st.db, a.user.id, id, q.before_uid, limit).await?;
    let next_before_uid = if messages.len() as u32 == limit {
        messages.last().map(|m| m.uid)
    } else {
        None
    };
    Ok(Json(MessageList {
        messages,
        next_before_uid,
    }))
}

pub async fn get_message(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<MessageMeta>> {
    Ok(Json(store::message(&st.db, a.user.id, id).await?))
}

pub async fn get_body(S(st): S<State>, a: AuthUser, Path(id): Path<i64>) -> Result<Response> {
    let hash = store::message_blob_hash(&st.db, a.user.id, id).await?;
    let data = st.blobs.get(&hash).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pgp-encrypted"),
            (
                header::CACHE_CONTROL,
                "private, max-age=31536000, immutable",
            ),
        ],
        data,
    )
        .into_response())
}

/// Reject anything that is not OpenPGP ciphertext: the server must never
/// store client-supplied plaintext.
/// Refuse anything but an OpenPGP message.
pub(crate) fn require_pgp(data: &[u8]) -> Result<()> {
    if !is_pgp_message(data) {
        return Err(Error::BadRequest("expected an OpenPGP message".into()));
    }
    Ok(())
}

pub(crate) fn require_ciphertext(body: &[u8], summary: &[u8], max: usize) -> Result<()> {
    if body.len() > max * 2 {
        return Err(Error::TooLarge);
    }
    if !is_pgp_message(body) || !is_pgp_message(summary) {
        return Err(Error::BadRequest(
            "body and summary must be OpenPGP messages".into(),
        ));
    }
    if summary.len() > 64 * 1024 {
        return Err(Error::BadRequest("summary too large".into()));
    }
    Ok(())
}

pub async fn append(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<AppendRequest>,
) -> Result<Json<MessageMeta>> {
    store::mailbox_owned(&st.db, a.user.id, req.mailbox_id).await?;
    require_ciphertext(&req.body.0, &req.summary.0, st.cfg.limits.max_message_size)?;
    store::check_quota(&st, &a.user, req.body.0.len() as u64, None).await?;
    let received = req.received_at.unwrap_or_else(now);
    Ok(Json(
        store::insert_message(
            &st,
            a.user.id,
            req.mailbox_id,
            &req.flags,
            received,
            &req.body.0,
            &req.summary.0,
        )
        .await?,
    ))
}

pub async fn update_message(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<UpdateMessageRequest>,
) -> Result<Json<MessageMeta>> {
    let mut m = store::update_flags(
        &st,
        a.user.id,
        id,
        req.flags.as_deref(),
        &req.add_flags,
        &req.remove_flags,
    )
    .await?;
    if let Some(target) = req.mailbox_id {
        m = store::move_message(&st, a.user.id, m.id, target).await?;
    }
    Ok(Json(m))
}

pub async fn copy_message(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<CopyMessageRequest>,
) -> Result<Json<MessageMeta>> {
    let size = store::message(&st.db, a.user.id, id).await?.size;
    store::check_quota(&st, &a.user, size, None).await?;
    Ok(Json(
        store::copy_message(&st, a.user.id, id, req.mailbox_id).await?,
    ))
}

pub async fn delete_message(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>> {
    store::delete_message(&st, a.user.id, id).await?;
    Ok(Json(serde_json::json!({})))
}

#[derive(Deserialize)]
pub struct ChangesQuery {
    since: i64,
}

pub async fn changes(
    S(st): S<State>,
    a: AuthUser,
    Query(q): Query<ChangesQuery>,
) -> Result<Json<Changes>> {
    Ok(Json(
        store::changes_since(&st.db, a.user.id, q.since).await?,
    ))
}

/// Server-sent events: emits `{"modseq": N}` whenever the account changes.
pub async fn events(
    S(st): S<State>,
    a: AuthUser,
) -> Result<Sse<impl Stream<Item = std::result::Result<SseEvent, Infallible>>>> {
    let rx = st.events.subscribe(a.user.id);
    let initial = store::current_modseq(&st.db, a.user.id).await?;
    let stream = futures::stream::unfold((rx, Some(initial)), |(mut rx, first)| async move {
        if let Some(m) = first {
            return Some((m, (rx, None)));
        }
        loop {
            match rx.recv().await {
                Ok(m) => return Some((m, (rx, None))),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    let stream = futures::StreamExt::map(stream, |m| {
        Ok(SseEvent::default()
            .event("change")
            .data(serde_json::to_string(&onyx_proto::Event { modseq: m }).unwrap()))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(25))))
}
