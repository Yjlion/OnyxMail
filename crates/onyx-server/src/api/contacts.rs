//! Address book and the list of always-accepted senders.

use axum::Json;
use axum::extract::{Path, Query, State as S};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use onyx_proto::{AllowRequest, ContactRequest, StoredContact};

use crate::auth::AuthUser;
use crate::contacts::{self, ContactRow};
use crate::error::{Error, Result};
use crate::replication as repl;
use crate::state::State;
use crate::store;
use crate::util::now;

/// Largest readable card (name and addresses).
const MAX_SIGNED_CARD: usize = 32 * 1024;
/// Largest encrypted card (room for a photo or a key).
const MAX_ENCRYPTED_CARD: usize = 1024 * 1024;

#[derive(serde::Deserialize)]
pub struct ListQuery {
    /// Only contacts with this address.
    email: Option<String>,
}

pub async fn list(
    S(st): S<State>,
    a: AuthUser,
    Query(q): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    if let Some(e) = q.email {
        let found = contacts::by_email(&st.db, a.user.id, &e).await?;
        return Ok(Json(found).into_response());
    }
    // Read first: a change in between is then seen by the next request.
    let tag = contacts::version(&st.db, a.user.id).await?;
    let known = headers.get(header::IF_NONE_MATCH);
    if known.is_some_and(|k| k.as_bytes() == tag.as_bytes()) {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }
    let all = contacts::list(&st.db, a.user.id).await?;
    Ok(([(header::ETAG, tag)], Json(all)).into_response())
}

/// Check a card against the owner's key and limits; returns its UID.
fn validate(a: &AuthUser, req: &ContactRequest) -> Result<String> {
    if req.signed_card.len() > MAX_SIGNED_CARD || req.encrypted_card.0.len() > MAX_ENCRYPTED_CARD {
        return Err(Error::TooLarge);
    }
    let uid = onyx_crypto::contact::card_uid(&req.signed_card)
        .ok_or_else(|| Error::BadRequest("the contact card has no UID".into()))?;
    if !onyx_crypto::message::is_pgp_message(&req.encrypted_card.0) {
        return Err(Error::BadRequest(
            "the private contact card must be an OpenPGP message".into(),
        ));
    }
    // The readable card must be signed by the owner, so that nobody but the
    // owner can add trusted senders.
    let key = a
        .user
        .public_key
        .as_deref()
        .and_then(|k| onyx_crypto::PublicKey::from_bytes(k).ok())
        .ok_or_else(|| Error::Forbidden("the account has no key".into()))?;
    onyx_crypto::contact::verify_detached(&key, req.signed_card.as_bytes(), &req.signed_sig.0)
        .map_err(|_| Error::BadRequest("the contact card signature is not valid".into()))?;
    Ok(uid)
}

async fn save(
    st: &State,
    a: &AuthUser,
    guid: String,
    uid: String,
    req: ContactRequest,
) -> Result<StoredContact> {
    let mut tx = st.db.begin().await?;
    let row = ContactRow {
        guid: guid.clone(),
        uid,
        signed_card: req.signed_card,
        signed_sig: req.signed_sig,
        encrypted_card: req.encrypted_card,
        encrypted_sig: req.encrypted_sig,
        updated_at: now(),
        hlc: repl::hlc_now(),
    };
    let id = contacts::upsert(&mut tx, a.user.id, &row).await?;
    contacts::log_put(&mut tx, &guid).await?;
    let m = store::bump_modseq(&mut tx, a.user.id).await?;
    let saved = contacts::get(&mut tx, a.user.id, id)
        .await?
        .ok_or(Error::NotFound)?;
    tx.commit().await?;
    st.events.notify(a.user.id, m);
    Ok(saved)
}

/// Add a contact. A card with the UID of an existing contact replaces it
/// (so importing the same file twice does not duplicate).
pub async fn create(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<ContactRequest>,
) -> Result<Json<StoredContact>> {
    let uid = validate(&a, &req)?;
    let mut conn = st.db.acquire().await?;
    let existing = match contacts::id_by_uid(&mut conn, a.user.id, &uid).await? {
        Some(id) => contacts::guid_of(&mut conn, a.user.id, id).await?,
        None => None,
    };
    if existing.is_none() {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM contacts WHERE user_id = ?")
            .bind(a.user.id)
            .fetch_one(&mut *conn)
            .await?;
        if n >= st.cfg.limits.max_contacts as i64 {
            return Err(Error::Forbidden("contact limit reached".into()));
        }
    }
    drop(conn);
    let guid = existing.unwrap_or_else(repl::new_guid);
    Ok(Json(save(&st, &a, guid, uid, req).await?))
}

pub async fn update(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<ContactRequest>,
) -> Result<Json<StoredContact>> {
    let uid = validate(&a, &req)?;
    let mut conn = st.db.acquire().await?;
    let guid = contacts::guid_of(&mut conn, a.user.id, id)
        .await?
        .ok_or(Error::NotFound)?;
    drop(conn);
    Ok(Json(save(&st, &a, guid, uid, req).await?))
}

pub async fn get(S(st): S<State>, a: AuthUser, Path(id): Path<i64>) -> Result<Json<StoredContact>> {
    let mut conn = st.db.acquire().await?;
    Ok(Json(
        contacts::get(&mut conn, a.user.id, id)
            .await?
            .ok_or(Error::NotFound)?,
    ))
}

pub async fn delete(S(st): S<State>, a: AuthUser, Path(id): Path<i64>) -> Result<()> {
    let mut tx = st.db.begin().await?;
    let guid = contacts::guid_of(&mut tx, a.user.id, id)
        .await?
        .ok_or(Error::NotFound)?;
    contacts::delete(&mut tx, &guid).await?;
    repl::mark_deleted(&mut tx, &guid).await?;
    repl::log(
        &mut tx,
        &repl::Op::ContactDelete {
            guid,
            hlc: repl::hlc_now(),
        },
    )
    .await?;
    let m = store::bump_modseq(&mut tx, a.user.id).await?;
    tx.commit().await?;
    st.events.notify(a.user.id, m);
    Ok(())
}

pub async fn allow_list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<String>>> {
    Ok(Json(contacts::allow_list(&st.db, a.user.id).await?))
}

pub async fn allow_add(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<AllowRequest>,
) -> Result<Json<Vec<String>>> {
    let p = contacts::normalize_pattern(&req.pattern).ok_or_else(|| {
        Error::BadRequest("enter an address (name@example.com) or a domain (@example.com)".into())
    })?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sender_allow WHERE user_id = ?")
        .bind(a.user.id)
        .fetch_one(&st.db)
        .await?;
    if n >= st.cfg.limits.max_allowed_senders as i64 {
        return Err(Error::Forbidden("allowed-sender limit reached".into()));
    }
    let mut tx = st.db.begin().await?;
    sqlx::query("INSERT OR IGNORE INTO sender_allow (user_id, pattern) VALUES (?, ?)")
        .bind(a.user.id)
        .bind(&p)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, a.user.id).await?;
    tx.commit().await?;
    allow_list(S(st), a).await
}

pub async fn allow_delete(
    S(st): S<State>,
    a: AuthUser,
    Path(pattern): Path<String>,
) -> Result<Json<Vec<String>>> {
    let p = contacts::normalize_pattern(&pattern).unwrap_or(pattern);
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM sender_allow WHERE user_id = ? AND pattern = ?")
        .bind(a.user.id)
        .bind(&p)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, a.user.id).await?;
    tx.commit().await?;
    allow_list(S(st), a).await
}
