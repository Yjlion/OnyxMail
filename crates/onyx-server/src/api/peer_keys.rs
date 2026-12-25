//! Keys learned from correspondents' mail, kept for the client. Tags and
//! contents are opaque here.

use axum::Json;
use axum::extract::{Path, State as S};
use onyx_proto::{B64, PeerKeyItem};

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::items::{self, Item, kind};
use crate::state::State;

const MAX_KEYS: i64 = 5000;
const MAX_SIZE: usize = 64 * 1024;

fn out(i: Item) -> PeerKeyItem {
    PeerKeyItem {
        tag: i.tag,
        data: B64(i.data),
    }
}

fn check_tag(tag: &str) -> Result<()> {
    if tag.len() == 64 && tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err(Error::BadRequest("invalid tag".into()))
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<PeerKeyItem>>> {
    let l = items::list(&st.db, a.user.id, kind::PEER_KEY, "").await?;
    Ok(Json(l.into_iter().map(out).collect()))
}

pub async fn get(
    S(st): S<State>,
    a: AuthUser,
    Path(tag): Path<String>,
) -> Result<Json<PeerKeyItem>> {
    let mut conn = st.db.acquire().await?;
    let i = items::get(&mut conn, a.user.id, kind::PEER_KEY, "", &tag).await?;
    Ok(Json(out(i
        .filter(|i| !i.deleted())
        .ok_or(Error::NotFound)?)))
}

pub async fn put(
    S(st): S<State>,
    a: AuthUser,
    Path(tag): Path<String>,
    Json(data): Json<B64>,
) -> Result<()> {
    check_tag(&tag)?;
    if data.0.len() > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    if !onyx_crypto::message::is_pgp_message(&data.0) {
        return Err(Error::BadRequest("expected an OpenPGP message".into()));
    }
    let mut tx = st.db.begin().await?;
    let known = items::get(&mut tx, a.user.id, kind::PEER_KEY, "", &tag)
        .await?
        .is_some_and(|i| !i.deleted());
    if !known && items::count(&mut tx, a.user.id, kind::PEER_KEY).await? >= MAX_KEYS {
        return Err(Error::Forbidden("too many learned keys".into()));
    }
    items::put(
        &mut tx,
        a.user.id,
        Item::new(kind::PEER_KEY, "", &tag, data.0),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn delete(S(st): S<State>, a: AuthUser, Path(tag): Path<String>) -> Result<()> {
    let mut tx = st.db.begin().await?;
    items::delete(&mut tx, a.user.id, kind::PEER_KEY, "", &tag).await?;
    tx.commit().await?;
    Ok(())
}
