//! Password-protected mail for outside recipients (see [`crate::external`]).

use axum::Json;
use axum::extract::{Path, State as S};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use onyx_proto::*;

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::state::State;

pub async fn create(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<ExternalUpload>,
) -> Result<Json<ExternalCreated>> {
    Ok(Json(crate::external::create(&st, &a.user, &req).await?))
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<ExternalInfo>>> {
    Ok(Json(crate::external::list(&st.db, a.user.id).await?))
}

pub async fn revoke(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>> {
    crate::external::revoke(&st, a.user.id, id).await?;
    Ok(Json(serde_json::json!({})))
}

/// The recipient's page fetches the ciphertext here, without signing in.
/// Rate-limited per IP: the token cannot be guessed, but this keeps
/// scrapers and floods off.
pub async fn open(
    S(st): S<State>,
    headers: HeaderMap,
    super::Peer(peer): super::Peer,
    Path(token): Path<String>,
) -> Result<Response> {
    let ip = super::client_ip(&st, &headers, peer);
    if !st.external_limiter.hit(&format!("ip:{ip}")) {
        return Err(Error::RateLimited);
    }
    if token.len() > 128 {
        return Err(Error::NotFound);
    }
    let body = crate::external::open(&st, &token).await?;
    let mut r = Json(body).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}
