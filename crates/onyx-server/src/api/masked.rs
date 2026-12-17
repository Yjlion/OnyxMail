//! Masked email addresses.

use axum::Json;
use axum::extract::{Path, State as S};
use onyx_proto::{MaskedAddress, NewMaskedRequest, UpdateMaskedRequest, masked_state as ms};

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::masked;
use crate::state::State;
use crate::store;

/// Largest encrypted label.
const MAX_LABEL: usize = 16 * 1024;

fn check_label(label: &Option<onyx_proto::B64>) -> Result<()> {
    if let Some(l) = label {
        if l.0.len() > MAX_LABEL {
            return Err(Error::TooLarge);
        }
        if !onyx_crypto::message::is_pgp_message(&l.0) {
            return Err(Error::BadRequest(
                "the label must be an OpenPGP message".into(),
            ));
        }
    }
    Ok(())
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<MaskedAddress>>> {
    Ok(Json(masked::list(&st.db, a.user.id).await?))
}

pub async fn create(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<NewMaskedRequest>,
) -> Result<Json<MaskedAddress>> {
    check_label(&req.label)?;
    let state = req.state.as_deref().unwrap_or(ms::PENDING);
    if state != ms::PENDING && state != ms::ENABLED {
        return Err(Error::BadRequest(
            "a new masked address is pending or enabled".into(),
        ));
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM masked_addresses WHERE user_id = ?")
        .bind(a.user.id)
        .fetch_one(&st.db)
        .await?;
    if n >= st.cfg.limits.max_masked as i64 {
        return Err(Error::Forbidden("masked address limit reached".into()));
    }
    let m = masked::create(&st, a.user.id, state, req.label).await?;
    notify(&st, a.user.id).await?;
    Ok(Json(m))
}

pub async fn update(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<UpdateMaskedRequest>,
) -> Result<Json<MaskedAddress>> {
    check_label(&req.label)?;
    if let Some(s) = &req.state
        && (s == ms::PENDING || !ms::ALL.contains(&s.as_str()))
    {
        return Err(Error::BadRequest(
            "state must be enabled, disabled or deleted".into(),
        ));
    }
    let m = masked::update(&st.db, a.user.id, id, req.state.as_deref(), req.label)
        .await?
        .ok_or(Error::NotFound)?;
    notify(&st, a.user.id).await?;
    Ok(Json(m))
}

async fn notify(st: &State, user_id: i64) -> Result<()> {
    let mut conn = st.db.acquire().await?;
    let m = store::bump_modseq(&mut conn, user_id).await?;
    st.events.notify(user_id, m);
    Ok(())
}
