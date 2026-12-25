//! Browsers that want notifications of new mail (see [`crate::push`]).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State as S};
use onyx_proto::{PushDevice, PushKeyResponse, PushSubscribeRequest};

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::items::{self, Item, kind};
use crate::push::{self, Pusher, Subscription};
use crate::state::State;
use crate::util::{now, sha256_hex};

fn pusher(st: &State) -> Result<&Arc<Pusher>> {
    st.push
        .as_ref()
        .ok_or_else(|| Error::Forbidden("notifications are turned off on this server".into()))
}

pub async fn key(S(st): S<State>, _: AuthUser) -> Result<Json<PushKeyResponse>> {
    Ok(Json(PushKeyResponse {
        key: st.push.as_ref().map(|p| p.public_key()),
    }))
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<PushDevice>>> {
    let all = items::list(&st.db, a.user.id, kind::PUSH, "").await?;
    let mut out: Vec<PushDevice> = all
        .into_iter()
        .filter_map(|i| {
            let s: Subscription = serde_json::from_slice(&i.data).ok()?;
            Some(PushDevice {
                id: i.tag,
                label: s.label,
                show_sender: s.show_sender,
                created_at: s.created_at,
            })
        })
        .collect();
    out.sort_by_key(|d| d.created_at);
    Ok(Json(out))
}

/// Add a browser, or update it: clients repeat this each time they start.
pub async fn subscribe(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<PushSubscribeRequest>,
) -> Result<Json<PushDevice>> {
    let p = pusher(&st)?;
    p.check_endpoint(&req.endpoint)
        .map_err(|e| Error::BadRequest(e.into()))?;
    if push::parse_keys(&req.p256dh, &req.auth).is_none() {
        return Err(Error::BadRequest("invalid push keys".into()));
    }
    let label: String = req.label.trim().chars().take(80).collect();
    let id = sha256_hex(req.endpoint.as_bytes());
    let mut tx = st.db.begin().await?;
    let old = items::get(&mut tx, a.user.id, kind::PUSH, "", &id)
        .await?
        .and_then(|i| serde_json::from_slice::<Subscription>(&i.data).ok());
    if old.is_none()
        && items::count(&mut tx, a.user.id, kind::PUSH).await? >= push::MAX_SUBSCRIPTIONS
    {
        return Err(Error::Forbidden(
            "too many devices; remove one first".into(),
        ));
    }
    let s = Subscription {
        endpoint: req.endpoint,
        p256dh: req.p256dh,
        auth: req.auth,
        show_sender: req.show_sender,
        label,
        created_at: old.map_or_else(now, |o| o.created_at),
        node: p.node().to_string(),
    };
    let data = serde_json::to_vec(&s).map_err(|e| Error::Internal(e.into()))?;
    items::put(&mut tx, a.user.id, Item::new(kind::PUSH, "", &id, data)).await?;
    tx.commit().await?;
    Ok(Json(PushDevice {
        id,
        label: s.label,
        show_sender: s.show_sender,
        created_at: s.created_at,
    }))
}

pub async fn remove(S(st): S<State>, a: AuthUser, Path(id): Path<String>) -> Result<()> {
    let mut tx = st.db.begin().await?;
    items::delete(&mut tx, a.user.id, kind::PUSH, "", &id).await?;
    tx.commit().await?;
    Ok(())
}
