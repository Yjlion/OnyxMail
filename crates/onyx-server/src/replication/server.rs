//! The replication listener: the peer pulls our log, blobs and snapshots
//! from here. Every request is signed with the shared key (HMAC-SHA256 over
//! method, path and a timestamp within five minutes).

use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, Request, State as S};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};

use super::{LoggedOp, Op, OpsPage, key, set_state, snapshot};
use crate::error::{Error, Result};
use crate::state::State;
use crate::util::now;

pub const AUTH_HEADER: &str = "x-onyx-repl";
const MAX_SKEW: i64 = 300;

/// `x-onyx-repl` header value for a request.
pub fn sign(key: &[u8], method: &str, path_and_query: &str, ts: i64) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    mac.update(format!("{method} {path_and_query} {ts}").as_bytes());
    format!("{ts}:{}", hex::encode(mac.finalize().into_bytes()))
}

fn verify(key: &[u8], method: &str, path_and_query: &str, header: &str) -> bool {
    use hmac::{Hmac, Mac};
    let Some((ts, sig)) = header.split_once(':') else {
        return false;
    };
    let (Ok(ts), Ok(sig)) = (ts.parse::<i64>(), hex::decode(sig)) else {
        return false;
    };
    if (now() - ts).abs() > MAX_SKEW {
        return false;
    }
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    mac.update(format!("{method} {path_and_query} {ts}").as_bytes());
    mac.verify_slice(&sig).is_ok()
}

async fn authenticate(S(st): S<State>, req: Request, next: Next) -> Response {
    let Some(rt) = st.repl.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let ok = req
        .headers()
        .get(AUTH_HEADER)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| verify(&rt.key, req.method().as_str(), pq, h));
    if !ok {
        tracing::warn!("replication request with a bad signature: {pq}");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

pub fn router(st: State) -> Router {
    Router::new()
        .route("/repl/ops", get(ops))
        .route("/repl/blob/{hash}", get(blob))
        .route("/repl/status", get(status))
        .route("/repl/snapshot", get(snapshot_page))
        .layer(middleware::from_fn_with_state(st.clone(), authenticate))
        .with_state(st)
}

#[derive(Deserialize)]
pub struct OpsQuery {
    /// The peer has applied everything up to here.
    pub after: i64,
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Seconds to wait for new entries when there are none.
    #[serde(default)]
    pub wait: u64,
}

fn default_limit() -> i64 {
    500
}

pub(crate) async fn head(db: &sqlx::SqlitePool) -> Result<i64> {
    // The AUTOINCREMENT counter survives pruning, unlike MAX(seq).
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT seq FROM sqlite_sequence WHERE name = 'repl_log'")
            .fetch_optional(db)
            .await?
            .unwrap_or(0),
    )
}

async fn ops(S(st): S<State>, Query(q): Query<OpsQuery>) -> Result<Response> {
    let floor = super::get_state_i64(&st.db, key::LOG_FLOOR).await?;
    if q.after < floor {
        // Entries the peer needs were dropped: it has to resync.
        return Ok((
            StatusCode::GONE,
            "log pruned; run `onyx-server replication resync`",
        )
            .into_response());
    }
    {
        let mut c = st.db.acquire().await?;
        set_state(&mut c, key::PEER_ACKED, &q.after.to_string()).await?;
        set_state(&mut c, key::PEER_PULLED_AT, &now().to_string()).await?;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.min(30));
    loop {
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT seq, payload FROM repl_log WHERE seq > ? ORDER BY seq LIMIT ?")
                .bind(q.after)
                .bind(q.limit.clamp(1, 2000))
                .fetch_all(&st.db)
                .await?;
        if !rows.is_empty() || tokio::time::Instant::now() >= deadline {
            let mut out = Vec::with_capacity(rows.len());
            for (seq, payload) in rows {
                let op: Op = serde_json::from_str(&payload)
                    .map_err(|e| Error::Internal(anyhow::anyhow!("log entry {seq}: {e}")))?;
                out.push(LoggedOp { seq, op });
            }
            let head = head(&st.db).await?;
            return Ok(Json(OpsPage { ops: out, head }).into_response());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn blob(S(st): S<State>, Path(hash): Path<String>) -> Result<Response> {
    let referenced: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM messages WHERE blob_hash = ? LIMIT 1")
            .bind(&hash)
            .fetch_optional(&st.db)
            .await?;
    if referenced.is_none() {
        return Err(Error::NotFound);
    }
    match st.blobs.get(&hash).await {
        Ok(data) => Ok(([("content-type", "application/octet-stream")], data).into_response()),
        Err(_) => Err(Error::NotFound),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub node_id: String,
    pub version: String,
    pub head: i64,
}

async fn status(S(st): S<State>) -> Result<Json<PeerStatus>> {
    let rt = st.repl.as_ref().ok_or(Error::NotFound)?;
    Ok(Json(PeerStatus {
        node_id: rt.cfg.node_id.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        head: head(&st.db).await?,
    }))
}

async fn snapshot_page(
    S(st): S<State>,
    Query(q): Query<snapshot::PageQuery>,
) -> Result<Json<snapshot::Page>> {
    Ok(Json(snapshot::page(&st, &q).await?))
}
