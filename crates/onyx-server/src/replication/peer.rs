//! Pulling from the peer: a background task fetches the peer's log in
//! batches (long-polling when idle), fetches missing blobs, applies the
//! operations and saves its position in the same transaction. A slow or
//! broken link only delays things: the task backs off and resumes where it
//! stopped.

use std::time::Duration;

use anyhow::{Context, bail};

use super::server::{AUTH_HEADER, PeerStatus, sign};
use super::snapshot::Page;
use super::{Op, OpsPage, apply, key, set_state};
use crate::state::AppState;
use crate::util::now;

pub struct Peer {
    base: String,
    key: Vec<u8>,
    http: reqwest::Client,
}

impl Peer {
    pub fn new(st: &AppState) -> anyhow::Result<Self> {
        let rt = st
            .repl
            .as_ref()
            .context("replication is not configured ([replication] in the config)")?;
        Ok(Self {
            base: rt.cfg.peer_url.trim_end_matches('/').to_string(),
            key: rt.key.clone(),
            http: rt.http.clone(),
        })
    }

    async fn get(&self, path_and_query: &str) -> anyhow::Result<reqwest::Response> {
        let r = self
            .http
            .get(format!("{}{path_and_query}", self.base))
            .header(AUTH_HEADER, sign(&self.key, "GET", path_and_query, now()))
            .send()
            .await
            .with_context(|| format!("reaching the peer at {}", self.base))?;
        Ok(r)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, pq: &str) -> anyhow::Result<T> {
        let r = self.get(pq).await?;
        let status = r.status();
        if !status.is_success() {
            let body = r.text().await.unwrap_or_default();
            bail!("peer answered {status} for {pq}: {}", body.trim());
        }
        Ok(r.json().await?)
    }

    pub async fn status(&self) -> anyhow::Result<PeerStatus> {
        self.get_json("/repl/status").await
    }

    pub async fn ops(&self, after: i64, wait: u64) -> anyhow::Result<OpsPage> {
        self.get_json(&format!("/repl/ops?after={after}&limit=500&wait={wait}"))
            .await
    }

    pub async fn snapshot(&self, kind: &str, after: i64) -> anyhow::Result<Page> {
        self.get_json(&format!(
            "/repl/snapshot?kind={kind}&after={after}&limit=500"
        ))
        .await
    }

    /// Make sure a blob is stored here. `false` when the peer no longer has
    /// it (the message was deleted there since; its delete follows).
    pub async fn ensure_blob(&self, st: &AppState, hash: &str) -> anyhow::Result<bool> {
        if st.blobs.get(hash).await.is_ok() {
            return Ok(true);
        }
        let r = self.get(&format!("/repl/blob/{hash}")).await?;
        if r.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !r.status().is_success() {
            bail!("peer answered {} for blob {hash}", r.status());
        }
        let data = r.bytes().await?;
        let got = st.blobs.put(&data).await?;
        if got != hash {
            st.blobs.delete(&got).await;
            bail!("blob {hash} from the peer does not match its hash");
        }
        Ok(true)
    }

    /// Apply one operation in its own transaction (used by resync).
    pub async fn apply_one(&self, st: &AppState, op: &Op) -> anyhow::Result<()> {
        let mut tx = st.db.begin().await?;
        let fx = apply::apply(&mut tx, op).await?;
        tx.commit().await?;
        finish(st, fx).await;
        Ok(())
    }
}

/// After commit: wake live clients and drop unreferenced blobs.
pub async fn finish(st: &AppState, fx: apply::Effects) {
    for (user, modseq) in fx.notify {
        st.events.notify(user, modseq);
    }
    for h in fx.gc {
        if let Err(e) = crate::store::gc_blob(st, &h).await {
            tracing::warn!("blob cleanup: {e}");
        }
    }
}

/// Fetch and apply one batch. Returns how many operations were applied.
pub async fn pull_once(st: &AppState, peer: &Peer, wait: u64) -> anyhow::Result<usize> {
    let cursor = super::get_state_i64(&st.db, key::PEER_CURSOR).await?;
    let page = peer.ops(cursor, wait).await?;
    {
        let mut c = st.db.acquire().await?;
        set_state(&mut c, key::LAST_CONTACT, &now().to_string()).await?;
        set_state(&mut c, key::PEER_HEAD, &page.head.to_string()).await?;
    }
    let n = page.ops.len();
    for lop in page.ops {
        super::hlc_observe(lop.op.hlc());
        let blob = match &lop.op {
            Op::MsgInsert(m) => Some(&m.blob),
            Op::ExternalPut(e) => Some(&e.blob),
            _ => None,
        };
        if let Some(b) = blob
            && !peer.ensure_blob(st, b).await?
        {
            // Gone on the peer already; record progress and move on.
            let mut c = st.db.acquire().await?;
            set_state(&mut c, key::PEER_CURSOR, &lop.seq.to_string()).await?;
            continue;
        }
        let mut tx = st.db.begin().await?;
        let fx = apply::apply(&mut tx, &lop.op)
            .await
            .with_context(|| format!("applying peer change #{} ({})", lop.seq, lop.op.kind()))?;
        set_state(&mut tx, key::PEER_CURSOR, &lop.seq.to_string()).await?;
        tx.commit().await?;
        finish(st, fx).await;
    }
    Ok(n)
}

/// The background task: pull forever.
pub async fn run(st: std::sync::Arc<AppState>) {
    let peer = match Peer::new(&st) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("replication: {e:#}");
            return;
        }
    };
    tracing::info!("replication: pulling from {}", peer.base);
    let mut backoff = Duration::from_secs(1);
    let mut need_ping = true;
    loop {
        // After a start or an error, a quick status call records contact at
        // once (a long-poll only returns when there is news or after 25s).
        let res = async {
            if need_ping {
                let s = peer.status().await?;
                let mut c = st.db.acquire().await?;
                set_state(&mut c, key::LAST_CONTACT, &now().to_string()).await?;
                set_state(&mut c, key::PEER_HEAD, &s.head.to_string()).await?;
                set_state(&mut c, key::LAST_ERROR, "").await?;
            }
            pull_once(&st, &peer, 25).await
        }
        .await;
        need_ping = res.is_err();
        match res {
            Ok(_) => {
                backoff = Duration::from_secs(1);
                if let Ok(mut c) = st.db.acquire().await {
                    let _ = set_state(&mut c, key::LAST_ERROR, "").await;
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                tracing::warn!("replication: {msg} (retrying in {}s)", backoff.as_secs());
                if let Ok(mut c) = st.db.acquire().await {
                    let _ = set_state(&mut c, key::LAST_ERROR, &msg).await;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(300));
            }
        }
    }
}
