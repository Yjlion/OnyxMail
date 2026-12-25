//! Wiring: build the shared state and run the listeners.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use tokio::net::TcpListener;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::blobs::BlobStore;
use crate::config::Config;
use crate::dkim::DkimKeys;
use crate::state::{AppState, State};
use crate::{api, db, smtp, tls, web};

/// The rustls crypto provider used everywhere (ring: pure Rust + asm, easy to
/// cross-compile for ARM).
#[allow(deprecated)]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn install_crypto_provider() {
    let _ = crypto_provider().install_default();
}

/// Peer address, available for both plain TCP and TLS listeners.
#[derive(Clone, Copy, Debug)]
pub struct ClientAddr(pub std::net::SocketAddr);

impl<'a> axum::extract::connect_info::Connected<axum::serve::IncomingStream<'a, TcpListener>>
    for ClientAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'a, TcpListener>) -> Self {
        ClientAddr(*stream.remote_addr())
    }
}

impl<'a> axum::extract::connect_info::Connected<axum::serve::IncomingStream<'a, TlsListener>>
    for ClientAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'a, TlsListener>) -> Self {
        ClientAddr(*stream.remote_addr())
    }
}

pub fn load_or_create_secret(cfg: &Config) -> anyhow::Result<[u8; 32]> {
    let p = cfg.secret_path();
    if let Ok(b) = std::fs::read(&p) {
        return b
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} is corrupt", p.display()));
    }
    let s: [u8; 32] = rand::random();
    std::fs::create_dir_all(&cfg.data_dir)?;
    std::fs::write(&p, s)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(s)
}

/// Build the application state. `dns` = false disables DNS lookups (tests).
pub async fn build_state(cfg: Config, dns: bool) -> anyhow::Result<State> {
    install_crypto_provider();
    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("creating {}", cfg.data_dir.display()))?;
    crate::ownership::check_db_writable(&cfg.db_path())?;
    let db = db::open(&cfg.db_path()).await?;
    let blobs = BlobStore::new(cfg.blob_dir())?;
    let secret = load_or_create_secret(&cfg)?;
    let dkim = if cfg.dkim.enabled {
        DkimKeys::generate_if_missing(&cfg.dkim_dir())?;
        Some(DkimKeys::load(&cfg.dkim_dir(), &cfg.dkim.selector)?)
    } else {
        None
    };
    let authenticator = if dns {
        Some(
            mail_auth::MessageAuthenticator::new_system_conf()
                .or_else(|_| mail_auth::MessageAuthenticator::new_cloudflare())?,
        )
    } else {
        None
    };
    let repl = crate::replication::load_runtime(&cfg)?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("OnyxMail/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(10))
        .build()?;
    let push = crate::push::Pusher::new(
        &cfg.push,
        cfg.replication.as_ref().map_or("", |r| &r.node_id),
        cfg.domains.first().unwrap_or(&cfg.hostname),
        &secret,
        db.clone(),
    )?;
    Ok(Arc::new(AppState {
        cfg,
        db,
        blobs,
        events: Default::default(),
        secret,
        dkim,
        authenticator,
        http,
        queue_notify: Default::default(),
        schedule_notify: Default::default(),
        login_limiter: crate::ratelimit::Limiter::new(10, Duration::from_secs(900)),
        webauthn_used: Default::default(),
        key_cache: Default::default(),
        push,
        external_limiter: crate::ratelimit::Limiter::new(60, Duration::from_secs(600)),
        acme_challenges: Default::default(),
        tls: Default::default(),
        started_at: crate::util::now(),
        repl,
    }))
}

pub fn app(st: State) -> Router {
    let hdr = |n: &'static str, v: &'static str| {
        SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static(n),
            HeaderValue::from_static(v),
        )
    };
    api::router(st.clone())
        .route(
            "/.well-known/acme-challenge/{token}",
            axum::routing::get(acme_challenge).with_state(st),
        )
        .fallback(web::static_handler)
        .layer(hdr("content-security-policy", web::CSP))
        .layer(hdr("x-content-type-options", "nosniff"))
        .layer(hdr("referrer-policy", "no-referrer"))
        .layer(hdr("x-frame-options", "DENY"))
        .layer(hdr(
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ))
        .layer(hdr("cross-origin-opener-policy", "same-origin"))
        .layer(hdr("strict-transport-security", "max-age=31536000"))
}

/// Serve HTTP(S) on an already-bound listener.
pub async fn serve_http(
    st: State,
    listener: TcpListener,
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
) -> anyhow::Result<()> {
    let app = app(st);
    match tls_cfg {
        None => {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<ClientAddr>(),
            )
            .await?
        }
        Some(cfg) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            axum::serve(
                TlsListener {
                    inner: listener,
                    acceptor,
                },
                app.into_make_service_with_connect_info::<ClientAddr>(),
            )
            .await?
        }
    }
    Ok(())
}

/// An `axum::serve::Listener` that terminates TLS.
pub struct TlsListener {
    inner: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (sock, addr) = match self.inner.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("http accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            match tokio::time::timeout(Duration::from_secs(10), self.acceptor.accept(sock)).await {
                Ok(Ok(s)) => return (s, addr),
                Ok(Err(e)) => tracing::debug!(%addr, "tls handshake failed: {e}"),
                Err(_) => tracing::debug!(%addr, "tls handshake timeout"),
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

async fn acme_challenge(
    axum::extract::State(st): axum::extract::State<State>,
    axum::extract::Path(token): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match crate::acme::challenge_response(&st.acme_challenges, &token) {
        Some(k) => ([("content-type", "application/octet-stream")], k).into_response(),
        None => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

/// Plain HTTP: ACME challenges, everything else redirects to HTTPS.
async fn redirect_server(listener: TcpListener, st: State) -> anyhow::Result<()> {
    use axum::extract::OriginalUri;
    use axum::response::Redirect;
    let host = st.cfg.hostname.clone();
    let app = Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            axum::routing::get(acme_challenge).with_state(st),
        )
        .fallback(move |OriginalUri(uri): OriginalUri| {
            let host = host.clone();
            async move {
                let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                Redirect::permanent(&format!("https://{host}{pq}"))
            }
        });
    axum::serve(listener, app).await?;
    Ok(())
}

async fn prune_replication(st: &AppState) -> crate::error::Result<()> {
    let days = st
        .repl
        .as_ref()
        .map(|r| r.cfg.log_retention_days as i64)
        .unwrap_or(30);
    crate::replication::prune(&st.db, st.repl.is_some(), days).await
}

/// Serve the replication endpoints on their own listener.
pub async fn serve_replication(
    st: State,
    listener: TcpListener,
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
) -> anyhow::Result<()> {
    let app = crate::replication::server::router(st);
    match tls_cfg {
        None => axum::serve(listener, app).await?,
        Some(cfg) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            axum::serve(
                TlsListener {
                    inner: listener,
                    acceptor,
                },
                app,
            )
            .await?
        }
    }
    Ok(())
}

/// Run everything until a listener fails.
pub async fn run(st: State) -> anyhow::Result<()> {
    let resolver = match (&st.cfg.tls, &st.cfg.acme) {
        (Some(t), _) => Some(tls::ReloadingResolver::new(t.cert.clone(), t.key.clone())?),
        (None, Some(_)) => {
            let dir = st.cfg.acme_dir();
            Some(tls::ReloadingResolver::new_acme(
                dir.join("cert.pem"),
                dir.join("key.pem"),
                &st.cfg.acme_domains(),
            )?)
        }
        (None, None) => None,
    };
    if let Some(r) = &resolver {
        let _ = st.tls.set(r.clone());
    }
    let http_tls = if st.cfg.http.tls {
        resolver
            .clone()
            .map(|r| tls::server_config(r, &[b"h2", b"http/1.1"]))
    } else {
        None
    };
    let smtp_tls = resolver.map(|r| tokio_rustls::TlsAcceptor::from(tls::server_config(r, &[])));

    let http_listener = TcpListener::bind(st.cfg.http.listen)
        .await
        .with_context(|| format!("binding {}", st.cfg.http.listen))?;
    tracing::info!(
        "web + API listening on {}{}",
        if http_tls.is_some() {
            "https://"
        } else {
            "http://"
        },
        st.cfg.http.listen
    );

    let mut tasks = tokio::task::JoinSet::new();
    if let Some(addr) = st.cfg.smtp.listen {
        let l = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding SMTP {addr}"))?;
        tracing::info!(
            "SMTP (MX) listening on {addr}{}",
            if smtp_tls.is_some() {
                " with STARTTLS"
            } else {
                " WITHOUT TLS"
            }
        );
        let st2 = st.clone();
        tasks.spawn(async move {
            smtp::inbound::run(st2, l, smtp_tls).await;
            Ok(())
        });
    }
    if let Some(l) = st.cfg.lmtp.clone() {
        let listener = TcpListener::bind(l.listen)
            .await
            .with_context(|| format!("binding LMTP {}", l.listen))?;
        tracing::info!("LMTP listening on {}", l.listen);
        let st2 = st.clone();
        tasks.spawn(async move {
            smtp::lmtp::run(st2, listener).await;
            Ok(())
        });
    }
    if let Some(addr) = st.cfg.redirect_listen() {
        let l = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding HTTP {addr}"))?;
        tracing::info!("HTTP (redirect + ACME challenges) listening on {addr}");
        tasks.spawn(redirect_server(l, st.clone()));
    }
    if let (Some(_), Some(r)) = (&st.cfg.acme, st.tls.get()) {
        let (st2, r) = (st.clone(), r.clone());
        tasks.spawn(async move {
            crate::acme::run(st2, r).await;
            Ok(())
        });
    }
    let st2 = st.clone();
    tasks.spawn(async move {
        smtp::outbound::worker(st2).await;
        Ok(())
    });
    let st2 = st.clone();
    tasks.spawn(async move {
        crate::scheduled::worker(st2).await;
        Ok(())
    });
    if let Some(m) = &st.cfg.metrics {
        let l = TcpListener::bind(m.listen)
            .await
            .with_context(|| format!("binding metrics {}", m.listen))?;
        tracing::info!(
            "Prometheus metrics on http://{}/metrics{}",
            m.listen,
            if m.token.is_some() {
                " (bearer token)"
            } else {
                ""
            }
        );
        tasks.spawn(crate::metrics::serve(st.clone(), l));
    }
    if let Some(r) = &st.repl {
        let l = TcpListener::bind(r.cfg.listen)
            .await
            .with_context(|| format!("binding replication {}", r.cfg.listen))?;
        let tls = if r.cfg.tls {
            Some(
                st.tls
                    .get()
                    .cloned()
                    .map(|res| tls::server_config(res, &[b"http/1.1"]))
                    .context("replication.tls needs a certificate")?,
            )
        } else {
            None
        };
        tracing::info!(
            "replication listening on {} (node {}, peer {})",
            r.cfg.listen,
            r.cfg.node_id,
            r.cfg.peer_url
        );
        tasks.spawn(serve_replication(st.clone(), l, tls));
        let st2 = st.clone();
        tasks.spawn(async move {
            crate::replication::peer::run(st2).await;
            Ok(())
        });
    }
    let st2 = st.clone();
    tasks.spawn(async move {
        let _ = prune_replication(&st2).await;
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            if let Err(e) = prune_replication(&st2).await {
                tracing::warn!("pruning the replication log: {e}");
            }
            match crate::masked::sweep_pending(&st2.db).await {
                Ok(n) if n > 0 => tracing::info!("deleted {n} unused pending masked addresses"),
                Ok(_) => {}
                Err(e) => tracing::warn!("sweeping masked addresses: {e}"),
            }
            match crate::external::sweep(&st2).await {
                Ok(n) if n > 0 => tracing::info!("deleted {n} expired password-protected messages"),
                Ok(_) => {}
                Err(e) => tracing::warn!("sweeping password-protected messages: {e}"),
            }
            if let Err(e) = crate::items::prune(&st2.db).await {
                tracing::warn!("pruning deleted items: {e}");
            }
            if let Err(e) = crate::autoreply::prune(&st2.db).await {
                tracing::warn!("pruning auto-reply records: {e}");
            }
            let days = st2.cfg.dmarc_reports.retention_days;
            if let Err(e) = crate::dmarc_reports::prune(&st2.db, days).await {
                tracing::warn!("pruning DMARC reports: {e}");
            }
        }
    });
    let st2 = st.clone();
    tasks.spawn(async move {
        crate::reminders::run(st2).await;
        Ok(())
    });
    let st2 = st.clone();
    tasks.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            if let Err(e) = crate::store::prune_tombstones(&st2.db, 90).await {
                tracing::warn!("pruning: {e}");
            }
            let _ = sqlx::query("DELETE FROM send_log WHERE sent_at < ?")
                .bind(crate::util::now() - 86400)
                .execute(&st2.db)
                .await;
            let _ = sqlx::query("DELETE FROM invites WHERE expires_at < ?")
                .bind(crate::util::now())
                .execute(&st2.db)
                .await;
        }
    });
    tasks.spawn(serve_http(st.clone(), http_listener, http_tls));

    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
