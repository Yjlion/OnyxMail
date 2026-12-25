use std::sync::Arc;

use sqlx::SqlitePool;

use crate::blobs::BlobStore;
use crate::config::Config;
use crate::dkim::DkimKeys;
use crate::events::Events;

pub struct AppState {
    pub cfg: Config,
    pub db: SqlitePool,
    pub blobs: BlobStore,
    pub events: Events,
    /// 32-byte server secret: queue sealing key and fake-salt HMAC key.
    pub secret: [u8; 32],
    pub dkim: Option<DkimKeys>,
    /// DNS-based mail authentication + MX lookups. `None` disables DNS
    /// (tests, or `verify_auth = false` with a relay).
    pub authenticator: Option<mail_auth::MessageAuthenticator>,
    pub http: reqwest::Client,
    /// Wakes the outbound queue worker.
    pub queue_notify: tokio::sync::Notify,
    /// Wakes the scheduled-send worker.
    pub schedule_notify: tokio::sync::Notify,
    pub login_limiter: crate::ratelimit::Limiter,
    /// Fetches of password-protected messages, per IP.
    pub external_limiter: crate::ratelimit::Limiter,
    /// Passkey challenges already answered on this node.
    pub webauthn_used: crate::webauthn::Used,
    /// Answers of key lookups for outside addresses.
    pub key_cache: crate::api::KeyCache,
    /// Notifications to browsers, unless turned off.
    pub push: Option<Arc<crate::push::Pusher>>,
    /// Pending ACME HTTP-01 challenges.
    pub acme_challenges: crate::acme::Challenges,
    /// The TLS certificate resolver, once listeners are running.
    pub tls: std::sync::OnceLock<Arc<crate::tls::ReloadingResolver>>,
    pub started_at: i64,
    /// Two-node replication, when configured.
    pub repl: Option<crate::replication::Runtime>,
}

pub type State = Arc<AppState>;
