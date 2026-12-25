use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};

use crate::state::State;

pub(crate) mod account;
mod admin;
mod calendars;
mod contacts;
mod external;
mod keys;
mod masked;
mod passkeys;
mod peer_keys;
mod push;

pub use keys::KeyCache;

/// WKD hash of a local part (exposed for tests and tooling).
pub fn wkd_hash_for_tests(local: &str) -> String {
    keys::wkd_hash(local)
}
pub(crate) mod mail;
pub(crate) mod send;

pub fn router(st: State) -> Router {
    let limit = st.cfg.limits.max_message_size * 4 + 1024 * 1024;
    let api = Router::new()
        .route("/info", get(account::info))
        .route("/auth/prelogin", post(account::prelogin))
        .route("/auth/invite/{token}", get(account::invite_info))
        .route("/auth/signup", post(account::signup))
        .route("/auth/login", post(account::login))
        .route("/auth/second-factor", post(account::second_factor_options))
        .route("/auth/logout", post(account::logout))
        .route("/auth/password", post(account::change_password))
        .route("/account", get(account::account))
        .route("/account/prefs", axum::routing::put(account::set_prefs))
        .route("/account/usage", get(account::usage))
        .route(
            "/filters",
            get(account::get_filters).put(account::set_filters),
        )
        .route(
            "/account/client-rules",
            get(account::get_client_rules).put(account::set_client_rules),
        )
        .route(
            "/account/autoreply",
            get(account::get_autoreply).put(account::set_autoreply),
        )
        .route("/auth/totp/setup", post(account::totp_setup))
        .route("/auth/totp/enable", post(account::totp_enable))
        .route("/auth/totp/disable", post(account::totp_disable))
        .route(
            "/auth/recovery-codes",
            post(account::regenerate_recovery_codes),
        )
        .route("/auth/webauthn", get(passkeys::list))
        .route("/auth/webauthn/challenge", post(passkeys::challenge))
        .route(
            "/auth/webauthn/register/start",
            post(passkeys::register_start),
        )
        .route(
            "/auth/webauthn/register/finish",
            post(passkeys::register_finish),
        )
        .route(
            "/auth/webauthn/{id}",
            axum::routing::patch(passkeys::rename).delete(passkeys::remove),
        )
        .route(
            "/aliases",
            get(account::list_aliases).post(account::add_alias),
        )
        .route(
            "/aliases/{address}",
            axum::routing::delete(account::delete_alias),
        )
        .route("/contacts", get(contacts::list).post(contacts::create))
        .route(
            "/contacts/{id}",
            get(contacts::get)
                .put(contacts::update)
                .delete(contacts::delete),
        )
        .route(
            "/allowlist",
            get(contacts::allow_list).post(contacts::allow_add),
        )
        .route("/allowlist/{pattern}", delete(contacts::allow_delete))
        .route("/masked", get(masked::list).post(masked::create))
        .route("/masked/{id}", axum::routing::patch(masked::update))
        .route("/keys/lookup", get(keys::lookup))
        .route("/calendars", get(calendars::list))
        .route(
            "/calendars/{id}",
            axum::routing::put(calendars::put).delete(calendars::delete),
        )
        .route(
            "/calendars/{id}/events",
            get(calendars::events).post(calendars::change_events),
        )
        .route("/push/key", get(push::key))
        .route("/push/subscriptions", get(push::list).post(push::subscribe))
        .route(
            "/push/subscriptions/{id}",
            axum::routing::delete(push::remove),
        )
        .route("/peer-keys", get(peer_keys::list))
        .route(
            "/peer-keys/{tag}",
            get(peer_keys::get)
                .put(peer_keys::put)
                .delete(peer_keys::delete),
        )
        .route(
            "/mailboxes",
            get(mail::list_mailboxes).post(mail::create_mailbox),
        )
        .route(
            "/mailboxes/{id}",
            axum::routing::patch(mail::rename_mailbox).delete(mail::delete_mailbox),
        )
        .route("/mailboxes/{id}/messages", get(mail::list_messages))
        .route("/messages", post(mail::append))
        .route(
            "/messages/{id}",
            get(mail::get_message)
                .patch(mail::update_message)
                .delete(mail::delete_message),
        )
        .route("/messages/{id}/body", get(mail::get_body))
        .route("/messages/{id}/copy", post(mail::copy_message))
        .route("/changes", get(mail::changes))
        .route("/events", get(mail::events))
        .route("/send", post(send::send))
        .route("/scheduled", get(send::list_scheduled))
        .route("/external", get(external::list).post(external::create))
        .route("/external/{id}", delete(external::revoke))
        .route("/secure/{token}", get(external::open))
        .route(
            "/scheduled/{id}",
            delete(send::cancel_scheduled).patch(send::reschedule),
        )
        .route("/admin/overview", get(admin::overview))
        .route("/admin/dns", get(admin::dns))
        .route(
            "/admin/catchall",
            get(admin::catchall).put(admin::set_catchall),
        )
        .route("/admin/catchall/{domain}", delete(admin::clear_catchall))
        .route("/admin/users", get(admin::users).post(admin::add_user))
        .route("/admin/users/{id}", delete(admin::delete_user))
        .route(
            "/admin/users/{id}/quota",
            axum::routing::put(admin::set_quota),
        )
        .route("/admin/users/{id}/{action}", post(admin::user_action))
        .route("/admin/queue", get(admin::queue))
        .route("/admin/queue/retry", post(admin::queue_retry))
        .route("/admin/queue/{id}", delete(admin::queue_delete))
        .route("/admin/dmarc/summary", get(admin::dmarc_summary))
        .route("/admin/dmarc/reports", get(admin::dmarc_reports))
        .route("/admin/dmarc/reports/{id}", get(admin::dmarc_report))
        .route("/admin/dmarc/failures", get(admin::dmarc_failures))
        .layer(DefaultBodyLimit::max(limit));
    Router::new()
        .nest(onyx_proto::API_PREFIX, api)
        .route("/.well-known/openpgpkey/policy", get(keys::wkd_policy))
        .route("/.well-known/openpgpkey/hu/{hash}", get(keys::wkd_direct))
        .route(
            "/.well-known/openpgpkey/{domain}/policy",
            get(keys::wkd_policy),
        )
        .route(
            "/.well-known/openpgpkey/{domain}/hu/{hash}",
            get(keys::wkd_advanced),
        )
        .with_state(st)
}

/// Extractor: the peer address if the server was started with connect info.
pub struct Peer(pub Option<std::net::SocketAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Peer(
            parts
                .extensions
                .get::<axum::extract::ConnectInfo<crate::server::ClientAddr>>()
                .map(|c| c.0.0),
        ))
    }
}

/// Client IP for rate limiting.
pub(crate) fn client_ip(
    st: &crate::state::AppState,
    headers: &axum::http::HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    if st.cfg.http.trust_proxy
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
    {
        return ip.trim().to_string();
    }
    peer.map(|p| p.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}
