//! Prometheus metrics (`[metrics]`): counters kept in memory since the
//! server started, and gauges read from the database when scraped. Served
//! on a listener of its own, never on the public web port. Nothing here
//! names users or addresses.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::state::{AppState, State};
use crate::util::now;

/// A counter that only goes up.
pub struct Counter(AtomicU64);

impl Counter {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    pub fn inc(&self) {
        self.add(1);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Outbound recipients delivered to another server.
pub static OUT_DELIVERED: Counter = Counter::new();
/// Outbound recipients deferred (will be retried).
pub static OUT_TEMPFAIL: Counter = Counter::new();
/// Outbound recipients refused for good (or given up on).
pub static OUT_PERMFAIL: Counter = Counter::new();
/// Bounce messages sent back to local senders.
pub static BOUNCES: Counter = Counter::new();
/// Inbound copies stored in an inbox (or a folder chosen by a filter).
pub static IN_DELIVERED: Counter = Counter::new();
/// Inbound copies filed as spam.
pub static IN_SPAM: Counter = Counter::new();
/// Inbound recipients or messages refused (unknown user, DMARC, full mailbox).
pub static IN_REJECTED: Counter = Counter::new();
/// Messages sent by local users through the API.
pub static SENT: Counter = Counter::new();

struct Out(String);

impl Out {
    fn metric(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }
    fn value(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        let _ = if labels.is_empty() {
            writeln!(self.0, "{name} {v}")
        } else {
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
                .collect();
            writeln!(self.0, "{name}{{{}}} {v}", l.join(","))
        };
    }
    fn one(&mut self, name: &str, kind: &str, help: &str, v: impl std::fmt::Display) {
        self.metric(name, kind, help);
        self.value(name, &[], v);
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// The whole exposition, in the Prometheus text format.
pub async fn render(st: &AppState) -> crate::error::Result<String> {
    let db = &st.db;
    let mut o = Out(String::new());
    o.metric("onyx_build_info", "gauge", "Version of the running server.");
    o.value(
        "onyx_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );
    o.one(
        "onyx_start_time_seconds",
        "gauge",
        "Unix time the server started.",
        st.started_at,
    );

    let (active, invited, disabled): (i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(disabled = 0 AND public_key IS NOT NULL), 0),
                COALESCE(SUM(disabled = 0 AND public_key IS NULL), 0),
                COALESCE(SUM(disabled = 1), 0) FROM users",
    )
    .fetch_one(db)
    .await?;
    o.metric("onyx_users", "gauge", "Accounts by state.");
    o.value("onyx_users", &[("state", "active")], active);
    o.value("onyx_users", &[("state", "invited")], invited);
    o.value("onyx_users", &[("state", "disabled")], disabled);

    let (messages, bytes): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM messages")
            .fetch_one(db)
            .await?;
    o.one("onyx_messages", "gauge", "Stored messages.", messages);
    o.one(
        "onyx_storage_bytes",
        "gauge",
        "Bytes of encrypted mail stored.",
        bytes,
    );

    let (queued, deferred, oldest): (i64, i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(attempts > 0), 0), MIN(created_at) FROM outbound",
    )
    .fetch_one(db)
    .await?;
    o.one(
        "onyx_queue_messages",
        "gauge",
        "Outbound messages waiting for delivery (one per destination domain).",
        queued,
    );
    o.one(
        "onyx_queue_deferred_messages",
        "gauge",
        "Queued outbound messages that failed at least once.",
        deferred,
    );
    o.one(
        "onyx_queue_oldest_age_seconds",
        "gauge",
        "Age of the oldest queued outbound message (0 when the queue is empty).",
        oldest.map_or(0, |t| (now() - t).max(0)),
    );
    o.one(
        "onyx_scheduled_messages",
        "gauge",
        "Messages held for scheduled or undoable sending.",
        scheduled(db).await,
    );

    o.metric(
        "onyx_outbound_deliveries_total",
        "counter",
        "Outbound delivery attempts per recipient, by result.",
    );
    for (r, c) in [
        ("delivered", &OUT_DELIVERED),
        ("tempfail", &OUT_TEMPFAIL),
        ("permfail", &OUT_PERMFAIL),
    ] {
        o.value("onyx_outbound_deliveries_total", &[("result", r)], c.get());
    }
    o.one(
        "onyx_bounces_total",
        "counter",
        "Bounce messages returned to local senders.",
        BOUNCES.get(),
    );
    o.one(
        "onyx_sent_messages_total",
        "counter",
        "Messages sent by local users.",
        SENT.get(),
    );
    o.metric(
        "onyx_inbound_messages_total",
        "counter",
        "Inbound mail per recipient: stored, filed as spam, or refused.",
    );
    for (r, c) in [
        ("delivered", &IN_DELIVERED),
        ("spam", &IN_SPAM),
        ("rejected", &IN_REJECTED),
    ] {
        o.value("onyx_inbound_messages_total", &[("result", r)], c.get());
    }

    if let Some((expires, names)) = st.tls.get().and_then(|r| r.details()) {
        o.metric(
            "onyx_tls_cert_expiry_timestamp_seconds",
            "gauge",
            "Unix time the served TLS certificate expires.",
        );
        o.value(
            "onyx_tls_cert_expiry_timestamp_seconds",
            &[("names", &names.join(","))],
            expires,
        );
        o.one(
            "onyx_tls_cert_placeholder",
            "gauge",
            "1 while a temporary certificate is served (ACME still pending).",
            u8::from(st.tls.get().is_some_and(|r| r.is_placeholder())),
        );
    }

    if let Ok(Some(r)) = crate::replication::status(st).await {
        o.one(
            "onyx_replication_up",
            "gauge",
            "1 when the replication peer was reached recently without errors.",
            u8::from(r.connected),
        );
        o.one(
            "onyx_replication_last_contact_timestamp_seconds",
            "gauge",
            "Unix time the peer was last reached (0: never).",
            r.last_contact.unwrap_or(0),
        );
        o.one(
            "onyx_replication_behind_changes",
            "gauge",
            "Changes on the peer not yet applied here.",
            r.behind,
        );
        o.one(
            "onyx_replication_unsent_changes",
            "gauge",
            "Changes here the peer has not applied yet.",
            r.unsent,
        );
        o.one(
            "onyx_replication_conflicts_total",
            "counter",
            "Replication conflicts settled.",
            r.conflicts,
        );
    }
    Ok(o.0)
}

/// Messages waiting in `scheduled_sends`, if that table exists.
async fn scheduled(db: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_sends")
        .fetch_one(db)
        .await
        .unwrap_or(0)
}

/// Constant-time comparison of the bearer token.
fn authorized(st: &AppState, headers: &HeaderMap) -> bool {
    let Some(want) = st.cfg.metrics.as_ref().and_then(|m| m.token.as_deref()) else {
        return true;
    };
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    use sha2::Digest;
    sha2::Sha256::digest(got.as_bytes()) == sha2::Sha256::digest(want.as_bytes())
}

async fn scrape(AxState(st): AxState<State>, headers: HeaderMap) -> Response {
    if !authorized(&st, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "unauthorized\n",
        )
            .into_response();
    }
    match render(&st).await {
        Ok(text) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            text,
        )
            .into_response(),
        Err(e) => {
            tracing::warn!("metrics: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "error\n").into_response()
        }
    }
}

/// `/metrics` (and `/` for convenience).
pub fn router(st: State) -> Router {
    Router::new()
        .route("/metrics", get(scrape))
        .route("/", get(scrape))
        .with_state(st)
}

/// Serve the metrics listener until it fails.
pub async fn serve(st: State, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    axum::serve(listener, router(st)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format() {
        let mut o = Out(String::new());
        o.metric("x_total", "counter", "Things.");
        o.value("x_total", &[("a", "b\"c")], 3);
        o.one("y", "gauge", "Y.", 1.5);
        assert_eq!(
            o.0,
            "# HELP x_total Things.\n# TYPE x_total counter\nx_total{a=\"b\\\"c\"} 3\n# HELP y Y.\n# TYPE y gauge\ny 1.5\n"
        );
    }
}
