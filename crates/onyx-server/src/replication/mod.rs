//! Two-node active-active replication.
//!
//! Every change is written to `repl_log` in the same transaction as the
//! change itself. Each node pulls the other's log over HTTPS (see `peer`
//! and `server`), applies the operations (`apply`) and remembers how far it
//! got. Rows are identified by guids; conflicts are settled by a hybrid
//! logical clock (last writer wins), and a delete always wins.
//!
//! What replicates: accounts (keys, password hash, aliases, 2FA, passkeys, recovery
//! codes, preferences, pending signup links, allowed senders, catch-all
//! domains), contacts, learned keys, calendars, push subscriptions,
//! masked addresses,
//! mailboxes and messages (the
//! encrypted blobs are fetched by hash). What does not: sessions (sign in
//! again after a fail-over), the outbound queue (each node delivers what it
//! accepted) and rate-limit counters.

pub mod apply;
pub mod peer;
pub mod server;
pub mod snapshot;

use std::sync::atomic::{AtomicI64, Ordering};

use onyx_proto::B64;
use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::Result;
use crate::util::now;

// ---------- runtime ----------

/// Replication settings and the shared key, when `[replication]` is set.
pub struct Runtime {
    pub cfg: crate::config::ReplicationConfig,
    pub key: Vec<u8>,
    /// Client for the peer (long timeout for long-polling).
    pub http: reqwest::Client,
}

/// Read the shared key: 64 hex characters.
pub fn read_key(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "reading the replication key {} (create it with `onyx-server replication init`)",
            path.display()
        )
    })?;
    let key = hex::decode(text.trim()).context("the replication key is not hex")?;
    anyhow::ensure!(key.len() >= 32, "the replication key is too short");
    Ok(key)
}

/// Write a new random key unless one exists. Returns false if it existed.
pub fn create_key(path: &std::path::Path) -> anyhow::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(
        path,
        format!("{}\n", hex::encode(rand::random::<[u8; 32]>())),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(true)
}

pub fn load_runtime(cfg: &crate::config::Config) -> anyhow::Result<Option<Runtime>> {
    let Some(r) = &cfg.replication else {
        return Ok(None);
    };
    set_node(&r.node_id);
    let key = read_key(&cfg.replication_key_path())?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("OnyxMail-replication/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(120))
        .build()?;
    Ok(Some(Runtime {
        cfg: r.clone(),
        key,
        http,
    }))
}

/// Replication state for the admin overview and `replication status`.
pub async fn status(st: &crate::state::AppState) -> Result<Option<onyx_proto::ReplicationStatus>> {
    let Some(rt) = &st.repl else {
        return Ok(None);
    };
    let db = &st.db;
    let last_contact = get_state_i64(db, key::LAST_CONTACT).await?;
    let pulled_at = get_state_i64(db, key::PEER_PULLED_AT).await?;
    let our_head = server::head(db).await?;
    let err = get_state(db, key::LAST_ERROR)
        .await?
        .filter(|e| !e.is_empty());
    let recent = |t: i64| t > 0 && now() - t < 120;
    Ok(Some(onyx_proto::ReplicationStatus {
        node_id: rt.cfg.node_id.clone(),
        peer_url: rt.cfg.peer_url.clone(),
        connected: recent(last_contact) && err.is_none(),
        last_contact: (last_contact > 0).then_some(last_contact),
        peer_pulled_at: (pulled_at > 0).then_some(pulled_at),
        behind: (get_state_i64(db, key::PEER_HEAD).await?
            - get_state_i64(db, key::PEER_CURSOR).await?)
            .max(0),
        unsent: (our_head - get_state_i64(db, key::PEER_ACKED).await?).max(0),
        conflicts: get_state_i64(db, key::CONFLICTS).await?,
        last_error: err,
    }))
}

// ---------- hybrid logical clock ----------

static LAST_HLC: AtomicI64 = AtomicI64::new(0);
static NODE_BIT: AtomicI64 = AtomicI64::new(0);

/// Set this node's identity: node "b" gets odd clock values, every other
/// node even ones, so the two nodes never produce the same value.
pub fn set_node(node_id: &str) {
    NODE_BIT.store(i64::from(node_id == "b"), Ordering::Relaxed);
}

/// A new clock value, greater than any seen before (local or from the peer).
/// Microsecond wall time, shifted left one bit for the node bit.
pub fn hlc_now() -> i64 {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
        << 1;
    let node = NODE_BIT.load(Ordering::Relaxed);
    let mut last = LAST_HLC.load(Ordering::Relaxed);
    loop {
        let next = (wall.max(last + 2) & !1) | node;
        let next = if next <= last { next + 2 } else { next };
        match LAST_HLC.compare_exchange_weak(last, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(cur) => last = cur,
        }
    }
}

/// Take a clock value from the peer into account.
pub fn hlc_observe(remote: i64) {
    LAST_HLC.fetch_max(remote, Ordering::Relaxed);
}

pub fn new_guid() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// Guid of a user's system mailbox: derived, so both nodes agree.
pub fn role_mailbox_guid(user_guid: &str, role: &str) -> String {
    format!("{user_guid}-{role}")
}

// ---------- operations ----------

/// Everything about an account that replicates, sent whole on every change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UserState {
    pub guid: String,
    pub hlc: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub salt: Option<B64>,
    pub kdf_m: Option<i64>,
    pub kdf_t: Option<i64>,
    pub kdf_p: Option<i64>,
    pub auth_hash: Option<String>,
    pub public_key: Option<B64>,
    pub fingerprint: Option<String>,
    pub locked_key: Option<B64>,
    pub is_admin: bool,
    pub disabled: bool,
    pub prefs: String,
    pub totp_secret: Option<B64>,
    pub totp_pending: Option<B64>,
    pub totp_last_step: i64,
    pub created_at: i64,
    pub aliases: Vec<String>,
    pub recovery_codes: Vec<String>,
    /// Pending signup links: (token hash, expiry).
    pub invites: Vec<(String, i64)>,
    /// Always-accepted sender patterns.
    #[serde(default)]
    pub allow_senders: Vec<String>,
    /// Domains whose catch-all this account is.
    #[serde(default)]
    pub catchall: Vec<String>,
    /// Own storage quota (None: the server default).
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    /// Vacation auto-reply settings, once saved.
    #[serde(default)]
    pub autoreply: Option<onyx_proto::AutoReply>,
    /// Server filter rules (JSON).
    #[serde(default = "empty_list")]
    pub filter_rules: String,
    /// Client filter rules, encrypted to the user.
    #[serde(default)]
    pub client_rules: Option<B64>,
    /// Passkeys (second factor).
    #[serde(default)]
    pub passkeys: Vec<PasskeyState>,
}

/// A registered passkey. On apply the higher sign count wins, so a used
/// counter never goes back.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, sqlx::FromRow)]
pub struct PasskeyState {
    pub cred_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub alg: i64,
    pub sign_count: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used: Option<i64>,
}

fn empty_list() -> String {
    "[]".into()
}

/// A masked address, sent whole on every change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaskedPut {
    /// Owner's guid.
    pub user: String,
    #[serde(flatten)]
    pub row: crate::masked::MaskedRow,
}

/// A contact, sent whole on every change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContactPut {
    /// Owner's guid.
    pub user: String,
    #[serde(flatten)]
    pub row: crate::contacts::ContactRow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MsgInsert {
    pub guid: String,
    pub user: String,
    pub mailbox: String,
    pub flags: Vec<String>,
    pub size: i64,
    pub received_at: i64,
    pub blob: String,
    pub summary: B64,
    pub hlc: i64,
    /// Clock of the last flag change / move when it differs from `hlc`
    /// (snapshots of older messages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags_hlc: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_hlc: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Op {
    UserState(Box<UserState>),
    /// The account was deleted.
    UserDelete {
        guid: String,
        hlc: i64,
    },
    /// The account was reset by an administrator: all its mail is gone.
    UserReset {
        guid: String,
        hlc: i64,
    },
    MailboxCreate {
        guid: String,
        user: String,
        name: String,
        hlc: i64,
    },
    MailboxRename {
        guid: String,
        name: String,
        hlc: i64,
    },
    MailboxDelete {
        guid: String,
        hlc: i64,
    },
    MsgInsert(Box<MsgInsert>),
    MsgFlags {
        guid: String,
        flags: Vec<String>,
        hlc: i64,
    },
    MsgMove {
        guid: String,
        mailbox: String,
        hlc: i64,
    },
    MsgDelete {
        guid: String,
        hlc: i64,
    },
    ContactPut(Box<ContactPut>),
    MaskedPut(Box<MaskedPut>),
    ContactDelete {
        guid: String,
        hlc: i64,
    },
    /// A learned key, calendar, event or push subscription; empty data
    /// means it was deleted.
    ItemPut(Box<crate::items::ItemPut>),
    /// A password-protected message for outside recipients.
    ExternalPut(Box<crate::external::ExternalPut>),
    ExternalDelete {
        guid: String,
        hlc: i64,
    },
}

impl Op {
    pub fn kind(&self) -> &'static str {
        match self {
            Op::UserState(_) => "user_state",
            Op::UserDelete { .. } => "user_delete",
            Op::UserReset { .. } => "user_reset",
            Op::MailboxCreate { .. } => "mailbox_create",
            Op::MailboxRename { .. } => "mailbox_rename",
            Op::MailboxDelete { .. } => "mailbox_delete",
            Op::MsgInsert(_) => "msg_insert",
            Op::MsgFlags { .. } => "msg_flags",
            Op::MsgMove { .. } => "msg_move",
            Op::MsgDelete { .. } => "msg_delete",
            Op::ContactPut(_) => "contact_put",
            Op::MaskedPut(_) => "masked_put",
            Op::ContactDelete { .. } => "contact_delete",
            Op::ItemPut(_) => "item_put",
            Op::ExternalPut(_) => "external_put",
            Op::ExternalDelete { .. } => "external_delete",
        }
    }

    pub fn hlc(&self) -> i64 {
        match self {
            Op::UserState(u) => u.hlc,
            Op::ContactPut(c) => c.row.hlc,
            Op::MaskedPut(m) => m.row.hlc,
            Op::ItemPut(i) => i.item.hlc,
            Op::ExternalPut(e) => e.hlc,
            Op::MsgInsert(m) => m
                .hlc
                .max(m.flags_hlc.unwrap_or(0))
                .max(m.place_hlc.unwrap_or(0)),
            Op::UserDelete { hlc, .. }
            | Op::UserReset { hlc, .. }
            | Op::MailboxCreate { hlc, .. }
            | Op::MailboxRename { hlc, .. }
            | Op::MailboxDelete { hlc, .. }
            | Op::MsgFlags { hlc, .. }
            | Op::MsgMove { hlc, .. }
            | Op::MsgDelete { hlc, .. }
            | Op::ContactDelete { hlc, .. }
            | Op::ExternalDelete { hlc, .. } => *hlc,
        }
    }
}

/// One entry of the log as served to the peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggedOp {
    pub seq: i64,
    pub op: Op,
}

/// Answer of `GET /repl/ops`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsPage {
    pub ops: Vec<LoggedOp>,
    /// Highest sequence number in the log right now.
    pub head: i64,
}

// ---------- logging ----------

/// Append an operation to the log. Call inside the transaction that made
/// the change.
pub async fn log(conn: &mut SqliteConnection, op: &Op) -> Result<()> {
    sqlx::query("INSERT INTO repl_log (hlc, kind, payload, created_at) VALUES (?, ?, ?, ?)")
        .bind(op.hlc())
        .bind(op.kind())
        .bind(serde_json::to_string(op).expect("ops serialize"))
        .bind(now())
        .execute(conn)
        .await?;
    Ok(())
}

/// Read the replicable state of an account.
pub async fn user_state(conn: &mut SqliteConnection, user_id: i64) -> Result<Option<UserState>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        guid: String,
        state_hlc: i64,
        username: String,
        display_name: Option<String>,
        salt: Option<Vec<u8>>,
        kdf_m: Option<i64>,
        kdf_t: Option<i64>,
        kdf_p: Option<i64>,
        auth_hash: Option<String>,
        public_key: Option<Vec<u8>>,
        fingerprint: Option<String>,
        locked_key: Option<Vec<u8>>,
        is_admin: bool,
        disabled: bool,
        prefs: String,
        totp_secret: Option<Vec<u8>>,
        totp_pending: Option<Vec<u8>>,
        totp_last_step: i64,
        created_at: i64,
        quota_bytes: Option<i64>,
        filter_rules: String,
        client_rules: Option<Vec<u8>>,
    }
    let Some(r): Option<Row> = sqlx::query_as(
        "SELECT guid, state_hlc, username, display_name, salt, kdf_m, kdf_t, kdf_p, auth_hash, public_key,
                fingerprint, locked_key, is_admin, disabled, prefs, totp_secret, totp_pending, totp_last_step, created_at,
                quota_bytes, filter_rules, client_rules
         FROM users WHERE id = ?",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let aliases: Vec<String> =
        sqlx::query_scalar("SELECT address FROM aliases WHERE user_id = ? ORDER BY address")
            .bind(user_id)
            .fetch_all(&mut *conn)
            .await?;
    let recovery_codes: Vec<String> = sqlx::query_scalar(
        "SELECT code_hash FROM recovery_codes WHERE user_id = ? ORDER BY code_hash",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    let invites: Vec<(String, i64)> = sqlx::query_as(
        "SELECT token_hash, expires_at FROM invites WHERE user_id = ? ORDER BY token_hash",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    let allow_senders: Vec<String> =
        sqlx::query_scalar("SELECT pattern FROM sender_allow WHERE user_id = ? ORDER BY pattern")
            .bind(user_id)
            .fetch_all(&mut *conn)
            .await?;
    let autoreply = crate::autoreply::load(&mut *conn, user_id).await?;
    let catchall: Vec<String> =
        sqlx::query_scalar("SELECT domain FROM catchall WHERE user_id = ? ORDER BY domain")
            .bind(user_id)
            .fetch_all(&mut *conn)
            .await?;
    let passkeys: Vec<PasskeyState> = sqlx::query_as(
        "SELECT cred_id, public_key, alg, sign_count, name, created_at, last_used
         FROM webauthn_credentials WHERE user_id = ? ORDER BY cred_id",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Some(UserState {
        guid: r.guid,
        hlc: r.state_hlc,
        username: r.username,
        display_name: r.display_name,
        salt: r.salt.map(B64),
        kdf_m: r.kdf_m,
        kdf_t: r.kdf_t,
        kdf_p: r.kdf_p,
        auth_hash: r.auth_hash,
        public_key: r.public_key.map(B64),
        fingerprint: r.fingerprint,
        locked_key: r.locked_key.map(B64),
        is_admin: r.is_admin,
        disabled: r.disabled,
        prefs: r.prefs,
        totp_secret: r.totp_secret.map(B64),
        totp_pending: r.totp_pending.map(B64),
        totp_last_step: r.totp_last_step,
        created_at: r.created_at,
        aliases,
        recovery_codes,
        invites,
        allow_senders,
        catchall,
        quota_bytes: r.quota_bytes,
        autoreply,
        filter_rules: r.filter_rules,
        client_rules: r.client_rules.map(B64),
        passkeys,
    }))
}

/// Log the current state of an account after a change to it (inside the
/// change's transaction).
pub async fn log_user(conn: &mut SqliteConnection, user_id: i64) -> Result<()> {
    let hlc = hlc_now();
    sqlx::query("UPDATE users SET state_hlc = ? WHERE id = ?")
        .bind(hlc)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    if let Some(u) = user_state(conn, user_id).await? {
        log(conn, &Op::UserState(Box::new(u))).await?;
    }
    Ok(())
}

/// [`log_user`] in a transaction of its own, for changes made outside one.
pub async fn log_user_now(db: &SqlitePool, user_id: i64) -> Result<()> {
    let mut tx = db.begin().await?;
    log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn mark_deleted(conn: &mut SqliteConnection, guid: &str) -> Result<()> {
    sqlx::query("INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) VALUES (?, ?)")
        .bind(guid)
        .bind(now())
        .execute(conn)
        .await?;
    Ok(())
}

// ---------- small persistent state ----------

pub async fn get_state(db: &SqlitePool, key: &str) -> Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT value FROM repl_state WHERE key = ?")
            .bind(key)
            .fetch_optional(db)
            .await?,
    )
}

pub async fn get_state_i64(db: &SqlitePool, key: &str) -> Result<i64> {
    Ok(get_state(db, key)
        .await?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0))
}

pub async fn set_state(conn: &mut SqliteConnection, key: &str, value: &str) -> Result<()> {
    sqlx::query("INSERT OR REPLACE INTO repl_state (key, value) VALUES (?, ?)")
        .bind(key)
        .bind(value)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn add_state_i64(conn: &mut SqliteConnection, key: &str, n: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO repl_state (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + excluded.value",
    )
    .bind(key)
    .bind(n.to_string())
    .execute(conn)
    .await?;
    Ok(())
}

/// Keys of `repl_state`.
pub mod key {
    /// Highest peer log sequence applied here.
    pub const PEER_CURSOR: &str = "peer_cursor";
    /// Highest of our sequence numbers the peer has applied.
    pub const PEER_ACKED: &str = "peer_acked";
    /// Unix time the peer last pulled from us.
    pub const PEER_PULLED_AT: &str = "peer_pulled_at";
    /// Unix time we last reached the peer.
    pub const LAST_CONTACT: &str = "last_contact";
    /// The peer's log head at last contact.
    pub const PEER_HEAD: &str = "peer_head";
    pub const LAST_ERROR: &str = "last_error";
    pub const CONFLICTS: &str = "conflicts";
    /// Our log was pruned up to here without the peer having it: a peer
    /// behind this needs a resync.
    pub const LOG_FLOOR: &str = "log_floor";
}

/// Housekeeping: drop log entries the peer has, or (without replication)
/// all of them; forget old deletions.
pub async fn prune(db: &SqlitePool, enabled: bool, retention_days: i64) -> Result<()> {
    let cutoff = now() - retention_days * 86400;
    let mut tx = db.begin().await?;
    if enabled {
        let acked = {
            let v: Option<String> =
                sqlx::query_scalar("SELECT value FROM repl_state WHERE key = ?")
                    .bind(key::PEER_ACKED)
                    .fetch_optional(&mut *tx)
                    .await?;
            v.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
        };
        sqlx::query("DELETE FROM repl_log WHERE seq <= ?")
            .bind(acked)
            .execute(&mut *tx)
            .await?;
        // Entries the peer never fetched, kept for `retention_days`.
        let dropped: Option<i64> =
            sqlx::query_scalar("SELECT MAX(seq) FROM repl_log WHERE created_at < ?")
                .bind(cutoff)
                .fetch_one(&mut *tx)
                .await?;
        if let Some(seq) = dropped {
            sqlx::query("DELETE FROM repl_log WHERE seq <= ?")
                .bind(seq)
                .execute(&mut *tx)
                .await?;
            set_state(&mut tx, key::LOG_FLOOR, &seq.to_string()).await?;
        }
    } else {
        sqlx::query("DELETE FROM repl_log")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM repl_deleted WHERE deleted_at < ?")
        .bind(cutoff.min(now() - 90 * 86400))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_is_monotonic_and_carries_the_node() {
        set_node("b");
        let a = hlc_now();
        let b = hlc_now();
        assert!(b > a);
        assert_eq!(a & 1, 1);
        hlc_observe(b + 1_000_000);
        let c = hlc_now();
        assert!(c > b + 1_000_000);
        assert_eq!(c & 1, 1);
        set_node("a");
        assert_eq!(hlc_now() & 1, 0);
    }

    #[test]
    fn ops_round_trip() {
        let op = Op::MsgFlags {
            guid: "g".into(),
            flags: vec!["\\Seen".into()],
            hlc: 42,
        };
        let s = serde_json::to_string(&op).unwrap();
        assert!(s.contains("\"kind\":\"msg_flags\""));
        assert_eq!(serde_json::from_str::<Op>(&s).unwrap(), op);
    }
}
