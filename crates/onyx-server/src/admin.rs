//! Administration shared by the `onyx-server user|queue|dns` commands and the
//! admin API. Nothing here can read mail: it manages accounts and the queue.

use anyhow::{Context, bail};
use onyx_proto::{AdminUser, CatchAll, DnsRecord, InviteResponse, QueueItem};
use sqlx::SqlitePool;

use crate::config::Config;
use crate::dkim::DkimKeys;
use crate::replication as repl;
use crate::store;
use crate::util::{new_token, normalize_address, now, sha256_hex};

pub const DEFAULT_INVITE_DAYS: i64 = 7;

/// DNS records the operator should publish.
pub fn dns_records(cfg: &Config) -> anyhow::Result<Vec<DnsRecord>> {
    let rec = |name: &str, rtype: &str, value: String, note: Option<&str>| DnsRecord {
        name: name.to_string(),
        rtype: rtype.to_string(),
        value,
        note: note.map(str::to_string),
    };
    let mut out = vec![rec(
        &cfg.hostname,
        "A",
        "<server-ip>".into(),
        Some("this server's public IPv4 address; also set its reverse DNS (PTR) to the hostname"),
    )];
    let keys = if cfg.dkim.enabled {
        Some(DkimKeys::load(&cfg.dkim_dir(), &cfg.dkim.selector)?)
    } else {
        None
    };
    for d in &cfg.domains {
        out.push(rec(d, "MX", format!("10 {}.", cfg.hostname), None));
        let spf = if cfg.relay.is_some() {
            "v=spf1 mx include:<your-relay> -all"
        } else {
            "v=spf1 mx -all"
        };
        out.push(rec(d, "TXT", spf.into(), None));
        out.push(rec(&format!("_dmarc.{d}"), "TXT", dmarc_record(cfg), None));
        // RFC 7489 §7.1: a report address on another domain must agree to
        // receive this domain's reports.
        for a in &cfg.dmarc_reports.addresses {
            if let Some(target) = crate::util::domain_of(a)
                && target != d
            {
                out.push(rec(
                    &format!("{d}._report._dmarc.{target}"),
                    "TXT",
                    "v=DMARC1".into(),
                    Some("lets the DMARC report address receive this domain's reports"),
                ));
            }
        }
        if let Some(k) = &keys {
            for (name, value) in k.dns_records(d)? {
                out.push(rec(&name, "TXT", value, Some("DKIM public key")));
            }
        }
        out.push(rec(
            &format!("openpgpkey.{d}"),
            "CNAME",
            format!("{}.", cfg.hostname),
            Some("optional: lets other mail clients discover your users' OpenPGP keys (WKD)"),
        ));
    }
    Ok(out)
}

fn dmarc_record(cfg: &Config) -> String {
    let mut v = "v=DMARC1; p=quarantine; adkim=s; aspf=s".to_string();
    let to = |a: &String| format!("mailto:{a}");
    let list: Vec<String> = cfg.dmarc_reports.addresses.iter().map(to).collect();
    if !list.is_empty() {
        let list = list.join(",");
        v.push_str(&format!("; rua={list}; ruf={list}; fo=1"));
    }
    v
}

pub fn signup_url(cfg: &Config, token: &str) -> String {
    let scheme = if cfg.http.tls || cfg.http.trust_proxy || cfg.acme.is_some() {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{}/#/signup/{token}", cfg.hostname)
}

/// Replace any pending invite for `user_id` with a fresh one.
pub async fn issue_invite(
    pool: &SqlitePool,
    cfg: &Config,
    user_id: i64,
    address: &str,
    days: i64,
) -> anyhow::Result<InviteResponse> {
    let days = days.clamp(1, 90);
    let token = new_token();
    let expires_at = now() + days * 86400;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM invites WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(sha256_hex(token.as_bytes()))
        .bind(user_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(InviteResponse {
        address: address.to_string(),
        url: signup_url(cfg, &token),
        expires_at,
    })
}

/// Create a user and return their one-time signup link.
pub async fn add_user(
    pool: &SqlitePool,
    cfg: &Config,
    address: &str,
    is_admin: bool,
    days: i64,
) -> anyhow::Result<InviteResponse> {
    let address = normalize_address(address);
    if !onyx_smtpd::valid_address(&address) {
        bail!("invalid address");
    }
    let domain = address.rsplit_once('@').unwrap().1;
    if !cfg.is_local_domain(domain) {
        bail!(
            "{domain} is not one of the configured domains ({})",
            cfg.domains.join(", ")
        );
    }
    if store::user_by_address(pool, &address).await?.is_some()
        || crate::masked::exists(pool, &address).await?
    {
        bail!("{address} already exists (as a user or an alias)");
    }
    let id = store::create_user(pool, &address, is_admin).await?;
    issue_invite(pool, cfg, id, &address, days).await
}

/// Catch-all addresses, by domain.
pub async fn list_catchall(pool: &SqlitePool) -> anyhow::Result<Vec<CatchAll>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.domain, u.username FROM catchall c JOIN users u ON u.id = c.user_id ORDER BY c.domain",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(domain, user)| CatchAll { domain, user })
        .collect())
}

/// Send mail for unknown addresses on `domain` to `user` (replacing any
/// earlier catch-all of the domain).
pub async fn set_catchall(
    pool: &SqlitePool,
    cfg: &Config,
    domain: &str,
    user: &str,
) -> anyhow::Result<CatchAll> {
    let domain = domain.trim().trim_start_matches('@').to_lowercase();
    if !cfg.is_local_domain(&domain) {
        bail!(
            "{domain} is not one of the configured domains ({})",
            cfg.domains.join(", ")
        );
    }
    let u = find_user(pool, user).await?;
    let mut tx = pool.begin().await?;
    let old: Option<i64> = sqlx::query_scalar("SELECT user_id FROM catchall WHERE domain = ?")
        .bind(&domain)
        .fetch_optional(&mut *tx)
        .await?;
    sqlx::query("INSERT OR REPLACE INTO catchall (domain, user_id) VALUES (?, ?)")
        .bind(&domain)
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    if let Some(old) = old.filter(|o| *o != u.id) {
        repl::log_user(&mut tx, old).await?;
    }
    repl::log_user(&mut tx, u.id).await?;
    tx.commit().await?;
    Ok(CatchAll {
        domain,
        user: u.username,
    })
}

/// Remove a domain's catch-all. False if it had none.
pub async fn clear_catchall(pool: &SqlitePool, domain: &str) -> anyhow::Result<bool> {
    let domain = domain.trim().trim_start_matches('@').to_lowercase();
    let mut tx = pool.begin().await?;
    let old: Option<i64> =
        sqlx::query_scalar("DELETE FROM catchall WHERE domain = ? RETURNING user_id")
            .bind(&domain)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(id) = old {
        repl::log_user(&mut tx, id).await?;
    }
    tx.commit().await?;
    Ok(old.is_some())
}

pub async fn find_user(pool: &SqlitePool, address: &str) -> anyhow::Result<store::User> {
    store::user_by_name(pool, address)
        .await?
        .with_context(|| format!("no such user: {address}"))
}

pub async fn user_by_id(pool: &SqlitePool, id: i64) -> anyhow::Result<store::User> {
    store::user_by_id(pool, id)
        .await?
        .with_context(|| format!("no such user: #{id}"))
}

pub async fn list_users(pool: &SqlitePool, cfg: &Config) -> anyhow::Result<Vec<AdminUser>> {
    type Row = (
        i64,
        String,
        Option<String>,
        bool,
        bool,
        bool,
        i64,
        i64,
        i64,
        bool,
        Option<i64>,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name, u.is_admin, u.disabled, u.public_key IS NOT NULL,
                COUNT(m.id), COALESCE(SUM(m.size), 0), u.created_at, u.totp_secret IS NOT NULL, u.quota_bytes,
                (SELECT COUNT(*) FROM webauthn_credentials w WHERE w.user_id = u.id)
         FROM users u LEFT JOIN messages m ON m.user_id = u.id
         GROUP BY u.id ORDER BY u.username",
    )
    .fetch_all(pool)
    .await?;
    let aliases: Vec<(i64, String)> =
        sqlx::query_as("SELECT user_id, address FROM aliases ORDER BY address")
            .fetch_all(pool)
            .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                address,
                display_name,
                is_admin,
                disabled,
                has_key,
                messages,
                bytes,
                created,
                totp,
                quota_bytes,
                passkeys,
            )| {
                let quota = match quota_bytes {
                    Some(q) => q.max(0) as u64,
                    None => cfg.limits.default_quota,
                };
                AdminUser {
                    id,
                    address,
                    display_name,
                    is_admin,
                    state: if disabled {
                        "disabled"
                    } else if !has_key {
                        "invited"
                    } else {
                        "active"
                    }
                    .into(),
                    messages,
                    storage_bytes: bytes,
                    aliases: aliases
                        .iter()
                        .filter(|(u, _)| *u == id)
                        .map(|(_, a)| a.clone())
                        .collect(),
                    created_at: created,
                    totp,
                    passkeys: passkeys as u32,
                    quota: (quota > 0).then_some(quota),
                    quota_custom: quota_bytes.is_some(),
                }
            },
        )
        .collect())
}

/// Set a user's storage quota: bytes, 0 for unlimited, None for the
/// server default.
pub async fn set_quota(pool: &SqlitePool, user_id: i64, quota: Option<u64>) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE users SET quota_bytes = ? WHERE id = ?")
        .bind(quota.map(|q| q.min(i64::MAX as u64) as i64))
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Disable (logging the user out everywhere and refusing their mail) or re-enable.
pub async fn set_disabled(pool: &SqlitePool, user_id: i64, disabled: bool) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
        .bind(disabled)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    if disabled {
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        crate::items::delete_kind(&mut tx, user_id, crate::items::kind::PUSH).await?;
    }
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Wipe a user's keys and mail (nobody can decrypt it without their password)
/// and return a new signup link.
pub async fn reset_user(
    pool: &SqlitePool,
    cfg: &Config,
    user_id: i64,
) -> anyhow::Result<InviteResponse> {
    let u = user_by_id(pool, user_id).await?;
    let mut tx = pool.begin().await?;
    let guid = store::user_guid(&mut tx, u.id).await?;
    let hlc = repl::hlc_now();
    repl::log(&mut tx, &repl::Op::UserReset { guid, hlc }).await?;
    crate::items::wipe(&mut tx, u.id, hlc).await?;
    sqlx::query(
        "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM messages WHERE user_id = ?",
    )
    .bind(now())
    .bind(u.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM messages WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    // Contacts were encrypted and signed with the old key.
    sqlx::query(
        "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM contacts WHERE user_id = ?",
    )
    .bind(now())
    .bind(u.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM contacts WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    // Password-protected links stop working.
    sqlx::query(
        "INSERT OR REPLACE INTO repl_deleted (guid, deleted_at) SELECT guid, ? FROM external_messages WHERE user_id = ?",
    )
    .bind(now())
    .bind(u.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM external_messages WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    // Masked addresses keep working; their labels were encrypted to the old key.
    sqlx::query("UPDATE masked_addresses SET label = NULL WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM webauthn_credentials WHERE user_id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET salt = NULL, auth_hash = NULL, public_key = NULL, fingerprint = NULL, locked_key = NULL, totp_secret = NULL, totp_pending = NULL, totp_last_step = 0, tombstone_floor = modseq + 1, modseq = modseq + 1 WHERE id = ?")
        .bind(u.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    gc_orphan_blobs(cfg, pool).await?;
    issue_invite(pool, cfg, u.id, &u.username, DEFAULT_INVITE_DAYS).await
}

/// Turn off two-factor authentication: TOTP, passkeys and recovery codes
/// (lost authenticator and recovery codes).
pub async fn reset_2fa(pool: &SqlitePool, user_id: i64) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0 WHERE id = ?",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM webauthn_credentials WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Turn TOTP off for a user; passkeys stay, and so do the recovery codes
/// while there are passkeys.
pub async fn disable_totp(pool: &SqlitePool, user_id: i64) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0 WHERE id = ?",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM recovery_codes WHERE user_id = ?
         AND NOT EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = ?)",
    )
    .bind(user_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Permanently delete a user and their mail. Returns the removed blob count.
pub async fn delete_user(pool: &SqlitePool, cfg: &Config, user_id: i64) -> anyhow::Result<usize> {
    let mut tx = pool.begin().await?;
    let guid = store::user_guid(&mut tx, user_id).await?;
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::mark_deleted(&mut tx, &guid).await?;
    repl::log(
        &mut tx,
        &repl::Op::UserDelete {
            guid,
            hlc: repl::hlc_now(),
        },
    )
    .await?;
    tx.commit().await?;
    gc_orphan_blobs(cfg, pool).await
}

/// Remove blob files no message references any more.
pub async fn gc_orphan_blobs(cfg: &Config, pool: &SqlitePool) -> anyhow::Result<usize> {
    let live: std::collections::HashSet<String> = sqlx::query_scalar(
        "SELECT blob_hash FROM messages UNION SELECT blob_hash FROM external_messages",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let mut removed = 0;
    let Ok(dirs) = std::fs::read_dir(cfg.blob_dir()) else {
        return Ok(0);
    };
    for d in dirs.flatten() {
        let Ok(files) = std::fs::read_dir(d.path()) else {
            continue;
        };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            if !live.contains(&name) && std::fs::remove_file(f.path()).is_ok() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

pub async fn queue_list(pool: &SqlitePool) -> anyhow::Result<Vec<QueueItem>> {
    type Row = (i64, String, String, i64, i64, Option<String>, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, mail_from, rcpts, attempts, next_attempt, last_error, created_at FROM outbound ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, from, rcpts, attempts, next_attempt, last_error, created_at)| QueueItem {
                id,
                from,
                rcpts: serde_json::from_str(&rcpts).unwrap_or_else(|_| vec![rcpts]),
                attempts,
                next_attempt,
                last_error,
                created_at,
            },
        )
        .collect())
}

/// Make every queued message due now. Returns how many.
pub async fn queue_retry(pool: &SqlitePool) -> anyhow::Result<u64> {
    Ok(sqlx::query("UPDATE outbound SET next_attempt = 0")
        .execute(pool)
        .await?
        .rows_affected())
}

/// Drop a queued message without bouncing it. Returns whether it existed.
pub async fn queue_delete(pool: &SqlitePool, id: i64) -> anyhow::Result<bool> {
    Ok(sqlx::query("DELETE FROM outbound WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
        > 0)
}
