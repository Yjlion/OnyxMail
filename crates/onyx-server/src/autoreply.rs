//! Vacation auto-reply. The user's subject and text are stored in
//! plaintext, because the server writes the replies itself. They are sent
//! while mail arrives, following RFC 3834. A sender gets no reply when:
//! - the message is bulk, list, automatic or a bounce;
//! - it failed DMARC or was filed as spam;
//! - the address it came to is not in To or Cc;
//! - the sender already had a reply within the interval.
//!
//! Replies come from the address the mail was sent to (so a masked address
//! stays masked) and carry `Auto-Submitted: auto-replied`.

use mail_builder::headers::address::Address;
use mail_builder::headers::raw::Raw;
use onyx_proto::AutoReply;
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::{Error, Result};
use crate::replication as repl;
use crate::state::AppState;
use crate::store::{self, Resolved, Via};
use crate::util::{domain_of, normalize_address, now};

pub async fn get(db: &SqlitePool, user_id: i64) -> Result<AutoReply> {
    let mut conn = db.acquire().await?;
    Ok(load(&mut conn, user_id).await?.unwrap_or_default())
}

/// The stored settings, if the user ever saved any.
pub async fn load(conn: &mut SqliteConnection, user_id: i64) -> Result<Option<AutoReply>> {
    type Row = (bool, Option<i64>, Option<i64>, String, String, i64);
    let row: Option<Row> = sqlx::query_as(
        "SELECT enabled, start_at, end_at, subject, body, interval_days FROM autoreply WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(enabled, start_at, end_at, subject, body, interval)| AutoReply {
            enabled,
            start_at,
            end_at,
            subject,
            body,
            interval_days: interval.clamp(1, 30) as u32,
        },
    ))
}

/// Store the settings inside a transaction (also used by replication).
pub async fn store_tx(
    conn: &mut SqliteConnection,
    user_id: i64,
    a: Option<&AutoReply>,
) -> Result<()> {
    sqlx::query("DELETE FROM autoreply WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    if let Some(a) = a {
        sqlx::query(
            "INSERT INTO autoreply (user_id, enabled, start_at, end_at, subject, body, interval_days) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(a.enabled)
        .bind(a.start_at)
        .bind(a.end_at)
        .bind(&a.subject)
        .bind(&a.body)
        .bind(a.interval_days as i64)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

pub async fn set(db: &SqlitePool, user_id: i64, a: &AutoReply) -> Result<()> {
    a.validate().map_err(Error::BadRequest)?;
    let mut tx = db.begin().await?;
    store_tx(&mut tx, user_id, Some(a)).await?;
    // Turning it on (again) starts every sender's interval afresh.
    sqlx::query("DELETE FROM autoreply_sent WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// What is known about a message that was just delivered.
pub struct Incoming<'a> {
    /// The envelope sender (`MAIL FROM`), the address replies go to.
    pub mail_from: Option<&'a str>,
    /// The message (None for mail between local users, which the server
    /// cannot read).
    pub raw: Option<&'a [u8]>,
    /// Short DMARC verdict, when one was computed.
    pub verdict: Option<&'a str>,
    /// Filed as spam (or in Trash): never answered.
    pub junk: bool,
    pub rcpt: &'a Resolved,
}

/// Senders that must never get an automatic reply.
fn robot_sender(addr: &str) -> bool {
    let local = addr.rsplit_once('@').map_or(addr, |(l, _)| l);
    let local = local.to_ascii_lowercase();
    let bare: String = local
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        bare.as_str(),
        "mailerdaemon"
            | "postmaster"
            | "noreply"
            | "donotreply"
            | "nobody"
            | "listserv"
            | "majordomo"
    ) || local.starts_with("owner-")
        || local.starts_with("bounce")
        || local.ends_with("-request")
        || local.ends_with("-bounces")
        || local.starts_with("no-reply")
        || local.starts_with("noreply")
}

/// The original message's headers, when it may be answered: (subject,
/// message id, references). None when it must not be.
fn check_headers(raw: &[u8], rcpt: &Resolved) -> Option<(String, Option<String>, Vec<String>)> {
    let msg = mail_parser::MessageParser::new().parse_headers(raw)?;
    let headers = msg.headers();
    let text = |name: &str| {
        headers.get(name).map(|h| {
            String::from_utf8_lossy(h.raw_value())
                .trim()
                .to_ascii_lowercase()
        })
    };
    if text("auto-submitted").is_some_and(|v| !v.starts_with("no")) {
        return None;
    }
    if text("precedence").is_some_and(|v| matches!(v.as_str(), "bulk" | "list" | "junk")) {
        return None;
    }
    for h in ["list-id", "list-unsubscribe", "list-post", "feedback-id"] {
        if headers.get(h).is_some() {
            return None;
        }
    }
    if text("x-auto-response-suppress")
        .is_some_and(|v| v.contains("all") || v.contains("oof") || v.contains("autoreply"))
    {
        return None;
    }
    if msg.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("report"))
    }) {
        return None;
    }
    // RFC 3834 §2: only mail addressed to the user explicitly.
    let mut addressed = false;
    for list in [msg.to(), msg.cc()].into_iter().flatten() {
        for a in list.mailboxes() {
            if let Some(x) = a.address() {
                let x = normalize_address(x);
                if x == rcpt.original || x == rcpt.address {
                    addressed = true;
                }
            }
        }
    }
    if !addressed {
        return None;
    }
    let subject = msg.subject().unwrap_or_default().to_string();
    let id = msg.message_id().map(str::to_string);
    let mut refs: Vec<String> = msg
        .references()
        .map(|l| l.iter().map(str::to_string).collect())
        .unwrap_or_default();
    if let Some(i) = &id {
        refs.push(i.clone());
    }
    Some((subject, id, refs))
}

/// Answer `inc` if the recipient is away. Never fails delivery: problems
/// are logged.
pub async fn maybe_reply(st: &AppState, inc: Incoming<'_>) {
    if let Err(e) = reply(st, inc).await {
        tracing::warn!("auto-reply: {e}");
    }
}

async fn reply(st: &AppState, inc: Incoming<'_>) -> Result<()> {
    let user = &inc.rcpt.user;
    if inc.junk || inc.verdict == Some("fail") {
        return Ok(());
    }
    let Some(sender) = inc
        .mail_from
        .map(normalize_address)
        .filter(|s| onyx_smtpd::valid_address(s))
    else {
        return Ok(());
    };
    if robot_sender(&sender) || st.cfg.is_dmarc_report_address(&sender) {
        return Ok(());
    }
    let settings = get(&st.db, user.id).await?;
    let t = now();
    if !settings.active_at(t) {
        return Ok(());
    }
    // Not to yourself.
    let own = store::addresses(&st.db, user).await?;
    if own.contains(&sender) {
        return Ok(());
    }
    let (orig_subject, msg_id, refs) = match inc.raw {
        Some(raw) => match check_headers(raw, inc.rcpt) {
            Some(h) => h,
            None => return Ok(()),
        },
        None => (String::new(), None, Vec::new()),
    };
    // Once per sender per interval.
    let cutoff = t - settings.interval_days as i64 * 86400;
    let n = sqlx::query(
        "INSERT INTO autoreply_sent (user_id, sender, last_sent) VALUES (?, ?, ?)
         ON CONFLICT(user_id, sender) DO UPDATE SET last_sent = excluded.last_sent
         WHERE autoreply_sent.last_sent < ?",
    )
    .bind(user.id)
    .bind(&sender)
    .bind(t)
    .bind(cutoff)
    .execute(&st.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(());
    }

    let from_addr = inc.rcpt.address.clone();
    let name = match inc.rcpt.via {
        Via::Masked => None,
        _ => user.display_name.clone(),
    };
    let subject = if settings.subject.trim().is_empty() {
        let s = orig_subject.trim();
        if s.is_empty() {
            "Auto: away".to_string()
        } else if s.len() >= 3 && s[..3].eq_ignore_ascii_case("re:") {
            s.to_string()
        } else {
            format!("Re: {s}")
        }
    } else {
        settings.subject.clone()
    };
    let domain = domain_of(&from_addr)
        .unwrap_or(&st.cfg.hostname)
        .to_string();
    let mut m = mail_builder::MessageBuilder::new()
        .from(Address::new_address(name, from_addr.clone()))
        .to(sender.clone())
        .subject(subject)
        .message_id(format!("{}@{domain}", crate::util::new_token()))
        .header("Auto-Submitted", Raw::new("auto-replied"))
        .header("X-Auto-Response-Suppress", Raw::new("All"))
        .text_body(settings.body.clone());
    if let Some(id) = msg_id {
        m = m.in_reply_to(id);
    }
    if !refs.is_empty() {
        m = m.references(refs);
    }
    let raw = m.write_to_vec().map_err(|e| Error::Internal(e.into()))?;

    if domain_of(&sender).is_some_and(|d| st.cfg.is_local_domain(d)) {
        if let Some(r) = store::resolve(&st.db, &st.cfg.addressing.separator, &sender).await?
            && r.user.is_active()
        {
            crate::delivery::deliver_plaintext(st, &r.user, raw, None, false).await?;
        }
    } else {
        crate::smtp::outbound::enqueue(
            st,
            Some(user.id),
            &from_addr,
            std::slice::from_ref(&sender),
            &raw,
        )
        .await?;
    }
    tracing::info!(user = user.username, "sent an auto-reply");
    Ok(())
}

/// Forget replies older than the longest interval.
pub async fn prune(db: &SqlitePool) -> Result<()> {
    sqlx::query("DELETE FROM autoreply_sent WHERE last_sent < ?")
        .bind(now() - 31 * 86400)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots() {
        for a in [
            "MAILER-DAEMON@x.test",
            "no-reply@x.test",
            "noreply-123@x.test",
            "do-not-reply@x.test",
            "owner-list@x.test",
            "list-request@x.test",
            "bounces+abc@x.test",
            "postmaster@x.test",
        ] {
            assert!(robot_sender(a), "{a}");
        }
        for a in ["ann@x.test", "replies@x.test", "noreen@x.test"] {
            assert!(!robot_sender(a), "{a}");
        }
    }
}
