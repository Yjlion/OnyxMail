//! Server-side filter rules: the ones that only look at the envelope
//! (sender, recipient address, `+tag`), applied as mail is delivered to
//! the Inbox. Rules on headers need the decrypted message and run in the
//! client (see `onyx_client::rules`); the server stores them encrypted.

use onyx_proto::filter::{self, Facts, Outcome, RunsOn};
use onyx_proto::{B64, ClientRules, Rule};
use sqlx::SqlitePool;

use crate::error::{Error, Result};
use crate::replication as repl;
use crate::store::Resolved;

/// Largest encrypted client rule set.
const MAX_CLIENT_RULES: usize = 256 * 1024;

pub async fn server_rules(db: &SqlitePool, user_id: i64) -> Result<Vec<Rule>> {
    let json: String = sqlx::query_scalar("SELECT filter_rules FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(db)
        .await?;
    Ok(serde_json::from_str(&json).unwrap_or_default())
}

pub async fn set_server_rules(db: &SqlitePool, user_id: i64, rules: &[Rule]) -> Result<()> {
    if rules.len() > filter::MAX_RULES {
        return Err(Error::BadRequest("too many rules".into()));
    }
    for r in rules {
        r.validate().map_err(Error::BadRequest)?;
        if r.runs_on() != RunsOn::Server {
            return Err(Error::BadRequest(format!(
                "{:?} looks at message headers; store it with the client rules",
                r.name
            )));
        }
    }
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE users SET filter_rules = ? WHERE id = ?")
        .bind(serde_json::to_string(rules).map_err(|e| Error::Internal(e.into()))?)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn client_rules(db: &SqlitePool, user_id: i64) -> Result<ClientRules> {
    let data: Option<Vec<u8>> = sqlx::query_scalar("SELECT client_rules FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(db)
        .await?;
    Ok(ClientRules {
        data: data.map(B64),
    })
}

pub async fn set_client_rules(db: &SqlitePool, user_id: i64, r: &ClientRules) -> Result<()> {
    if let Some(d) = &r.data {
        if d.0.len() > MAX_CLIENT_RULES {
            return Err(Error::TooLarge);
        }
        crate::api::mail::require_pgp(&d.0)?;
    }
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE users SET client_rules = ? WHERE id = ?")
        .bind(r.data.as_ref().map(|d| &d.0))
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    repl::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Where the server rules file a message for `rcpt` from `sender`.
pub async fn outcome(db: &SqlitePool, sender: Option<&str>, rcpt: &Resolved) -> Result<Outcome> {
    let rules = server_rules(db, rcpt.user.id).await?;
    if rules.is_empty() {
        return Ok(Outcome::default());
    }
    let facts = Facts {
        sender,
        recipient: Some(&rcpt.original),
        tag: rcpt.tag.as_deref(),
        ..Default::default()
    };
    Ok(filter::evaluate(&rules, &facts))
}

/// The folder (and flags) for a message that would go to the Inbox.
pub async fn place(
    db: &SqlitePool,
    sender: Option<&str>,
    rcpt: &Resolved,
) -> Result<(Option<i64>, &'static str, Vec<String>)> {
    use onyx_proto::role;
    let out = match outcome(db, sender, rcpt).await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!("filters: {e}");
            return Ok((None, role::INBOX, Vec::new()));
        }
    };
    let mut flags = out.add_flags;
    if out.stopped {
        flags.push(filter::FILTERED.to_string());
    }
    if out.trash {
        return Ok((None, role::TRASH, flags));
    }
    let folder = match &out.folder {
        Some(name) => {
            sqlx::query_scalar("SELECT id FROM mailboxes WHERE user_id = ? AND name = ?")
                .bind(rcpt.user.id)
                .bind(name)
                .fetch_optional(db)
                .await?
        }
        None => None,
    };
    Ok((folder, role::INBOX, flags))
}
