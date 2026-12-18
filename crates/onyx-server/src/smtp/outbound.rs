//! Outbound queue: DKIM-signs, seals and stores outgoing mail, then delivers
//! it to recipient MX hosts (or a configured relay) with retries.
//!
//! Queued messages are sealed with a key derived from the server secret, so
//! the plaintext of external mail is not left readable on disk.

use std::collections::BTreeMap;
use std::time::Duration;

use mail_send::smtp::message::Parameters;
use mail_send::{SmtpClient, SmtpClientBuilder};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::delivery;
use crate::error::{Error, Result};
use crate::state::{AppState, State};
use crate::store;
use crate::util::{domain_of, now};

fn queue_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"onyx-queue-key:");
    h.update(secret);
    h.finalize().into()
}

/// Read a queued message (the admin tools and tests).
pub fn unseal(secret: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    onyx_crypto::lock::open(&queue_key(secret), sealed, b"onyx-queue").ok()
}

/// Queue `raw` for delivery to external `rcpts`. Returns the number of recipients queued.
pub async fn enqueue(
    st: &AppState,
    user_id: Option<i64>,
    mail_from: &str,
    rcpts: &[String],
    raw: &[u8],
) -> Result<usize> {
    if rcpts.is_empty() {
        return Ok(0);
    }
    let raw = onyx_crypto::mime::to_crlf(raw);
    let signed = match (&st.dkim, domain_of(mail_from)) {
        (Some(k), Some(d)) if st.cfg.dkim.enabled && st.cfg.is_local_domain(d) => {
            k.sign(d, &raw).map_err(Error::Internal)?
        }
        _ => raw,
    };
    let sealed = onyx_crypto::lock::seal(&queue_key(&st.secret), &signed, b"onyx-queue");

    // One queue entry per destination domain (or a single one for a relay).
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in rcpts {
        let key = if st.cfg.relay.is_some() {
            String::new()
        } else {
            domain_of(r).unwrap_or_default().to_lowercase()
        };
        groups.entry(key).or_default().push(r.clone());
    }
    let t = now();
    for (_, rs) in groups {
        sqlx::query("INSERT INTO outbound (user_id, mail_from, rcpts, sealed, next_attempt, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(user_id)
            .bind(mail_from)
            .bind(serde_json::to_string(&rs).unwrap())
            .bind(&sealed)
            .bind(t)
            .bind(t)
            .execute(&st.db)
            .await?;
    }
    st.queue_notify.notify_one();
    Ok(rcpts.len())
}

#[derive(Debug, Clone)]
enum RcptStatus {
    Delivered,
    TempFail(String),
    PermFail(String),
}

fn classify(err: &mail_send::Error) -> RcptStatus {
    match err {
        mail_send::Error::UnexpectedReply(r) if r.code() >= 500 => {
            RcptStatus::PermFail(format!("{} {}", r.code(), r.message()))
        }
        mail_send::Error::UnexpectedReply(r) => {
            RcptStatus::TempFail(format!("{} {}", r.code(), r.message()))
        }
        other => RcptStatus::TempFail(other.to_string()),
    }
}

/// Run one SMTP transaction on an established connection.
async fn transact<T: AsyncRead + AsyncWrite + Unpin>(
    client: &mut SmtpClient<T>,
    from: &str,
    rcpts: &[String],
    msg: &[u8],
) -> Vec<(String, RcptStatus)> {
    let params = Parameters::default();
    if let Err(e) = client.mail_from(from, &params).await {
        let s = classify(&e);
        return rcpts.iter().map(|r| (r.clone(), s.clone())).collect();
    }
    let mut results = Vec::new();
    let mut accepted = Vec::new();
    for r in rcpts {
        match client.rcpt_to(r, &params).await {
            Ok(()) => accepted.push(r.clone()),
            Err(e) => results.push((r.clone(), classify(&e))),
        }
    }
    if accepted.is_empty() {
        let _ = client.rset().await;
        return results;
    }
    let status = match client.data(msg).await {
        Ok(_) => RcptStatus::Delivered,
        Err(e) => classify(&e),
    };
    results.extend(accepted.into_iter().map(|r| (r, status.clone())));
    results
}

async fn deliver_via_relay(
    st: &AppState,
    from: &str,
    rcpts: &[String],
    msg: &[u8],
) -> Vec<(String, RcptStatus)> {
    let relay = st.cfg.relay.as_ref().unwrap();
    let all = |s: RcptStatus| {
        rcpts
            .iter()
            .map(|r| (r.clone(), s.clone()))
            .collect::<Vec<_>>()
    };
    let mut b = match SmtpClientBuilder::new(relay.host.as_str(), relay.port) {
        Ok(b) => b,
        Err(e) => return all(RcptStatus::TempFail(e)),
    };
    b = b
        .helo_host(st.cfg.hostname.clone())
        .timeout(Duration::from_secs(60))
        .implicit_tls(relay.security == "implicit");
    if let (Some(u), Some(p)) = (&relay.username, &relay.password) {
        b = b.credentials((u.as_str(), p.as_str()));
    }
    if relay.security == "none" {
        match b.connect_plain().await {
            Ok(mut c) => {
                let r = transact(&mut c, from, rcpts, msg).await;
                let _ = c.quit().await;
                r
            }
            Err(e) => all(classify(&e)),
        }
    } else {
        match b.connect().await {
            Ok(mut c) => {
                let r = transact(&mut c, from, rcpts, msg).await;
                let _ = c.quit().await;
                r
            }
            Err(e) => all(classify(&e)),
        }
    }
}

async fn mx_hosts(st: &AppState, domain: &str) -> std::result::Result<Vec<String>, RcptStatus> {
    let Some(auth) = st.authenticator.as_ref() else {
        return Ok(vec![domain.to_string()]);
    };
    match auth
        .mx_lookup(domain, None::<&mail_auth::dns::NoCache>)
        .await
    {
        Ok(set) => {
            let mut mxs: Vec<_> = set.records.iter().cloned().collect();
            mxs.sort_by_key(|m| m.preference);
            let hosts: Vec<String> = mxs
                .iter()
                .flat_map(|m| {
                    m.exchanges
                        .iter()
                        .map(|h| h.trim_end_matches('.').to_string())
                })
                .collect();
            // RFC 7505 null MX: "." means the domain accepts no mail.
            if hosts.iter().all(|h| h.is_empty()) && !hosts.is_empty() {
                return Err(RcptStatus::PermFail(format!(
                    "{domain} does not accept mail (null MX)"
                )));
            }
            Ok(hosts.into_iter().filter(|h| !h.is_empty()).collect())
        }
        Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_))) => {
            Ok(vec![domain.to_string()])
        } // implicit MX
        Err(e) => Err(RcptStatus::TempFail(format!(
            "MX lookup for {domain} failed: {e}"
        ))),
    }
}

async fn deliver_direct(
    st: &AppState,
    from: &str,
    rcpts: &[String],
    msg: &[u8],
) -> Vec<(String, RcptStatus)> {
    let all = |s: RcptStatus| {
        rcpts
            .iter()
            .map(|r| (r.clone(), s.clone()))
            .collect::<Vec<_>>()
    };
    let Some(domain) = rcpts.first().and_then(|r| domain_of(r)) else {
        return all(RcptStatus::PermFail("bad recipient".into()));
    };
    let hosts = match mx_hosts(st, domain).await {
        Ok(h) => h,
        Err(s) => return all(s),
    };
    let mut last = RcptStatus::TempFail(format!("no reachable MX for {domain}"));
    for host in hosts.iter().take(5) {
        let b = match SmtpClientBuilder::new(host.as_str(), st.cfg.smtp.outbound_port) {
            Ok(b) => b
                .helo_host(st.cfg.hostname.clone())
                .timeout(Duration::from_secs(120))
                .implicit_tls(false),
            Err(e) => {
                last = RcptStatus::TempFail(e);
                continue;
            }
        };
        // Opportunistic STARTTLS (most MX hosts do not have certificates that match their MX name).
        match b.clone().allow_invalid_certs().connect().await {
            Ok(mut c) => {
                let r = transact(&mut c, from, rcpts, msg).await;
                let _ = c.quit().await;
                return r;
            }
            Err(mail_send::Error::MissingStartTls) if !st.cfg.smtp.require_tls_outbound => {
                match b.connect_plain().await {
                    Ok(mut c) => {
                        let r = transact(&mut c, from, rcpts, msg).await;
                        let _ = c.quit().await;
                        return r;
                    }
                    Err(e) => last = classify(&e),
                }
            }
            Err(e) => last = classify(&e),
        }
    }
    all(last)
}

fn backoff(attempts: i64) -> i64 {
    // 5m, 10m, 20m, 40m, 80m, then every 4h
    if attempts >= 5 {
        4 * 3600
    } else {
        300i64 << attempts.max(0) as u32
    }
}

#[derive(sqlx::FromRow)]
struct Job {
    id: i64,
    user_id: Option<i64>,
    mail_from: String,
    rcpts: String,
    sealed: Vec<u8>,
    attempts: i64,
    created_at: i64,
}

async fn bounce(st: &AppState, job: &Job, failures: &[(String, String)]) {
    let Some(uid) = job.user_id else { return };
    let Ok(Some(user)) = store::user_by_id(&st.db, uid).await else {
        return;
    };
    let mut body =
        String::from("Your message could not be delivered to the following recipients:\n\n");
    for (r, e) in failures {
        body.push_str(&format!("  {r}\n    {e}\n\n"));
    }
    let raw = delivery::system_message(
        &st.cfg.hostname,
        &job.mail_from,
        "Undelivered Mail Returned to Sender",
        &body,
    );
    crate::metrics::BOUNCES.inc();
    if let Err(e) = delivery::deliver_plaintext(st, &user, raw, None, false).await {
        tracing::error!("could not deliver bounce to {}: {e}", user.username);
    }
}

async fn process(st: &AppState, job: Job) -> Result<()> {
    let rcpts: Vec<String> = serde_json::from_str(&job.rcpts).unwrap_or_default();
    let msg = onyx_crypto::lock::open(&queue_key(&st.secret), &job.sealed, b"onyx-queue")
        .map_err(|e| Error::Internal(e.into()))?;
    let results = if st.cfg.relay.is_some() {
        deliver_via_relay(st, &job.mail_from, &rcpts, &msg).await
    } else {
        deliver_direct(st, &job.mail_from, &rcpts, &msg).await
    };
    let mut perm = Vec::new();
    let mut temp = Vec::new();
    for (r, s) in results {
        match s {
            RcptStatus::Delivered => {
                crate::metrics::OUT_DELIVERED.inc();
                tracing::info!(id = job.id, to = r, "delivered")
            }
            RcptStatus::PermFail(e) => {
                crate::metrics::OUT_PERMFAIL.inc();
                tracing::warn!(id = job.id, to = r, "permanent failure: {e}");
                perm.push((r, e));
            }
            RcptStatus::TempFail(e) => {
                crate::metrics::OUT_TEMPFAIL.inc();
                tracing::info!(id = job.id, to = r, "deferred: {e}");
                temp.push((r, e));
            }
        }
    }
    let expired = now() - job.created_at > st.cfg.limits.retry_days as i64 * 86400;
    if expired {
        // Recipients given up on count as permanent failures too.
        crate::metrics::OUT_PERMFAIL.add(temp.len() as u64);
        perm.extend(temp.drain(..).map(|(r, e)| {
            (
                r,
                format!("gave up after {} days: {e}", st.cfg.limits.retry_days),
            )
        }));
    }
    if !perm.is_empty() {
        bounce(st, &job, &perm).await;
    }
    if temp.is_empty() {
        sqlx::query("DELETE FROM outbound WHERE id = ?")
            .bind(job.id)
            .execute(&st.db)
            .await?;
    } else {
        let rs: Vec<&String> = temp.iter().map(|(r, _)| r).collect();
        sqlx::query("UPDATE outbound SET rcpts = ?, attempts = attempts + 1, next_attempt = ?, last_error = ? WHERE id = ?")
            .bind(serde_json::to_string(&rs).unwrap())
            .bind(now() + backoff(job.attempts))
            .bind(&temp[0].1)
            .bind(job.id)
            .execute(&st.db)
            .await?;
    }
    Ok(())
}

/// Process all due jobs once. Returns the number processed.
pub async fn run_once(st: &AppState) -> Result<usize> {
    let jobs = sqlx::query_as::<_, Job>(
        "SELECT id, user_id, mail_from, rcpts, sealed, attempts, created_at FROM outbound WHERE next_attempt <= ? ORDER BY next_attempt LIMIT 20",
    )
    .bind(now())
    .fetch_all(&st.db)
    .await?;
    let n = jobs.len();
    // Deliver to different domains concurrently.
    let futs = jobs.into_iter().map(|j| async move {
        let id = j.id;
        if let Err(e) = process(st, j).await {
            tracing::error!(id, "outbound job failed: {e}");
        }
    });
    futures::future::join_all(futs).await;
    Ok(n)
}

pub async fn worker(st: State) {
    loop {
        match run_once(&st).await {
            Ok(20) => continue,
            Ok(_) => {}
            Err(e) => tracing::error!("queue: {e}"),
        }
        tokio::select! {
            _ = st.queue_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn backoff_grows() {
        assert_eq!(super::backoff(0), 300);
        assert_eq!(super::backoff(1), 600);
        assert_eq!(super::backoff(10), 4 * 3600);
    }
}
