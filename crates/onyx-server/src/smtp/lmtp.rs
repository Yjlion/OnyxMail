//! Local LMTP listener (RFC 2033).
//!
//! Lets another MTA (Postfix, Exim, ...) that already accepted and filtered a
//! message hand it over for encryption and storage. No SPF/DKIM/DMARC checks
//! run here: the front MTA is trusted to have done them, and an
//! `Authentication-Results` header it added is used for the summary badge.
//! Each recipient gets its own status reply.

use std::collections::HashMap;
use std::sync::Arc;

use onyx_smtpd::{Envelope, Handler, Reply, Session};
use tokio::net::TcpListener;

use crate::delivery;
use crate::smtp::inbound::{MxHandler, sanitize};
use crate::smtp::policy::{self, Decision};
use crate::state::State;
use crate::util::{domain_of, now};

pub struct LmtpHandler {
    mx: MxHandler,
}

/// Header block of a message (up to the first empty line), unfolded.
fn headers(raw: &[u8]) -> Vec<(String, String)> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 1))
        .unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

/// Derive (short auth verdict, spam) from headers added by the front MTA and
/// its filters (SpamAssassin / rspamd).
pub fn verdict(raw: &[u8]) -> (Option<String>, bool) {
    let hs = headers(raw);
    let short = hs
        .iter()
        .find(|(k, _)| k == "authentication-results")
        .map(|(_, v)| {
            let v = v.to_ascii_lowercase();
            // Prefer the front MTA's DMARC result; without one, fall back
            // to any SPF or DKIM pass.
            if v.contains("dmarc=pass") {
                "pass"
            } else if v.contains("dmarc=fail") {
                "fail"
            } else if v.contains("dmarc=temperror") {
                "temperror"
            } else if v.contains("dmarc=") {
                "none"
            } else if v.contains("dkim=pass") || v.contains("spf=pass") {
                "pass"
            } else {
                "none"
            }
            .to_string()
        });
    let spam = hs.iter().any(|(k, v)| {
        let v = v.to_ascii_lowercase();
        (k == "x-spam-flag" || k == "x-spam") && (v.starts_with("yes") || v == "true")
            || k == "x-spam-status" && v.starts_with("yes")
    });
    (short, spam)
}

impl Handler for LmtpHandler {
    async fn rcpt_to(&self, _s: &Session, _e: &Envelope, rcpt: &str) -> Result<(), Reply> {
        let local = domain_of(rcpt).is_some_and(|d| self.mx.st.cfg.is_local_domain(d));
        if !local {
            return Err(Reply::new(550, "5.1.2 Not a local domain"));
        }
        if self.mx.st.cfg.is_dmarc_report_address(rcpt) {
            return Ok(());
        }
        let r = match self.mx.resolve_rcpt(rcpt).await {
            Some(r) => self.mx.quota_ok(&r, 0).await,
            None => Err(Reply::new(550, "5.1.1 No such user here")),
        };
        if r.is_err() {
            crate::metrics::IN_REJECTED.inc();
        }
        r
    }

    async fn data(&self, s: &Session, e: &Envelope, data: Vec<u8>) -> Result<(), Reply> {
        // Only used if someone speaks SMTP to us; LMTP goes through data_lmtp.
        let r = self.data_lmtp(s, e, data).await;
        match r.into_iter().find(|r| r.code >= 400) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn data_lmtp(&self, session: &Session, env: &Envelope, data: Vec<u8>) -> Vec<Reply> {
        let st = &self.mx.st;
        let (short, spam) = verdict(&data);
        let from = policy::header_from(&data);
        let date = mail_builder::headers::date::Date::new(now()).to_rfc822();
        let received = format!(
            "Received: from {} ([{}])\r\n\tby {} (OnyxMail) with LMTP;\r\n\t{}\r\n",
            sanitize(&session.helo),
            session.peer.ip(),
            st.cfg.hostname,
            date
        );
        let mut raw = Vec::with_capacity(received.len() + data.len());
        raw.extend_from_slice(received.as_bytes());
        raw.extend_from_slice(&data);

        // Several addresses (aliases) may map to one user: deliver once, answer each.
        let mut done: HashMap<i64, Reply> = HashMap::new();
        let mut replies = Vec::with_capacity(env.rcpt_to.len());
        let mut report: Option<Reply> = None;
        for rcpt in &env.rcpt_to {
            if st.cfg.is_dmarc_report_address(rcpt) {
                if report.is_none() {
                    report = Some(match policy::check_report(st, short.as_deref()) {
                        Decision::Deliver { .. } => {
                            crate::dmarc_reports::receive(&st.db, &st.cfg, &data).await;
                            Reply::new(250, format!("2.0.0 <{rcpt}> report received"))
                        }
                        d => policy::refusal(d, from.as_deref()),
                    });
                }
                replies.extend(report.clone());
                continue;
            }
            let Some(resolved) = self.mx.resolve_rcpt(rcpt).await else {
                replies.push(Reply::new(550, "5.1.1 No such user here"));
                continue;
            };
            let user = &resolved.user;
            if let Some(r) = done.get(&user.id) {
                replies.push(r.clone());
                continue;
            }
            if let Err(r) = self.mx.quota_ok(&resolved, raw.len() as u64).await {
                crate::metrics::IN_REJECTED.inc();
                done.insert(user.id, r.clone());
                replies.push(r);
                continue;
            }
            let spam =
                match policy::check(st, user.id, rcpt, from.as_deref(), short.as_deref(), spam)
                    .await
                {
                    Decision::Deliver { spam } => spam,
                    d => {
                        tracing::info!(
                            from = from.as_deref().unwrap_or(""),
                            to = user.username,
                            verdict = short.as_deref().unwrap_or(""),
                            "refused via LMTP: DMARC"
                        );
                        let r = policy::refusal(d, from.as_deref());
                        crate::metrics::IN_REJECTED.inc();
                        done.insert(user.id, r.clone());
                        replies.push(r);
                        continue;
                    }
                };
            let r = match delivery::deliver_for_address(
                st,
                &resolved,
                Some(env.mail_from.as_str()),
                raw.clone(),
                short.clone(),
                spam,
            )
            .await
            {
                Ok(_) => {
                    tracing::info!(
                        from = env.mail_from,
                        to = user.username,
                        size = raw.len(),
                        spam,
                        "delivered via LMTP"
                    );
                    Reply::new(250, format!("2.0.0 <{rcpt}> delivered"))
                }
                Err(e) => {
                    tracing::error!(user = user.username, "LMTP delivery failed: {e}");
                    Reply::temp_fail("4.3.0 Temporary failure storing message")
                }
            };
            done.insert(user.id, r.clone());
            replies.push(r);
        }
        replies
    }
}

pub async fn run(st: State, listener: TcpListener) {
    let cfg = Arc::new(onyx_smtpd::Config {
        hostname: st.cfg.hostname.clone(),
        max_message_size: st.cfg.limits.max_message_size,
        max_recipients: st.cfg.limits.max_recipients,
        lmtp: true,
        ..Default::default()
    });
    let handler = Arc::new(LmtpHandler {
        mx: MxHandler { st: st.clone() },
    });
    let conns = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("lmtp accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            drop(sock);
            continue;
        };
        let (cfg, handler) = (cfg.clone(), handler.clone());
        tokio::spawn(async move {
            if let Err(e) = onyx_smtpd::serve(sock, peer, cfg, None, handler).await {
                tracing::debug!(%peer, "lmtp session ended: {e}");
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::verdict;

    #[test]
    fn verdict_from_front_mta_headers() {
        let m = b"Authentication-Results: mx.example.com;\r\n dkim=pass header.d=a.com;\r\n spf=pass\r\nX-Spam-Flag: NO\r\nSubject: x\r\n\r\nX-Spam-Flag: YES\r\n";
        assert_eq!(verdict(m), (Some("pass".into()), false));
        let m =
            b"X-Spam-Status: Yes, score=9.1\r\nAuthentication-Results: h; dmarc=fail\r\n\r\nbody";
        assert_eq!(verdict(m), (Some("fail".into()), true));
        assert_eq!(verdict(b"Subject: x\n\nbody"), (None, false));
    }
}
