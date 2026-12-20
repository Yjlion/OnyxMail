//! MX listener: accepts mail for local users, verifies SPF/DKIM/DMARC and
//! hands it to [`crate::delivery`] for encryption.

use std::net::IpAddr;
use std::sync::Arc;

use mail_auth::dmarc::Policy;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{AuthenticatedMessage, AuthenticationResults, DmarcResult};
use onyx_smtpd::{Envelope, Handler, Reply, Session};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::delivery;
use crate::smtp::policy::{self, Decision};
use crate::state::State;
use crate::store::{self, Resolved};
use crate::util::{domain_of, now};

pub struct MxHandler {
    pub st: State,
}

const MAX_RECEIVED: usize = 50;

impl MxHandler {
    /// The active local user that receives mail for `rcpt`.
    pub(crate) async fn resolve_rcpt(&self, rcpt: &str) -> Option<Resolved> {
        let st = &self.st;
        match store::resolve(&st.db, &st.cfg.addressing.separator, rcpt).await {
            Ok(Some(r)) if r.user.is_active() => Some(r),
            Ok(_) => None,
            Err(e) => {
                tracing::warn!("recipient lookup failed: {e}");
                None
            }
        }
    }

    /// Refuse a recipient whose quota leaves no room for `size` more bytes:
    /// a temporary failure while nothing fits any more (RCPT), a permanent
    /// one for a message that is too large for what is left (DATA).
    pub(crate) async fn quota_ok(&self, r: &Resolved, size: u64) -> Result<(), Reply> {
        let st = &self.st;
        let Some(quota) = r.user.quota(&st.cfg) else {
            return Ok(());
        };
        let used = store::usage(&st.db, r.user.id).await.unwrap_or(0);
        if used >= quota {
            return Err(Reply::new(452, "4.2.2 Mailbox full"));
        }
        if size > 0 && used + size > quota {
            return Err(Reply::new(
                552,
                "5.2.2 Mailbox full: message exceeds the recipient's storage quota",
            ));
        }
        Ok(())
    }

    async fn dnsbl_listed(&self, ip: IpAddr) -> Option<String> {
        let auth = self.st.authenticator.as_ref()?;
        let IpAddr::V4(v4) = ip else { return None };
        if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
            return None;
        }
        let o = v4.octets();
        for zone in &self.st.cfg.smtp.dnsbl {
            let q = format!(
                "{}.{}.{}.{}.{}.",
                o[3],
                o[2],
                o[1],
                o[0],
                zone.trim_end_matches('.')
            );
            if let Ok(r) = auth
                .ipv4_lookup(q.as_str(), None::<&mail_auth::dns::NoCache>)
                .await
            {
                // 127.255.255.x are error codes (e.g. Spamhaus "query refused"), not listings.
                if r.records
                    .iter()
                    .any(|a| a.octets()[0] == 127 && a.octets()[1] != 255)
                {
                    return Some(zone.clone());
                }
            }
        }
        None
    }

    /// Returns (Authentication-Results header, spam verdict, short summary).
    async fn authenticate(
        &self,
        session: &Session,
        env: &Envelope,
        raw: &[u8],
    ) -> (Option<String>, bool, Option<String>) {
        let st = &self.st;
        let Some(auth) = st
            .authenticator
            .as_ref()
            .filter(|_| st.cfg.smtp.verify_auth)
        else {
            return (None, false, None);
        };
        let Some(msg) = AuthenticatedMessage::parse(raw) else {
            return (None, true, Some("unparseable".into()));
        };
        let ip = session.peer.ip();
        let hostname = st.cfg.hostname.as_str();
        let dkim = auth.verify_dkim(&msg).await;
        let spf_params = SpfParameters::mail_from(ip, &session.helo, hostname, &env.mail_from);
        let spf = auth.verify_spf(spf_params).await;
        let mail_from_domain = domain_of(&env.mail_from)
            .unwrap_or(&session.helo)
            .to_string();
        let dmarc = auth
            .verify_dmarc(DmarcParameters::new(&msg, &dkim, &mail_from_domain, &spf))
            .await;
        let header = AuthenticationResults::new(hostname)
            .with_dkim_results(&dkim, msg.first_from_address())
            .with_spf_result(&spf, &spf_params)
            .with_dmarc_result(&dmarc);
        use mail_auth::headers::HeaderWriter;
        let header = header.to_header();
        let dmarc_fail = matches!(dmarc.dkim_result(), DmarcResult::Fail(_))
            && matches!(dmarc.spf_result(), DmarcResult::Fail(_));
        let spam = dmarc_fail && matches!(dmarc.policy(), Policy::Reject | Policy::Quarantine);
        let short = if matches!(dmarc.dkim_result(), DmarcResult::Pass)
            || matches!(dmarc.spf_result(), DmarcResult::Pass)
        {
            "pass"
        } else if matches!(dmarc.dkim_result(), DmarcResult::TempError(_))
            || matches!(dmarc.spf_result(), DmarcResult::TempError(_))
        {
            "temperror"
        } else if dmarc_fail {
            "fail"
        } else {
            "none"
        };
        (Some(header), spam, Some(short.to_string()))
    }
}

impl Handler for MxHandler {
    async fn connect(&self, session: &Session) -> Result<(), Reply> {
        if let Some(zone) = self.dnsbl_listed(session.peer.ip()).await {
            tracing::info!(peer = %session.peer, zone, "rejected: listed on DNSBL");
            return Err(Reply::new(
                554,
                format!(
                    "5.7.1 Service unavailable; client host [{}] blocked using {zone}",
                    session.peer.ip()
                ),
            ));
        }
        Ok(())
    }

    async fn rcpt_to(&self, _session: &Session, _env: &Envelope, rcpt: &str) -> Result<(), Reply> {
        let Some(domain) = domain_of(rcpt) else {
            return Err(Reply::new(501, "5.1.3 Bad recipient address"));
        };
        if !self.st.cfg.is_local_domain(domain) {
            return Err(Reply::new(554, "5.7.1 Relay access denied"));
        }
        if self.st.cfg.is_dmarc_report_address(rcpt) {
            return Ok(());
        }
        let r = match self.resolve_rcpt(rcpt).await {
            Some(r) => self.quota_ok(&r, 0).await,
            None => Err(Reply::new(550, "5.1.1 No such user here")),
        };
        if r.is_err() {
            crate::metrics::IN_REJECTED.inc();
        }
        r
    }

    async fn data(&self, session: &Session, env: &Envelope, data: Vec<u8>) -> Result<(), Reply> {
        let r = self.receive(session, env, data).await;
        if r.is_err() {
            crate::metrics::IN_REJECTED.inc();
        }
        r
    }
}

impl MxHandler {
    async fn receive(&self, session: &Session, env: &Envelope, data: Vec<u8>) -> Result<(), Reply> {
        let st = &self.st;
        let received_count = data
            .split(|&b| b == b'\n')
            .take_while(|l| !l.is_empty() && *l != b"\r")
            .filter(|l| l.len() >= 9 && l[..9].eq_ignore_ascii_case(b"received:"))
            .count();
        if received_count > MAX_RECEIVED {
            return Err(Reply::new(554, "5.4.6 Too many hops (mail loop?)"));
        }

        let (auth_header, spam, short) = self.authenticate(session, env, &data).await;

        let date = mail_builder::headers::date::Date::new(now()).to_rfc822();
        let mut received = format!(
            "Received: from {} ([{}])\r\n\tby {} (OnyxMail) with {};\r\n\t{}\r\n",
            sanitize(&session.helo),
            session.peer.ip(),
            st.cfg.hostname,
            if session.tls { "ESMTPS" } else { "ESMTP" },
            date
        );
        if let Some(h) = &auth_header {
            received.push_str(h);
        }
        let mut raw = Vec::with_capacity(received.len() + data.len());
        raw.extend_from_slice(received.as_bytes());
        raw.extend_from_slice(&data);

        // Decide for every recipient first: SMTP has a single reply after
        // DATA, so if any recipient refuses the message, nobody gets it.
        let from = policy::header_from(&data);
        let mut seen = std::collections::HashSet::new();
        let mut plan = Vec::with_capacity(env.rcpt_to.len());
        let mut report = false;
        for rcpt in &env.rcpt_to {
            if st.cfg.is_dmarc_report_address(rcpt) {
                match policy::check_report(st, short.as_deref()) {
                    Decision::Deliver { .. } => report = true,
                    d => return Err(policy::refusal(d, from.as_deref())),
                }
                continue;
            }
            let Some(r) = self.resolve_rcpt(rcpt).await else {
                continue;
            };
            if !seen.insert(r.user.id) {
                continue;
            }
            // SMTP has one reply for all recipients: a full mailbox refuses
            // the message for everyone, as a DMARC refusal does.
            self.quota_ok(&r, raw.len() as u64).await?;
            let user = &r.user;
            match policy::check(st, user.id, rcpt, from.as_deref(), short.as_deref(), spam).await {
                Decision::Deliver { spam } => plan.push((r, spam)),
                d => {
                    tracing::info!(
                        from = from.as_deref().unwrap_or(""),
                        mail_from = env.mail_from,
                        to = user.username,
                        verdict = short.as_deref().unwrap_or(""),
                        "refused: DMARC"
                    );
                    return Err(policy::refusal(d, from.as_deref()));
                }
            }
        }
        if report {
            crate::dmarc_reports::receive(&st.db, &st.cfg, &data).await;
        }
        for (r, spam) in plan {
            let user = &r.user;
            if let Err(e) = delivery::deliver_for_address(
                st,
                &r,
                Some(env.mail_from.as_str()),
                raw.clone(),
                short.clone(),
                spam,
            )
            .await
            {
                tracing::error!(user = user.username, "delivery failed: {e}");
                return Err(Reply::temp_fail("4.3.0 Temporary failure storing message"));
            }
            tracing::info!(
                from = env.mail_from,
                to = user.username,
                size = raw.len(),
                spam,
                "delivered"
            );
        }
        Ok(())
    }
}

pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect()
}

pub async fn run(st: State, listener: TcpListener, tls: Option<TlsAcceptor>) {
    let cfg = Arc::new(onyx_smtpd::Config {
        hostname: st.cfg.hostname.clone(),
        max_message_size: st.cfg.limits.max_message_size,
        max_recipients: st.cfg.limits.max_recipients,
        ..Default::default()
    });
    let handler = Arc::new(MxHandler { st: st.clone() });
    let conns = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("smtp accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            drop(sock);
            continue;
        };
        let (cfg, tls, handler) = (cfg.clone(), tls.clone(), handler.clone());
        tokio::spawn(async move {
            if let Err(e) = onyx_smtpd::serve(sock, peer, cfg, tls, handler).await {
                tracing::debug!(%peer, "smtp session ended: {e}");
            }
            drop(permit);
        });
    }
}
