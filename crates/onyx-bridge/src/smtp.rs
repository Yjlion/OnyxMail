//! Local SMTP submission: mail clients hand outgoing mail to the bridge,
//! which encrypts it per recipient and submits it via the API.

use std::sync::Arc;

use onyx_smtpd::{Envelope, Handler, Reply, Session};
use tokio::net::TcpListener;

use crate::cache::Account;
use crate::vault::ct_eq;

pub struct Submission {
    pub accounts: Arc<Vec<Arc<Account>>>,
}

impl Submission {
    fn account(&self, s: &Session) -> Option<&Arc<Account>> {
        let who = s.authenticated_as.as_deref()?;
        self.accounts.iter().find(|a| a.address() == who)
    }
}

impl Handler for Submission {
    async fn auth(&self, _s: &Session, user: &str, pass: &str) -> Option<String> {
        self.accounts
            .iter()
            .find(|a| {
                a.address().eq_ignore_ascii_case(user.trim()) && ct_eq(&a.bridge_password, pass)
            })
            .map(|a| a.address().to_string())
    }

    async fn mail_from(&self, s: &Session, from: &str) -> Result<(), Reply> {
        let a = self
            .account(s)
            .ok_or_else(|| Reply::new(530, "5.7.0 Authentication required"))?;
        if a.session
            .account
            .addresses
            .iter()
            .any(|x| x.eq_ignore_ascii_case(from))
        {
            Ok(())
        } else {
            Err(Reply::new(
                553,
                format!(
                    "5.7.1 You may only send as {}",
                    a.session.account.addresses.join(", ")
                ),
            ))
        }
    }

    async fn rcpt_to(&self, _s: &Session, _e: &Envelope, _rcpt: &str) -> Result<(), Reply> {
        Ok(())
    }

    async fn data(&self, s: &Session, env: &Envelope, data: Vec<u8>) -> Result<(), Reply> {
        let a = self
            .account(s)
            .ok_or_else(|| Reply::new(530, "5.7.0 Authentication required"))?;
        match a
            .session
            .send_raw(&env.mail_from, &env.rcpt_to, &data)
            .await
        {
            Ok(r) => {
                tracing::info!(
                    from = env.mail_from,
                    internal = r.delivered_internal,
                    external = r.queued_external,
                    "sent"
                );
                let _ = a.sync().await;
                Ok(())
            }
            Err(onyx_client::Error::Api {
                status, message, ..
            }) if (400..500).contains(&status) && status != 429 => {
                Err(Reply::new(554, format!("5.7.0 {message}")))
            }
            Err(e) => Err(Reply::temp_fail(format!("4.3.0 {e}"))),
        }
    }
}

pub async fn run(listener: TcpListener, accounts: Arc<Vec<Arc<Account>>>) {
    let cfg = Arc::new(onyx_smtpd::Config {
        hostname: "localhost".into(),
        enable_auth: true,
        require_auth: true,
        // Only ever bound to loopback; there is nothing to encrypt against.
        allow_plaintext_auth: true,
        ..Default::default()
    });
    let handler = Arc::new(Submission { accounts });
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let (cfg, handler) = (cfg.clone(), handler.clone());
        tokio::spawn(async move {
            if let Err(e) = onyx_smtpd::serve(sock, peer, cfg, None, handler).await {
                tracing::debug!(%peer, "smtp session ended: {e}");
            }
        });
    }
}
