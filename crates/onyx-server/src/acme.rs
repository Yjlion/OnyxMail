//! Built-in ACME client (Let's Encrypt) using the HTTP-01 challenge.
//!
//! The certificate is stored in `data_dir/acme/` and served for HTTPS and
//! SMTP STARTTLS. Until the first certificate is issued a self-signed
//! placeholder is used. The certificate is renewed 30 days before expiry,
//! or when the configured names change.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};

use crate::state::State;
use crate::tls::ReloadingResolver;
use crate::util::now;

/// Pending HTTP-01 challenges: token -> key authorization.
pub type Challenges = Arc<RwLock<HashMap<String, String>>>;

const RENEW_BEFORE: i64 = 30 * 86400;

/// Answer `GET /.well-known/acme-challenge/{token}`.
pub fn challenge_response(ch: &Challenges, token: &str) -> Option<String> {
    ch.read().unwrap().get(token).cloned()
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(tmp, path)
}

/// Does the served certificate need (re)issuing? Returns the reason.
pub fn renewal_reason(resolver: &ReloadingResolver, wanted: &[String]) -> Option<String> {
    if resolver.is_placeholder() {
        return Some("no certificate yet".into());
    }
    let Some((not_after, names)) = resolver.details() else {
        return Some("certificate unreadable".into());
    };
    if let Some(missing) = wanted.iter().find(|w| !names.contains(w)) {
        return Some(format!("{missing} not covered"));
    }
    let left = not_after - now();
    (left < RENEW_BEFORE).then(|| format!("expires in {} days", left / 86400))
}

/// Keep the certificate valid forever.
pub async fn run(st: State, resolver: Arc<ReloadingResolver>) {
    let mut failures = 0u32;
    loop {
        let wanted = st.cfg.acme_domains();
        let wait = match renewal_reason(&resolver, &wanted) {
            None => Duration::from_secs(12 * 3600),
            Some(reason) => {
                tracing::info!("requesting certificate for {wanted:?}: {reason}");
                match obtain(&st, &wanted).await.and_then(|()| resolver.reload()) {
                    Ok(()) => {
                        failures = 0;
                        tracing::info!("certificate issued for {wanted:?}");
                        Duration::from_secs(12 * 3600)
                    }
                    Err(e) => {
                        failures += 1;
                        // 5 min, 20 min, 80 min ... capped at 6 h; stays well
                        // inside Let's Encrypt's failed-validation limits.
                        let secs = (300u64 << (2 * (failures - 1).min(4))).min(6 * 3600);
                        tracing::warn!(
                            "ACME certificate request failed (retry in {} min): {e:#}",
                            secs / 60
                        );
                        Duration::from_secs(secs)
                    }
                }
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn account(st: &State) -> anyhow::Result<Account> {
    let acme = st.cfg.acme.as_ref().context("[acme] not configured")?;
    let dir = st.cfg.acme_dir();
    std::fs::create_dir_all(&dir)?;
    let url = acme.directory_url().to_string();
    // One account per CA so switching staging <-> production just works.
    let file = dir.join(format!(
        "account-{}.json",
        &crate::util::sha256_hex(url.as_bytes())[..12]
    ));
    let builder = || match &acme.ca_root {
        Some(p) => Account::builder_with_root(p),
        None => Account::builder(),
    };
    if let Ok(text) = std::fs::read_to_string(&file) {
        let creds: AccountCredentials = serde_json::from_str(&text)?;
        return Ok(builder()?.from_credentials(creds).await?);
    }
    let contact = acme.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, creds) = builder()?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            url,
            None,
        )
        .await?;
    write_private(&file, serde_json::to_string_pretty(&creds)?.as_bytes())?;
    tracing::info!("registered ACME account {}", account.id());
    Ok(account)
}

/// Run one order to completion and write `cert.pem` / `key.pem`.
pub async fn obtain(st: &State, names: &[String]) -> anyhow::Result<()> {
    let account = account(st).await?;
    let ids: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&ids)).await?;
    let mut tokens = vec![];
    let result = async {
        let mut authzs = order.authorizations();
        while let Some(a) = authzs.next().await {
            let mut a = a?;
            match a.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => bail!("authorization for {:?} is {s:?}", a.identifier()),
            }
            let mut ch = a
                .challenge(ChallengeType::Http01)
                .context("CA offered no http-01 challenge")?;
            let token = ch.token.clone();
            st.acme_challenges
                .write()
                .unwrap()
                .insert(token.clone(), ch.key_authorization().as_str().to_string());
            tokens.push(token);
            ch.set_ready().await?;
        }
        let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
        let status = order.poll_ready(&retry).await?;
        if status != OrderStatus::Ready {
            bail!(
                "order is {status:?} (is port 80 reachable from the internet at {}?)",
                names.join(", ")
            );
        }
        let key_pem = order.finalize().await?;
        let chain_pem = order.poll_certificate(&retry).await?;
        Ok((key_pem, chain_pem))
    }
    .await;
    {
        let mut ch = st.acme_challenges.write().unwrap();
        for t in &tokens {
            ch.remove(t);
        }
    }
    let (key_pem, chain_pem) = result?;
    let dir = st.cfg.acme_dir();
    write_private(&dir.join("key.pem"), key_pem.as_bytes())?;
    write_private(&dir.join("cert.pem"), chain_pem.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renewal_decisions() {
        crate::server::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let want = vec!["mx.example.com".to_string()];
        let r = ReloadingResolver::new_acme(c.clone(), k.clone(), &want).unwrap();
        assert_eq!(renewal_reason(&r, &want).unwrap(), "no certificate yet");

        // rcgen's default validity runs to 4096, so only coverage matters here.
        let ck = rcgen::generate_simple_self_signed(want.clone()).unwrap();
        std::fs::write(&c, ck.cert.pem()).unwrap();
        std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        r.reload().unwrap();
        assert_eq!(renewal_reason(&r, &want), None);
        let more = vec!["mx.example.com".into(), "mta-sts.example.com".into()];
        assert!(renewal_reason(&r, &more).unwrap().contains("mta-sts"));

        let ch: Challenges = Default::default();
        ch.write().unwrap().insert("tok".into(), "tok.thumb".into());
        assert_eq!(challenge_response(&ch, "tok").as_deref(), Some("tok.thumb"));
        assert_eq!(challenge_response(&ch, "nope"), None);
    }
}
