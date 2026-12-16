//! TLS server configuration with automatic certificate reload.
//!
//! Certificates are typically managed by certbot (or another ACME client);
//! the files are re-read when their modification time changes, so renewals
//! need no restart.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

#[derive(Debug)]
pub struct ReloadingResolver {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<(Arc<CertifiedKey>, Option<SystemTime>)>,
}

fn load(cert: &PathBuf, key: &PathBuf) -> anyhow::Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {}", cert.display());
    }
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let provider = crate::server::crypto_provider();
    let signing = provider
        .key_provider
        .load_private_key(key)
        .context("unsupported private key")?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

fn mtime(p: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl ReloadingResolver {
    pub fn new(cert: PathBuf, key: PathBuf) -> anyhow::Result<Arc<Self>> {
        let ck = load(&cert, &key)?;
        let m = mtime(&cert);
        let r = Arc::new(Self {
            cert,
            key,
            current: RwLock::new((ck, m)),
        });
        let weak = Arc::downgrade(&r);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                let Some(r) = weak.upgrade() else { break };
                r.reload_if_changed();
            }
        });
        Ok(r)
    }

    fn reload_if_changed(&self) {
        let m = mtime(&self.cert);
        if m == self.current.read().unwrap().1 {
            return;
        }
        match load(&self.cert, &self.key) {
            Ok(ck) => {
                tracing::info!("reloaded TLS certificate {}", self.cert.display());
                *self.current.write().unwrap() = (ck, m);
            }
            Err(e) => tracing::warn!("TLS certificate reload failed: {e:#}"),
        }
    }
}

impl ResolvesServerCert for ReloadingResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().0.clone())
    }
}

pub fn server_config(
    resolver: Arc<ReloadingResolver>,
    alpn: &[&[u8]],
) -> Arc<rustls::ServerConfig> {
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::server::crypto_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}
