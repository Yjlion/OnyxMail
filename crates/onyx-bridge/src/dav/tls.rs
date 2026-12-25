//! TLS for phones. The certificate files are read again when they change,
//! so a renewed certificate needs no restart.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

#[derive(Debug)]
struct Files {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Files {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let c = self.current.read().unwrap_or_else(|e| e.into_inner());
        Some(c.clone())
    }
}

#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn load(cert: &Path, key: &Path) -> anyhow::Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let c = CertifiedKey::from_der(certs, key, &provider())
        .context("the certificate and key cannot be used")?;
    Ok(Arc::new(c))
}

fn changed_at(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn acceptor(cert: PathBuf, key: PathBuf) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let files = Arc::new(Files {
        current: RwLock::new(load(&cert, &key)?),
        cert,
        key,
    });
    let provider = Arc::new(provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(files.clone());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut last = changed_at(&files.cert);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            let at = changed_at(&files.cert);
            if at == last {
                continue;
            }
            match load(&files.cert, &files.key) {
                Ok(c) => {
                    *files.current.write().unwrap_or_else(|e| e.into_inner()) = c;
                    last = at;
                    tracing::info!("loaded the new certificate");
                }
                Err(e) => tracing::warn!("keeping the old certificate: {e:#}"),
            }
        }
    });
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}
