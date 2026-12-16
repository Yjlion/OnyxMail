//! TLS server configuration with automatic certificate reload.
//!
//! Certificates come either from files managed elsewhere (certbot, a
//! company PKI...), which are re-read when their modification time changes,
//! or from the built-in ACME client ([`crate::acme`]), which writes the same
//! kind of files and asks for an immediate reload. Renewals never need a restart.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// Where the served certificate comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Files,
    Acme,
}

#[derive(Debug)]
struct Current {
    key: Arc<CertifiedKey>,
    mtime: Option<SystemTime>,
    /// Self-signed stand-in used until ACME obtains a real certificate.
    placeholder: bool,
}

#[derive(Debug)]
pub struct ReloadingResolver {
    cert: PathBuf,
    key: PathBuf,
    pub source: Source,
    current: RwLock<Current>,
}

fn load(cert: &Path, key: &Path) -> anyhow::Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {}", cert.display());
    }
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    certified_key(certs, key)
}

fn certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> anyhow::Result<Arc<CertifiedKey>> {
    let provider = crate::server::crypto_provider();
    let signing = provider
        .key_provider
        .load_private_key(key)
        .context("unsupported private key")?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

/// A throwaway self-signed certificate for `names`.
pub fn self_signed(names: &[String]) -> anyhow::Result<Arc<CertifiedKey>> {
    let ck = rcgen::generate_simple_self_signed(names.to_vec())?;
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    certified_key(vec![cert], key)
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Expiry (unix seconds) and DNS names of a DER certificate.
pub fn cert_details(der: &[u8]) -> Option<(i64, Vec<String>)> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let mut names = vec![];
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                names.push(d.to_string());
            }
        }
    }
    Some((not_after, names))
}

impl ReloadingResolver {
    /// Serve the certificate files at `cert` / `key`, failing if they are unusable.
    pub fn new(cert: PathBuf, key: PathBuf) -> anyhow::Result<Arc<Self>> {
        let ck = load(&cert, &key)?;
        Ok(Self::start(cert, key, Source::Files, ck, false))
    }

    /// For ACME: serve the stored certificate if there is one, otherwise a
    /// self-signed placeholder until the first certificate is issued.
    pub fn new_acme(cert: PathBuf, key: PathBuf, names: &[String]) -> anyhow::Result<Arc<Self>> {
        let (ck, placeholder) = match load(&cert, &key) {
            Ok(ck) => (ck, false),
            Err(_) => (self_signed(names)?, true),
        };
        Ok(Self::start(cert, key, Source::Acme, ck, placeholder))
    }

    fn start(
        cert: PathBuf,
        key: PathBuf,
        source: Source,
        ck: Arc<CertifiedKey>,
        placeholder: bool,
    ) -> Arc<Self> {
        let m = if placeholder { None } else { mtime(&cert) };
        let r = Arc::new(Self {
            cert,
            key,
            source,
            current: RwLock::new(Current {
                key: ck,
                mtime: m,
                placeholder,
            }),
        });
        let weak = Arc::downgrade(&r);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                let Some(r) = weak.upgrade() else { break };
                r.reload_if_changed();
            }
        });
        r
    }

    pub fn reload_if_changed(&self) {
        let m = mtime(&self.cert);
        if m.is_none() || m == self.current.read().unwrap().mtime {
            return;
        }
        if let Err(e) = self.reload() {
            tracing::warn!("TLS certificate reload failed: {e:#}");
        }
    }

    /// Re-read the certificate files now.
    pub fn reload(&self) -> anyhow::Result<()> {
        let ck = load(&self.cert, &self.key)?;
        tracing::info!("loaded TLS certificate {}", self.cert.display());
        *self.current.write().unwrap() = Current {
            key: ck,
            mtime: mtime(&self.cert),
            placeholder: false,
        };
        Ok(())
    }

    pub fn is_placeholder(&self) -> bool {
        self.current.read().unwrap().placeholder
    }

    /// Expiry (unix seconds) and names of the certificate being served.
    pub fn details(&self) -> Option<(i64, Vec<String>)> {
        let cur = self.current.read().unwrap();
        cert_details(cur.key.cert.first()?.as_ref())
    }
}

impl ResolvesServerCert for ReloadingResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().key.clone())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn placeholder_then_reload() {
        crate::server::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let names = vec!["mx.example.com".to_string()];
        let r = ReloadingResolver::new_acme(c.clone(), k.clone(), &names).unwrap();
        assert!(r.is_placeholder());
        assert_eq!(r.details().unwrap().1, names);

        let ck = rcgen::generate_simple_self_signed(vec!["new.example.com".into()]).unwrap();
        std::fs::write(&c, ck.cert.pem()).unwrap();
        std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        r.reload_if_changed();
        assert!(!r.is_placeholder());
        let (exp, n) = r.details().unwrap();
        assert_eq!(n, ["new.example.com"]);
        assert!(exp > crate::util::now());
    }
}
