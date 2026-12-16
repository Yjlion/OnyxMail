//! DKIM keys (generated at `init`) and signing of outbound mail.

use std::path::Path;

use anyhow::Context;
use base64::Engine;
use mail_auth::crypto::{Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::DkimSigner;
use mail_auth::headers::HeaderWriter;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};

const SIGNED_HEADERS: [&str; 9] = [
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
];

pub struct DkimKeys {
    selector: String,
    rsa_der: Vec<u8>,
    ed_der: Vec<u8>,
}

fn rsa_path(dir: &Path) -> std::path::PathBuf {
    dir.join("rsa.pk8")
}
fn ed_path(dir: &Path) -> std::path::PathBuf {
    dir.join("ed25519.pk8")
}

impl DkimKeys {
    /// Generate keys in `dir` if they do not exist yet.
    pub fn generate_if_missing(dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        if !rsa_path(dir).exists() {
            let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048)?;
            let der = key.to_pkcs8_der()?;
            write_private(&rsa_path(dir), der.as_bytes())?;
        }
        if !ed_path(dir).exists() {
            let der = Ed25519Key::generate_pkcs8().map_err(|e| anyhow::anyhow!("{e}"))?;
            write_private(&ed_path(dir), &der)?;
        }
        Ok(())
    }

    pub fn load(dir: &Path, selector: &str) -> anyhow::Result<Self> {
        let rsa_der = std::fs::read(rsa_path(dir))
            .with_context(|| format!("reading DKIM key in {}", dir.display()))?;
        let ed_der = std::fs::read(ed_path(dir))?;
        let k = Self {
            selector: selector.to_string(),
            rsa_der,
            ed_der,
        };
        k.rsa()?;
        k.ed()?;
        Ok(k)
    }

    fn rsa(&self) -> anyhow::Result<RsaKey<Sha256>> {
        RsaKey::<Sha256>::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs8(
            self.rsa_der.clone().into(),
        ))
        .map_err(|e| anyhow::anyhow!("{e}"))
    }

    fn ed(&self) -> anyhow::Result<Ed25519Key> {
        Ed25519Key::from_pkcs8_der(&self.ed_der).map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Prepend RSA and Ed25519 DKIM-Signature headers for `domain` to `message`.
    pub fn sign(&self, domain: &str, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        let rsa_sig = DkimSigner::from_key(self.rsa()?)
            .domain(domain)
            .selector(&self.selector)
            .headers(SIGNED_HEADERS)
            .sign(message)
            .map_err(|e| anyhow::anyhow!("dkim rsa: {e}"))?;
        let ed_sig = DkimSigner::from_key(self.ed()?)
            .domain(domain)
            .selector(format!("{}-ed", self.selector))
            .headers(SIGNED_HEADERS)
            .sign(message)
            .map_err(|e| anyhow::anyhow!("dkim ed25519: {e}"))?;
        let mut out = Vec::with_capacity(message.len() + 1024);
        out.extend_from_slice(ed_sig.to_header().as_bytes());
        out.extend_from_slice(rsa_sig.to_header().as_bytes());
        out.extend_from_slice(message);
        Ok(out)
    }

    /// DNS TXT records to publish: `(name, value)`.
    pub fn dns_records(&self, domain: &str) -> anyhow::Result<Vec<(String, String)>> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let rsa = rsa::RsaPrivateKey::from_pkcs8_der(&self.rsa_der)?;
        let rsa_pub = rsa.to_public_key().to_public_key_der()?;
        let ed_pub = self.ed()?.public_key();
        Ok(vec![
            (
                format!("{}._domainkey.{domain}", self.selector),
                format!("v=DKIM1; k=rsa; p={}", b64.encode(rsa_pub.as_bytes())),
            ),
            (
                format!("{}-ed._domainkey.{domain}", self.selector),
                format!("v=DKIM1; k=ed25519; p={}", b64.encode(ed_pub)),
            ),
        ])
    }
}

fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
