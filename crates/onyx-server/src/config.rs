//! Server configuration (`onyx.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public host name of this server (MX target, HELO name, TLS cert name).
    pub hostname: String,
    /// Mail domains hosted here. The first one is the primary domain.
    pub domains: Vec<String>,
    /// Directory for the database, blobs and keys.
    pub data_dir: PathBuf,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Send outbound mail through this relay instead of directly to MX hosts.
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    #[serde(default)]
    pub dkim: DkimConfig,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    /// Serve HTTPS using `[tls]`. Set to false when behind a reverse proxy.
    #[serde(default = "yes")]
    pub tls: bool,
    /// Optional plain-HTTP listener that redirects to HTTPS (e.g. 0.0.0.0:80).
    #[serde(default)]
    pub redirect_listen: Option<SocketAddr>,
    /// Trust `X-Forwarded-For` (only when behind a reverse proxy).
    #[serde(default)]
    pub trust_proxy: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:443".parse().unwrap(),
            tls: true,
            redirect_listen: None,
            trust_proxy: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// MX listener. Set to `None`/omit `listen` to disable inbound mail.
    #[serde(default = "default_smtp_listen")]
    pub listen: Option<SocketAddr>,
    /// Verify SPF, DKIM and DMARC on inbound mail.
    #[serde(default = "yes")]
    pub verify_auth: bool,
    /// DNS block lists checked against the connecting IP.
    #[serde(default)]
    pub dnsbl: Vec<String>,
    /// Refuse outbound delivery to MX hosts that do not offer STARTTLS.
    #[serde(default)]
    pub require_tls_outbound: bool,
    /// Port used for outbound delivery to MX hosts (25 except in tests).
    #[serde(default = "default_mx_port")]
    pub outbound_port: u16,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            listen: default_smtp_listen(),
            verify_auth: true,
            dnsbl: vec![],
            require_tls_outbound: false,
            outbound_port: 25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain (e.g. Let's Encrypt fullchain.pem). Reloaded automatically when it changes.
    pub cert: PathBuf,
    /// PEM private key.
    pub key: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub host: String,
    #[serde(default = "default_relay_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// "starttls" (default), "implicit" (port 465) or "none" (testing only).
    #[serde(default = "default_relay_security")]
    pub security: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimConfig {
    pub selector: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Default for DkimConfig {
    fn default() -> Self {
        Self {
            selector: "onyx".into(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_max_message")]
    pub max_message_size: usize,
    #[serde(default = "default_max_rcpts")]
    pub max_recipients: usize,
    /// Outbound messages per user per hour.
    #[serde(default = "default_send_rate")]
    pub send_per_hour: u32,
    /// Aliases a user may create.
    #[serde(default = "default_aliases")]
    pub max_aliases: u32,
    /// Days a failing outbound message is retried before bouncing.
    #[serde(default = "default_retry_days")]
    pub retry_days: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_size: default_max_message(),
            max_recipients: default_max_rcpts(),
            send_per_hour: default_send_rate(),
            max_aliases: default_aliases(),
            retry_days: default_retry_days(),
        }
    }
}

fn yes() -> bool {
    true
}
fn default_smtp_listen() -> Option<SocketAddr> {
    Some("0.0.0.0:25".parse().unwrap())
}
fn default_mx_port() -> u16 {
    25
}
fn default_relay_port() -> u16 {
    587
}
fn default_relay_security() -> String {
    "starttls".into()
}
fn default_max_message() -> usize {
    25 * 1024 * 1024
}
fn default_max_rcpts() -> usize {
    50
}
fn default_send_rate() -> u32 {
    200
}
fn default_aliases() -> u32 {
    10
}
fn default_retry_days() -> u32 {
    5
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn normalize(&mut self) {
        self.hostname = self.hostname.trim().to_lowercase();
        for d in &mut self.domains {
            *d = d.trim().trim_start_matches('@').to_lowercase();
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.domains.is_empty() {
            bail!("at least one domain is required");
        }
        if self.hostname.is_empty() {
            bail!("hostname is required");
        }
        if self.http.tls && self.tls.is_none() {
            bail!(
                "http.tls = true requires a [tls] section (or set http.tls = false behind a reverse proxy)"
            );
        }
        if let Some(r) = &self.relay
            && !["starttls", "implicit", "none"].contains(&r.security.as_str())
        {
            bail!("relay.security must be starttls, implicit or none");
        }
        Ok(())
    }

    pub fn primary_domain(&self) -> &str {
        &self.domains[0]
    }

    pub fn is_local_domain(&self, domain: &str) -> bool {
        let d = domain.trim().to_lowercase();
        self.domains.contains(&d)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("onyx.db")
    }

    pub fn blob_dir(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }

    pub fn secret_path(&self) -> PathBuf {
        self.data_dir.join("server.secret")
    }

    pub fn dkim_dir(&self) -> PathBuf {
        self.data_dir.join("dkim")
    }

    pub fn example(hostname: &str, domain: &str, data_dir: &Path) -> String {
        format!(
            r#"# OnyxMail server configuration

# Public host name of this server. Point the MX record of your domain(s) here.
hostname = "{hostname}"

# Mail domains served by this instance. The first is the primary domain.
domains = ["{domain}"]

# Database, encrypted message blobs and keys live here. Back it up!
data_dir = "{data_dir}"

[http]
# Web client + API. Use "127.0.0.1:8080" and tls = false behind a reverse proxy.
listen = "0.0.0.0:443"
tls = true
# redirect_listen = "0.0.0.0:80"

[tls]
# e.g. from certbot: certbot certonly --standalone -d {hostname}
# Certificates are re-read automatically when the files change.
cert = "/etc/letsencrypt/live/{hostname}/fullchain.pem"
key = "/etc/letsencrypt/live/{hostname}/privkey.pem"

[smtp]
listen = "0.0.0.0:25"
verify_auth = true
# dnsbl = ["zen.spamhaus.org"]
# require_tls_outbound = false

# Uncomment when your network blocks outbound port 25.
# [relay]
# host = "smtp.example-relay.com"
# port = 587
# username = "user"
# password = "secret"
# security = "starttls"   # or "implicit" for port 465

[dkim]
selector = "onyx"

[limits]
max_message_size = 26214400
send_per_hour = 200
"#,
            data_dir = data_dir.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses() {
        let text = Config::example(
            "mail.example.com",
            "example.com",
            Path::new("/var/lib/onyx"),
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.normalize();
        cfg.validate().unwrap();
        assert_eq!(cfg.primary_domain(), "example.com");
        assert!(cfg.relay.is_none());
    }
}
