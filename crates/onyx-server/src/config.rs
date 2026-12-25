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
    /// Obtain and renew certificates from Let's Encrypt (or another ACME CA).
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// Local LMTP listener for handing mail over from another MTA.
    #[serde(default)]
    pub lmtp: Option<LmtpConfig>,
    /// Send outbound mail through this relay instead of directly to MX hosts.
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    #[serde(default)]
    pub dkim: DkimConfig,
    #[serde(default)]
    pub limits: Limits,
    /// Two-node active-active replication with a peer server.
    #[serde(default)]
    pub replication: Option<ReplicationConfig>,
    #[serde(default)]
    pub masked: MaskedConfig,
    /// Receive DMARC aggregate (RUA) and failure (RUF) reports.
    #[serde(default)]
    pub dmarc_reports: DmarcReportsConfig,
    /// Sub-addressing (`user+tag@`).
    #[serde(default)]
    pub addressing: AddressingConfig,
    /// Looking up keys of outside recipients.
    #[serde(default)]
    pub keys: KeysConfig,
    /// Notifications of new mail in the browser.
    #[serde(default)]
    pub push: PushConfig,
    /// Prometheus metrics endpoint; off when absent.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// Passkeys (WebAuthn).
    #[serde(default)]
    pub webauthn: WebauthnConfig,
}

/// Passkeys (see `crate::webauthn`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebauthnConfig {
    /// Relying-party ID: the domain passkeys are bound to. Defaults to
    /// `hostname`. Changing it later makes existing passkeys stop working.
    #[serde(default)]
    pub rp_id: Option<String>,
    /// Origins the web client is served from. Defaults to
    /// `https://<rp_id>`; with `rp_id = "localhost"`, any
    /// `http://localhost:<port>` is accepted too (development).
    #[serde(default)]
    pub origins: Vec<String>,
}

impl Config {
    pub fn rp_id(&self) -> &str {
        self.webauthn.rp_id.as_deref().unwrap_or(&self.hostname)
    }

    /// Whether a browser origin may use passkeys for this server.
    pub fn origin_allowed(&self, origin: &str) -> bool {
        let rp = self.rp_id();
        if self.webauthn.origins.is_empty() {
            if origin == format!("https://{rp}") {
                return true;
            }
        } else if self.webauthn.origins.iter().any(|o| o == origin) {
            return true;
        }
        rp == "localhost"
            && (origin == "http://localhost"
                || origin
                    .strip_prefix("http://localhost:")
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
    }
}

/// The Prometheus endpoint (see `crate::metrics`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Where `/metrics` is served (plain HTTP). Keep it on localhost or a
    /// private network.
    #[serde(default = "default_metrics_listen")]
    pub listen: SocketAddr,
    /// If set, scrapers must send `Authorization: Bearer <token>`.
    #[serde(default)]
    pub token: Option<String>,
}

fn default_metrics_listen() -> SocketAddr {
    "127.0.0.1:9469".parse().unwrap()
}

/// Where keys of outside recipients are looked up, besides their domain's
/// Web Key Directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysConfig {
    /// Ask Proton's key server for recipients whose domain's mail is
    /// handled by Proton. Other addresses are never sent to Proton.
    #[serde(default = "yes")]
    pub proton_lookup: bool,
}

impl Default for KeysConfig {
    fn default() -> Self {
        Self {
            proton_lookup: true,
        }
    }
}

/// Notifications through the browsers' push services (see `crate::push`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Also send to push services on private addresses or without HTTPS,
    /// for a push service in your own network. Users choose the address,
    /// so this lets them make the server send requests there.
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_private_endpoints: false,
        }
    }
}

/// How recipient addresses are matched (see `store::resolve`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressingConfig {
    /// Separator between an address and its tag: mail for `ann+news@x` goes
    /// to `ann@x`. Empty turns sub-addressing off.
    #[serde(default = "default_separator")]
    pub separator: String,
}

impl Default for AddressingConfig {
    fn default() -> Self {
        Self {
            separator: default_separator(),
        }
    }
}

fn default_separator() -> String {
    "+".into()
}

/// DMARC reports about our own domains (see `crate::dmarc_reports`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DmarcReportsConfig {
    /// Addresses that receive reports (the `rua=`/`ruf=` targets). Mail to
    /// them is parsed and stored for the admin portal instead of being
    /// delivered to a mailbox.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Reports older than this are deleted.
    #[serde(default = "default_dmarc_retention")]
    pub retention_days: u32,
}

impl Default for DmarcReportsConfig {
    fn default() -> Self {
        Self {
            addresses: vec![],
            retention_days: default_dmarc_retention(),
        }
    }
}

fn default_dmarc_retention() -> u32 {
    180
}

/// Masked email addresses (see `crate::masked`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskedConfig {
    /// Domain new masked addresses are made on (one of `domains`); default
    /// the first domain.
    #[serde(default)]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationConfig {
    /// This node: "a" or "b" (the other node uses the other letter).
    pub node_id: String,
    /// Base URL of the peer's replication listener, e.g.
    /// "https://mx2.example.com:8443".
    pub peer_url: String,
    /// Replication listener for the peer to pull from.
    #[serde(default = "default_repl_listen")]
    pub listen: SocketAddr,
    /// Serve the listener over TLS with this server's certificate. Set to
    /// false only on a private link (VPN, WireGuard).
    #[serde(default = "yes")]
    pub tls: bool,
    /// File with the key both nodes share (`onyx-server replication init`).
    /// Defaults to `<data_dir>/replication.key`.
    #[serde(default)]
    pub shared_key_file: Option<PathBuf>,
    /// Keep changes the peer has not fetched for this many days. A peer
    /// away longer needs `onyx-server replication resync`.
    #[serde(default = "default_log_retention")]
    pub log_retention_days: u32,
}

fn default_repl_listen() -> SocketAddr {
    "0.0.0.0:8443".parse().unwrap()
}

fn default_log_retention() -> u32 {
    30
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
    /// MX listener. `"off"` disables inbound SMTP (e.g. when another MTA
    /// receives mail and hands it over through LMTP).
    #[serde(default = "default_smtp_listen", deserialize_with = "addr_or_off")]
    pub listen: Option<SocketAddr>,
    /// Verify SPF, DKIM and DMARC on inbound mail.
    #[serde(default = "yes")]
    pub verify_auth: bool,
    /// What to do with mail that does not pass DMARC (no aligned SPF or
    /// DKIM pass, including domains without a DMARC record) and whose
    /// sender the recipient has not whitelisted.
    #[serde(default)]
    pub dmarc_fail: DmarcFail,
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
            dmarc_fail: DmarcFail::default(),
            dnsbl: vec![],
            require_tls_outbound: false,
            outbound_port: 25,
        }
    }
}

/// Action for inbound mail that fails DMARC from a sender the recipient has
/// not whitelisted (contacts or allow-list).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DmarcFail {
    /// Refuse the message with `550 5.7.1`.
    #[default]
    Reject,
    /// Accept it into the Spam folder.
    Spam,
    /// No enforcement: only mail failing a `reject`/`quarantine` policy goes to Spam.
    Off,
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
pub struct AcmeConfig {
    /// Contact address for expiry notices from the CA (optional).
    #[serde(default)]
    pub email: Option<String>,
    /// Use the Let's Encrypt staging CA (untrusted certificates, high rate limits).
    #[serde(default)]
    pub staging: bool,
    /// Custom ACME directory URL; overrides `staging`.
    #[serde(default)]
    pub directory: Option<String>,
    /// Extra names for the certificate. `hostname` is always included.
    #[serde(default)]
    pub domains: Vec<String>,
    /// PEM root certificate of a private ACME CA (testing with Pebble).
    #[serde(default)]
    pub ca_root: Option<PathBuf>,
}

impl AcmeConfig {
    pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
    pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

    pub fn directory_url(&self) -> &str {
        match &self.directory {
            Some(d) => d,
            None if self.staging => Self::LETS_ENCRYPT_STAGING,
            None => Self::LETS_ENCRYPT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LmtpConfig {
    /// Address to listen on, normally loopback (e.g. 127.0.0.1:24).
    pub listen: SocketAddr,
    /// Permit a non-loopback listen address. LMTP has no authentication:
    /// anyone who can connect can deliver mail to your users.
    #[serde(default)]
    pub allow_remote: bool,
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
    /// Address-book contacts a user may keep.
    #[serde(default = "default_contacts")]
    pub max_contacts: u32,
    /// Calendar events per user.
    #[serde(default = "default_events")]
    pub max_events: u32,
    /// Entries in a user's list of always-accepted senders.
    #[serde(default = "default_allow")]
    pub max_allowed_senders: u32,
    /// Masked addresses a user may create (deleted ones count too).
    #[serde(default = "default_masked")]
    pub max_masked: u32,
    /// Storage per user (encrypted mail), for users without a quota of
    /// their own. A number of bytes or a size such as "5G"; 0 is unlimited.
    #[serde(default, deserialize_with = "de_size")]
    pub default_quota: u64,
    /// How far ahead a message can be scheduled, in days.
    #[serde(default = "default_schedule_days")]
    pub max_schedule_days: u32,
    /// Messages a user may have waiting to be sent.
    #[serde(default = "default_max_scheduled")]
    pub max_scheduled: u32,
}

fn default_schedule_days() -> u32 {
    365
}
fn default_max_scheduled() -> u32 {
    100
}

pub use onyx_proto::parse_size;

fn de_size<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Size {
        N(u64),
        S(String),
    }
    match Size::deserialize(d)? {
        Size::N(n) => Ok(n),
        Size::S(s) => {
            parse_size(&s).ok_or_else(|| serde::de::Error::custom(format!("invalid size {s:?}")))
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_size: default_max_message(),
            max_recipients: default_max_rcpts(),
            send_per_hour: default_send_rate(),
            max_aliases: default_aliases(),
            retry_days: default_retry_days(),
            max_contacts: default_contacts(),
            max_events: default_events(),
            max_allowed_senders: default_allow(),
            max_masked: default_masked(),
            default_quota: 0,
            max_schedule_days: default_schedule_days(),
            max_scheduled: default_max_scheduled(),
        }
    }
}

fn addr_or_off<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<SocketAddr>, D::Error> {
    let s = String::deserialize(d)?;
    match s.trim() {
        "" | "off" | "none" | "false" => Ok(None),
        a => a.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

fn default_events() -> u32 {
    50_000
}

fn default_contacts() -> u32 {
    10_000
}
fn default_allow() -> u32 {
    1_000
}
fn default_masked() -> u32 {
    5_000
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
        if let Some(d) = &mut self.masked.domain {
            *d = d.trim().trim_start_matches('@').to_lowercase();
        }
        for a in &mut self.dmarc_reports.addresses {
            *a = crate::util::normalize_address(a);
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.domains.is_empty() {
            bail!("at least one domain is required");
        }
        if self.hostname.is_empty() {
            bail!("hostname is required");
        }
        if let Some(d) = &self.masked.domain
            && !self.is_local_domain(d)
        {
            bail!("masked.domain {d} is not one of the configured domains");
        }
        for a in &self.dmarc_reports.addresses {
            if !crate::util::domain_of(a).is_some_and(|d| self.is_local_domain(d)) {
                bail!("dmarc_reports address {a} is not on one of the configured domains");
            }
        }
        if !matches!(
            self.addressing.separator.as_str(),
            "" | "+" | "-" | "_" | "."
        ) {
            bail!("addressing.separator must be one of \"+\", \"-\", \"_\", \".\" or \"\" (off)");
        }
        if self.tls.is_some() && self.acme.is_some() {
            bail!("use either [tls] (certificate files) or [acme] (automatic), not both");
        }
        if self.http.tls && self.tls.is_none() && self.acme.is_none() {
            bail!(
                "http.tls = true requires a [tls] or [acme] section (or set http.tls = false behind a reverse proxy)"
            );
        }
        if let Some(l) = &self.lmtp
            && !l.allow_remote
            && !l.listen.ip().is_loopback()
        {
            bail!(
                "lmtp.listen {} is not a loopback address; set lmtp.allow_remote = true if you really mean it",
                l.listen
            );
        }
        if let Some(r) = &self.relay
            && !["starttls", "implicit", "none"].contains(&r.security.as_str())
        {
            bail!("relay.security must be starttls, implicit or none");
        }
        if let Some(r) = &self.replication {
            if r.node_id != "a" && r.node_id != "b" {
                bail!("replication.node_id must be \"a\" or \"b\"");
            }
            if !r.peer_url.starts_with("https://") && !r.peer_url.starts_with("http://") {
                bail!(
                    "replication.peer_url must start with https:// (or http:// on a private link)"
                );
            }
            if r.tls && self.tls.is_none() && self.acme.is_none() {
                bail!(
                    "replication.tls = true needs a [tls] or [acme] certificate (or tls = false on a private link)"
                );
            }
        }
        Ok(())
    }

    /// Plain-HTTP listener: explicit `redirect_listen`, or port 80 when ACME
    /// needs it for HTTP-01 challenges.
    pub fn redirect_listen(&self) -> Option<SocketAddr> {
        self.http
            .redirect_listen
            .or_else(|| self.acme.as_ref().map(|_| "0.0.0.0:80".parse().unwrap()))
    }

    /// Names on the ACME certificate: the hostname first, then extras.
    pub fn acme_domains(&self) -> Vec<String> {
        let mut v = vec![self.hostname.clone()];
        if let Some(a) = &self.acme {
            for d in &a.domains {
                let d = d.trim().to_lowercase();
                if !d.is_empty() && !v.contains(&d) {
                    v.push(d);
                }
            }
        }
        v
    }

    pub fn acme_dir(&self) -> PathBuf {
        self.data_dir.join("acme")
    }

    pub fn primary_domain(&self) -> &str {
        &self.domains[0]
    }

    /// Domain for new masked addresses.
    pub fn masked_domain(&self) -> &str {
        self.masked
            .domain
            .as_deref()
            .unwrap_or_else(|| self.domains.first().map(String::as_str).unwrap_or(""))
    }

    /// Whether mail to `addr` is a DMARC report to parse.
    pub fn is_dmarc_report_address(&self, addr: &str) -> bool {
        let a = crate::util::normalize_address(addr);
        self.dmarc_reports.addresses.contains(&a)
    }

    /// One of our domains, or a subdomain of one.
    pub fn is_own_domain(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_lowercase();
        self.domains
            .iter()
            .any(|o| d == *o || d.strip_suffix(o.as_str()).is_some_and(|p| p.ends_with('.')))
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

    pub fn replication_key_path(&self) -> PathBuf {
        self.replication
            .as_ref()
            .and_then(|r| r.shared_key_file.clone())
            .unwrap_or_else(|| self.data_dir.join("replication.key"))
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

# Automatic certificates from Let's Encrypt (HTTP-01 on port 80).
# The certificate covers the hostname and is renewed 30 days before expiry.
[acme]
# email = "admin@{domain}"
# staging = true        # try the staging CA first to avoid rate limits

# Or use certificate files managed elsewhere (remove [acme] above):
# [tls]
# cert = "/etc/letsencrypt/live/{hostname}/fullchain.pem"
# key = "/etc/letsencrypt/live/{hostname}/privkey.pem"

[smtp]
listen = "0.0.0.0:25"
verify_auth = true
# dnsbl = ["zen.spamhaus.org"]
# require_tls_outbound = false

# Accept mail handed over by a local MTA (Postfix, Exim...) over LMTP.
# [lmtp]
# listen = "127.0.0.1:24"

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
# max_contacts = 10000          # address-book entries per user
# max_events = 50000            # calendar events per user
# max_allowed_senders = 1000    # always-accepted sender patterns per user
# max_masked = 5000             # masked addresses per user
# default_quota = "5G"          # storage per user; 0 = unlimited (default)

# Masked email: one address per website, created from the web client.
# [masked]
# domain = "{domain}"           # default: the first domain

# Sub-addressing: mail for you+anything@{domain} reaches you@{domain}.
# [addressing]
# separator = "+"               # "" turns it off

# Prometheus metrics (queue, deliveries, certificate expiry) on a
# separate port. See doc/metrics.md.
# [metrics]
# listen = "127.0.0.1:9469"
# token = "a long random string"   # optional: require a bearer token

# Two servers in two places, each with its own storage, both receiving mail
# and serving users; changes are copied both ways. See doc/replication.md.
# [replication]
# node_id = "a"                               # "b" on the other server
# peer_url = "https://mx2.{domain}:8443"
# listen = "0.0.0.0:8443"
"#,
            data_dir = data_dir.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("5G"), Some(5 << 30));
        assert_eq!(parse_size("5 GiB"), Some(5 << 30));
        assert_eq!(parse_size("1.5m"), Some(3 << 19));
        assert_eq!(parse_size("200MB"), Some(200 << 20));
        assert_eq!(parse_size("lots"), None);
        assert_eq!(parse_size(""), None);
        let l: Limits = toml::from_str("default_quota = \"2G\"").unwrap();
        assert_eq!(l.default_quota, 2 << 30);
        let l: Limits = toml::from_str("default_quota = 1000").unwrap();
        assert_eq!(l.default_quota, 1000);
    }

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
        assert!(cfg.acme.is_some());
        assert_eq!(cfg.redirect_listen(), Some("0.0.0.0:80".parse().unwrap()));
        assert_eq!(cfg.acme_domains(), ["mail.example.com"]);
    }

    fn parse(extra: &str) -> anyhow::Result<Config> {
        let mut cfg: Config = toml::from_str(&format!(
            "hostname = \"mx.example.com\"\ndomains = [\"example.com\"]\ndata_dir = \"/tmp/x\"\n{extra}"
        ))?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn tls_acme_lmtp_rules() {
        assert!(parse("").is_err(), "https without a certificate source");
        assert!(parse("[tls]\ncert = \"a\"\nkey = \"b\"\n[acme]\n").is_err());
        let c = parse(
            "[acme]\nstaging = true\ndomains = [\"MTA-STS.example.com\", \"mx.example.com\"]\n",
        )
        .unwrap();
        assert_eq!(
            c.acme.as_ref().unwrap().directory_url(),
            AcmeConfig::LETS_ENCRYPT_STAGING
        );
        assert_eq!(c.acme_domains(), ["mx.example.com", "mta-sts.example.com"]);
        assert!(parse("[http]\nlisten = \"127.0.0.1:8080\"\ntls = false\n[lmtp]\nlisten = \"0.0.0.0:24\"\n").is_err());
        let c = parse(
            "[http]\nlisten = \"127.0.0.1:8080\"\ntls = false\n[smtp]\nlisten = \"off\"\n[lmtp]\nlisten = \"127.0.0.1:24\"\n",
        )
        .unwrap();
        assert!(c.smtp.listen.is_none());
        assert!(c.redirect_listen().is_none());
        assert_eq!(c.lmtp.unwrap().listen.port(), 24);
    }
}
