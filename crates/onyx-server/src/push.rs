//! Notifications of new mail through the browsers' push services.
//!
//! A notification says who wrote, when, and which message it is: never the
//! subject or the text. It is encrypted to the browser (RFC 8291), so the
//! push service (Mozilla, Google, Apple...) only sees that something
//! happened, when, and for which browser. The server identifies itself with
//! a key derived from the server secret (VAPID, RFC 8292).
//!
//! Sending is best effort: it runs in the background, never delays mail,
//! and what is pending when the server stops is lost.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use onyx_proto::{MessageMeta, flag, role};
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::config::PushConfig;
use crate::items::{self, kind};
use crate::util::now;

/// Browsers per user.
pub const MAX_SUBSCRIPTIONS: i64 = 20;
/// Mail arriving within this time makes one notification.
const GATHER: Duration = Duration::from_secs(2);
/// Browsers refresh their registration when the client is opened. One that
/// did not for this long is forgotten.
const FORGET_AFTER: i64 = 90 * 86400;

/// What is stored for a browser.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub endpoint: String,
    /// The browser's public key and secret, base64url.
    pub p256dh: String,
    pub auth: String,
    pub show_sender: bool,
    pub label: String,
    pub created_at: i64,
    /// The replica the browser uses; empty without replication. Message
    /// numbers mean nothing on the other one.
    pub node: String,
}

/// The decrypted notification, read by `sw.js`.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct Payload<'a> {
    /// "mail" or "reminder".
    t: &'a str,
    /// How many messages.
    n: u32,
    /// Seconds since 1970.
    at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mailbox: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    /// For a reminder: the event lasts whole days.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    day: bool,
}

#[derive(Debug, Clone)]
struct Pending {
    count: u32,
    from: Option<String>,
    at: i64,
    mailbox: i64,
    id: i64,
}

pub struct Pusher {
    db: SqlitePool,
    http: reqwest::Client,
    key: p256::ecdsa::SigningKey,
    /// Who runs this server, for the push service.
    contact: String,
    node: String,
    allow_private: bool,
    pending: Mutex<HashMap<i64, Pending>>,
}

impl Pusher {
    /// `None` when switched off.
    pub fn new(
        cfg: &PushConfig,
        node: &str,
        domain: &str,
        secret: &[u8; 32],
        db: SqlitePool,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let mut http = reqwest::Client::builder()
            .user_agent("OnyxMail")
            .timeout(Duration::from_secs(20))
            // Users choose the address, so it must not lead into the
            // server's own network: no redirects, no proxy, public only.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if !cfg.allow_private_endpoints {
            http = http.https_only(true).dns_resolver(Arc::new(PublicOnly));
        }
        Ok(Some(Arc::new(Self {
            db,
            http: http.build()?,
            key: vapid_key(secret),
            contact: format!("mailto:postmaster@{domain}"),
            node: node.to_string(),
            allow_private: cfg.allow_private_endpoints,
            pending: Default::default(),
        })))
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// The key browsers subscribe with, base64url.
    pub fn public_key(&self) -> String {
        B64URL.encode(self.key.verifying_key().to_encoded_point(false).as_bytes())
    }

    /// Whether `endpoint` may be stored.
    pub fn check_endpoint(&self, endpoint: &str) -> Result<(), &'static str> {
        let u = reqwest::Url::parse(endpoint).map_err(|_| "invalid push address")?;
        if endpoint.len() > 2048 || !u.username().is_empty() || u.password().is_some() {
            return Err("invalid push address");
        }
        if self.allow_private {
            return Ok(());
        }
        // An IP address would skip the check in the resolver.
        if u.scheme() != "https" || u.port().is_some() || u.domain().is_none() {
            return Err("push addresses must be https on a public host name");
        }
        Ok(())
    }

    /// A message arrived for `user_id`. `role` is the folder kind it was
    /// filed under.
    pub fn new_mail(self: &Arc<Self>, user_id: i64, role: &str, m: &MessageMeta, from: &str) {
        if matches!(role, role::SPAM | role::TRASH | role::SENT | role::DRAFTS)
            || m.flags.iter().any(|f| f == flag::SEEN)
        {
            return;
        }
        let from = Some(from.trim())
            .filter(|f| !f.is_empty() && f.len() <= 320)
            .map(str::to_string);
        {
            let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let next = Pending {
                count: p.get(&user_id).map_or(0, |p| p.count) + 1,
                from,
                at: m.received_at,
                mailbox: m.mailbox_id,
                id: m.id,
            };
            if p.insert(user_id, next).is_some() {
                return; // the task for this user takes it along
            }
        }
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(GATHER).await;
            let p = me
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&user_id);
            if let Some(p) = p
                && let Err(e) = me.send_mail(user_id, &p).await
            {
                tracing::warn!("push notifications: {e:#}");
            }
        });
    }

    async fn send_mail(&self, user_id: i64, p: &Pending) -> anyhow::Result<()> {
        self.send_all(user_id, |s| Payload {
            t: "mail",
            n: p.count,
            at: p.at,
            from: p.from.as_deref().filter(|_| s.show_sender),
            mailbox: (s.node == self.node).then_some(p.mailbox),
            id: (s.node == self.node).then_some(p.id),
            day: false,
        })
        .await
    }

    /// Remind the user of an event that starts at `at`. The other replica
    /// does the same for the browsers that use it.
    pub async fn remind(&self, user_id: i64, at: i64, day: bool) -> anyhow::Result<()> {
        let payload = |_: &Subscription| Payload {
            t: "reminder",
            n: 1,
            at,
            from: None,
            mailbox: None,
            id: None,
            day,
        };
        let subs = items::list(&self.db, user_id, kind::PUSH, "").await?;
        let own = |i: &items::Item| {
            serde_json::from_slice::<Subscription>(&i.data).is_ok_and(|s| s.node == self.node)
        };
        self.send_to(user_id, subs.into_iter().filter(own).collect(), payload)
            .await
    }

    /// Send every browser of the user its version of a notification.
    async fn send_all<'a>(
        &self,
        user_id: i64,
        payload: impl Fn(&Subscription) -> Payload<'a>,
    ) -> anyhow::Result<()> {
        let subs = items::list(&self.db, user_id, kind::PUSH, "").await?;
        self.send_to(user_id, subs, payload).await
    }

    async fn send_to<'a>(
        &self,
        user_id: i64,
        subs: Vec<items::Item>,
        payload: impl Fn(&Subscription) -> Payload<'a>,
    ) -> anyhow::Result<()> {
        let jobs = subs.iter().map(|item| {
            let sub = serde_json::from_slice::<Subscription>(&item.data).ok();
            let body = sub.as_ref().map(|s| serde_json::to_vec(&payload(s)));
            async move {
                let gone = match (sub, body) {
                    (Some(s), Some(Ok(b))) if item.updated_at > now() - FORGET_AFTER => {
                        self.send(&s, &b).await
                    }
                    _ => true,
                };
                gone.then_some(&item.tag)
            }
        });
        for tag in futures_util::future::join_all(jobs)
            .await
            .into_iter()
            .flatten()
        {
            let mut tx = self.db.begin().await?;
            items::delete(&mut tx, user_id, kind::PUSH, "", tag).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// Send one notification. True if the subscription no longer exists.
    async fn send(&self, s: &Subscription, payload: &[u8]) -> bool {
        // The address is a secret that allows pushing to the browser, so
        // only its host is logged.
        let host = reqwest::Url::parse(&s.endpoint)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        if self.check_endpoint(&s.endpoint).is_err() {
            return true;
        }
        let Some(auth) = self.vapid_header(&s.endpoint) else {
            return true;
        };
        for attempt in 0..2 {
            let Some(body) = encrypt(&s.p256dh, &s.auth, payload) else {
                return true;
            };
            let r = self
                .http
                .post(&s.endpoint)
                .header("authorization", &auth)
                .header("content-encoding", "aes128gcm")
                .header("content-type", "application/octet-stream")
                .header("ttl", "86400")
                .header("urgency", "normal")
                .body(body)
                .send()
                .await;
            let wait = match r {
                Ok(r) if r.status().is_success() => return false,
                Ok(r) if matches!(r.status().as_u16(), 404 | 410) => return true,
                Ok(r) if r.status().as_u16() == 429 || r.status().is_server_error() => r
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()?.parse().ok())
                    .unwrap_or(5u64),
                Ok(r) => {
                    tracing::warn!(host, status = %r.status(), "push service refused a notification");
                    return false;
                }
                Err(e) => {
                    tracing::debug!(host, "push service: {}", e.without_url());
                    5
                }
            };
            if attempt == 0 {
                tokio::time::sleep(Duration::from_secs(wait.min(60))).await;
            }
        }
        false
    }

    /// `Authorization` for a push service (RFC 8292): a short-lived token
    /// for its origin.
    fn vapid_header(&self, endpoint: &str) -> Option<String> {
        let aud = reqwest::Url::parse(endpoint)
            .ok()?
            .origin()
            .ascii_serialization();
        let claims = serde_json::json!({
            "aud": aud, "exp": now() + 12 * 3600, "sub": self.contact,
        });
        let head = B64URL.encode(r#"{"typ":"JWT","alg":"ES256"}"#);
        let text = format!("{head}.{}", B64URL.encode(claims.to_string()));
        let sig: p256::ecdsa::Signature = self.key.sign(text.as_bytes());
        Some(format!(
            "vapid t={text}.{}, k={}",
            B64URL.encode(sig.to_bytes()),
            self.public_key()
        ))
    }
}

fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .expect("short output");
    out
}

/// Derived from the server secret, so that both replicas use the same key
/// and a browser's registration works with either.
fn vapid_key(secret: &[u8; 32]) -> p256::ecdsa::SigningKey {
    (0u8..=255)
        .find_map(|i| {
            let k: [u8; 32] = hkdf(b"onyxmail push", secret, &[b"vapid ", &[i][..]].concat());
            p256::ecdsa::SigningKey::from_slice(&k).ok()
        })
        .expect("nearly every value is a valid key")
}

/// Encrypt a payload to a browser (RFC 8291). `None` if its keys are
/// invalid.
fn encrypt(p256dh: &str, auth: &str, data: &[u8]) -> Option<Vec<u8>> {
    let salt: [u8; 16] = rand::random();
    let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
    encrypt_with(p256dh, auth, data, &key, &salt)
}

fn encrypt_with(
    p256dh: &str,
    auth: &str,
    data: &[u8],
    key: &p256::SecretKey,
    salt: &[u8; 16],
) -> Option<Vec<u8>> {
    let (theirs, auth) = parse_keys(p256dh, auth)?;
    let ours = key.public_key().to_encoded_point(false);
    let shared = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), theirs.as_affine());
    let point = theirs.to_encoded_point(false);
    let info = [b"WebPush: info\0", point.as_bytes(), ours.as_bytes()].concat();
    let ikm: [u8; 32] = hkdf(&auth, shared.raw_secret_bytes(), &info);
    let cek: [u8; 16] = hkdf(salt, &ikm, b"Content-Encoding: aes128gcm\0");
    let nonce: [u8; 12] = hkdf(salt, &ikm, b"Content-Encoding: nonce\0");
    // One record; 2 marks the last one.
    let plain = [data, &[2]].concat();
    let ct = aes_gcm::Aes128Gcm::new(&cek.into())
        .encrypt(&nonce.into(), plain.as_slice())
        .ok()?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&4096u32.to_be_bytes());
    out.push(ours.as_bytes().len() as u8);
    out.extend_from_slice(ours.as_bytes());
    out.extend_from_slice(&ct);
    Some(out)
}

/// The browser's public key and 16-byte secret.
pub fn parse_keys(p256dh: &str, auth: &str) -> Option<(p256::PublicKey, Vec<u8>)> {
    let decode = |s: &str| B64URL.decode(s.trim_end_matches('=')).ok();
    let key = p256::PublicKey::from_sec1_bytes(&decode(p256dh)?).ok()?;
    let auth = decode(auth)?;
    (auth.len() == 16).then_some((key, auth))
}

/// Resolves host names, leaving out addresses that are not on the public
/// internet.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let all = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = all.filter(|a| is_public(a.ip())).collect();
            if public.is_empty() {
                return Err("not a public address".into());
            }
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => is_public_v4(a),
        IpAddr::V6(a) => is_public_v6(a),
    }
}

fn is_public_v4(a: Ipv4Addr) -> bool {
    let [x, y, z, _] = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_documentation()
        || x == 0
        || x >= 240
        || (x == 100 && y & 0xC0 == 64)
        || (x == 192 && y == 0 && z == 0)
        || (x == 198 && y & 0xFE == 18))
}

fn is_public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    // Addresses that stand for an IPv4 address: judge that one.
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if a.to_ipv4_mapped().is_some() || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return is_public_v4(v4(s[1], s[2]));
    }
    // Global unicast, without documentation and Teredo.
    s[0] & 0xE000 == 0x2000 && !(s[0] == 0x2001 && matches!(s[1], 0 | 0xdb8))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8291, appendix A.
    #[test]
    fn rfc8291_vector() {
        let key = B64URL
            .decode("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
            .unwrap();
        let salt = B64URL.decode("DGv6ra1nlYgDCS1FRnbzlw").unwrap();
        let out = encrypt_with(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            "BTBZMqHH6r4Tts7J_aSIgg",
            b"When I grow up, I want to be a watermelon",
            &p256::SecretKey::from_slice(&key).unwrap(),
            &salt.try_into().unwrap(),
        );
        assert_eq!(
            B64URL.encode(out.unwrap()),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml\
             mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT\
             pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn public_addresses() {
        for (a, public) in [
            ("8.8.8.8", true),
            ("2a00:1450::1", true),
            ("127.0.0.1", false),
            ("10.1.2.3", false),
            ("169.254.169.254", false),
            ("100.64.0.1", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("::1", false),
            ("::", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("::ffff:10.0.0.1", false),
            ("64:ff9b::a00:1", false),
            ("2002:7f00:1::", false),
        ] {
            assert_eq!(is_public(a.parse().unwrap()), public, "{a}");
        }
    }
}
