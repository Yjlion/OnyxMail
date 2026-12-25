//! Public key lookup (internal users and Web Key Directory) and WKD publishing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use axum::Json;
use axum::extract::{Path, Query, State as S};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use onyx_proto::{B64, KeyLookupResponse};
use serde::Deserialize;
use sha1::{Digest, Sha1};

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::state::State;
use crate::store;
use crate::util::normalize_address;

/// z-base-32 encoding used by WKD.
pub fn zbase32(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn wkd_hash(local_part: &str) -> String {
    zbase32(&Sha1::digest(local_part.to_lowercase().as_bytes()))
}

#[derive(Deserialize)]
pub struct LookupQuery {
    email: String,
}

pub async fn lookup(
    S(st): S<State>,
    _a: AuthUser,
    Query(q): Query<LookupQuery>,
) -> Result<Json<KeyLookupResponse>> {
    let email = normalize_address(&q.email);
    let Some((local, domain)) = email.rsplit_once('@') else {
        return Err(Error::BadRequest("invalid address".into()));
    };
    if st.cfg.is_local_domain(domain) {
        // Tagged and catch-all addresses are local too.
        let user = store::resolve(&st.db, &st.cfg.addressing.separator, &email)
            .await?
            .map(|r| r.user)
            .filter(|u| u.is_active());
        return Ok(Json(KeyLookupResponse {
            email,
            public_key: user.as_ref().and_then(|u| u.public_key.clone()).map(B64),
            internal: user.is_some(),
            source: if user.is_some() { "internal" } else { "none" }.into(),
        }));
    }
    let found = match st.key_cache.get(&email) {
        Some(f) => f,
        None => {
            let f = find_external(&st, &email, local, domain).await;
            st.key_cache.put(&email, f.clone());
            f
        }
    };
    let (source, key) = found.unzip();
    Ok(Json(KeyLookupResponse {
        email,
        source: source.unwrap_or("none").into(),
        public_key: key.map(B64),
        internal: false,
    }))
}

/// Where a key was found, and the key.
type Found = Option<(&'static str, Vec<u8>)>;

/// The key of an address elsewhere: from its domain's Web Key Directory,
/// or from Proton if that is who handles the domain's mail.
async fn find_external(st: &State, email: &str, local: &str, domain: &str) -> Found {
    let good = |k: &Vec<u8>| {
        onyx_crypto::PublicKey::from_bytes(k)
            .is_ok_and(|pk| pk.has_email(email) && onyx_crypto::message::can_encrypt_to(&pk))
    };
    if let Some(k) = wkd_fetch(st, local, domain).await.filter(good) {
        return Some(("wkd", k));
    }
    if st.cfg.keys.proton_lookup && proton_handles(st, domain).await {
        let k = hkp_fetch(&st.http, PROTON_KEYS, email).await?;
        return Some(("proton", k)).filter(|(_, k)| good(k));
    }
    None
}

const PROTON_KEYS: &str = "https://mail-api.proton.me";

/// Whether an MX host name is one of Proton's.
fn is_proton_mx(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "mail.protonmail.ch" | "mailsec.protonmail.ch" | "mail.proton.me" | "mailsec.proton.me"
    )
}

/// Whether mail for `domain` goes to Proton, so that asking Proton about an
/// address there tells it nothing it would not learn from the mail.
async fn proton_handles(st: &State, domain: &str) -> bool {
    let Some(dns) = &st.authenticator else {
        return false;
    };
    let lookup = dns.mx_lookup(domain, None::<&mail_auth::dns::NoCache>);
    let Ok(Ok(set)) = tokio::time::timeout(std::time::Duration::from_secs(5), lookup).await else {
        return false;
    };
    let mut hosts = set.records.iter().flat_map(|m| m.exchanges.iter());
    hosts.any(|h| is_proton_mx(h))
}

/// Fetch a key from an HKP key server; returns it in binary form.
async fn hkp_fetch(http: &reqwest::Client, base: &str, email: &str) -> Option<Vec<u8>> {
    let url = format!(
        "{base}/pks/lookup?op=get&options=mr&search={}",
        url_escape(email)
    );
    let body = fetch_key(http, &url).await?;
    onyx_crypto::PublicKey::from_bytes(&body)
        .ok()?
        .to_bytes()
        .ok()
}

/// Largest key we accept.
const MAX_KEY: usize = 256 * 1024;

async fn fetch_key(http: &reqwest::Client, url: &str) -> Option<Vec<u8>> {
    let mut r = http
        .get(url)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success())?;
    let mut out = Vec::new();
    while let Some(chunk) = r.chunk().await.ok()? {
        out.extend_from_slice(&chunk);
        if out.len() > MAX_KEY {
            return None;
        }
    }
    Some(out).filter(|b| !b.is_empty())
}

/// Recent lookup answers, so that typing addresses does not ask the same
/// servers over and over.
#[derive(Default)]
pub struct KeyCache(Mutex<HashMap<String, (Instant, Found)>>);

impl KeyCache {
    const MAX: usize = 5000;

    fn fresh(at: &Instant, f: &Found) -> bool {
        let keep = if f.is_some() { 3600 } else { 600 };
        at.elapsed().as_secs() < keep
    }

    fn get(&self, email: &str) -> Option<Found> {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.get(email)
            .filter(|(at, f)| Self::fresh(at, f))
            .map(|(_, f)| f.clone())
    }

    fn put(&self, email: &str, f: Found) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= Self::MAX {
            map.retain(|_, (at, f)| Self::fresh(at, f));
        }
        if map.len() >= Self::MAX {
            map.clear();
        }
        map.insert(email.to_string(), (Instant::now(), f));
    }
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn wkd_fetch(st: &State, local: &str, domain: &str) -> Option<Vec<u8>> {
    let hash = wkd_hash(local);
    let enc_local = url_escape(local);
    let urls = [
        format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={enc_local}"
        ),
        format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={enc_local}"),
    ];
    for url in urls {
        if let Some(k) = fetch_key(&st.http, &url).await {
            return Some(k);
        }
    }
    None
}

pub async fn wkd_policy() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/plain"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        "",
    )
}

async fn wkd_serve(st: &State, domain: Option<&str>, hash: &str, l: Option<&str>) -> Response {
    let domains: Vec<&str> = match domain {
        Some(d) => vec![d],
        None => st.cfg.domains.iter().map(String::as_str).collect(),
    };
    for d in domains {
        if !st.cfg.is_local_domain(d) {
            continue;
        }
        // Prefer the `l=` hint, otherwise scan users of the domain.
        let candidates: Vec<String> = match l {
            Some(l) => vec![format!("{}@{d}", l.to_lowercase())],
            None => sqlx::query_scalar(
                "SELECT username FROM users WHERE username LIKE ? AND public_key IS NOT NULL",
            )
            .bind(format!("%@{d}"))
            .fetch_all(&st.db)
            .await
            .unwrap_or_default(),
        };
        for addr in candidates {
            let local = addr.split('@').next().unwrap_or("");
            if wkd_hash(local) != hash {
                continue;
            }
            if let Ok(Some(u)) = store::user_by_name(&st.db, &addr).await
                && let (true, Some(pk)) = (u.is_active(), u.public_key)
            {
                return (
                    [
                        (header::CONTENT_TYPE, "application/octet-stream"),
                        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                    pk,
                )
                    .into_response();
            }
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

#[derive(Deserialize)]
pub struct WkdQuery {
    l: Option<String>,
}

pub async fn wkd_direct(
    S(st): S<State>,
    Path(hash): Path<String>,
    Query(q): Query<WkdQuery>,
) -> Response {
    wkd_serve(&st, None, &hash, q.l.as_deref()).await
}

pub async fn wkd_advanced(
    S(st): S<State>,
    Path((domain, hash)): Path<(String, String)>,
    Query(q): Query<WkdQuery>,
) -> Response {
    wkd_serve(&st, Some(&domain.to_lowercase()), &hash, q.l.as_deref()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proton_mx_hosts() {
        for ok in ["mail.protonmail.ch.", "MAILSEC.protonmail.ch"] {
            assert!(is_proton_mx(ok), "{ok}");
        }
        for bad in ["mail.protonmail.ch.evil.test", "xmail.protonmail.ch", ""] {
            assert!(!is_proton_mx(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn hkp_key_server() {
        let key = onyx_crypto::PrivateKey::generate("ann+x@proton.test")
            .unwrap()
            .public_key();
        let armored = key.to_armored().unwrap();
        let app = axum::Router::new().route(
            "/pks/lookup",
            axum::routing::get(move |Query(q): Query<HashMap<String, String>>| async move {
                if q["search"] == "ann+x@proton.test" && q["op"] == "get" {
                    (StatusCode::OK, armored)
                } else {
                    (StatusCode::NOT_FOUND, "No keys found".to_string())
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        crate::server::install_crypto_provider();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let got = hkp_fetch(&http, &base, "ann+x@proton.test").await.unwrap();
        assert_eq!(got, key.to_bytes().unwrap());
        assert!(hkp_fetch(&http, &base, "bob@proton.test").await.is_none());
    }

    #[test]
    fn cache_remembers_misses() {
        let c = KeyCache::default();
        assert_eq!(c.get("a@b.test"), None);
        c.put("a@b.test", None);
        assert_eq!(c.get("a@b.test"), Some(None));
        c.put("a@b.test", Some(("wkd", vec![1])));
        assert_eq!(c.get("a@b.test"), Some(Some(("wkd", vec![1]))));
    }

    #[test]
    fn wkd_hash_vector() {
        // Example from draft-koch-openpgp-webkey-service.
        assert_eq!(
            super::wkd_hash("Joe.Doe"),
            "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
        );
    }
}
