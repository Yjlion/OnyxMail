//! Public key lookup (internal users and Web Key Directory) and WKD publishing.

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
    let key = wkd_fetch(&st, local, domain).await;
    let key =
        key.filter(|k| onyx_crypto::PublicKey::from_bytes(k).is_ok_and(|pk| pk.has_email(&email)));
    Ok(Json(KeyLookupResponse {
        email,
        source: if key.is_some() { "wkd" } else { "none" }.into(),
        public_key: key.map(B64),
        internal: false,
    }))
}

async fn wkd_fetch(st: &State, local: &str, domain: &str) -> Option<Vec<u8>> {
    let hash = wkd_hash(local);
    let enc_local: String = local
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let urls = [
        format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={enc_local}"
        ),
        format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={enc_local}"),
    ];
    for url in urls {
        let resp = st
            .http
            .get(&url)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;
        if let Ok(r) = resp
            && r.status().is_success()
            && let Ok(b) = r.bytes().await
            && !b.is_empty()
            && b.len() < 256 * 1024
        {
            return Some(b.to_vec());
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
    #[test]
    fn wkd_hash_vector() {
        // Example from draft-koch-openpgp-webkey-service.
        assert_eq!(
            super::wkd_hash("Joe.Doe"),
            "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
        );
    }
}
