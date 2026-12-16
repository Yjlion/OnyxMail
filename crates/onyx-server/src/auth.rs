//! Credentials and sessions.
//!
//! Clients never send the password: they send `auth_key`, derived on the
//! client (see `onyx_crypto::kdf`). The server stores `argon2id(auth_key)`.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::SqlitePool;

use crate::error::{Error, Result};
use crate::state::State;
use crate::store::{self, User};
use crate::util::{now, sha256_hex};

/// Cheap server-side hashing: `auth_key` is already a 256-bit KDF output, so
/// this only guards against a stolen database being used to log in directly.
fn hasher() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8 * 1024, 1, 1, None).unwrap(),
    )
}

pub fn hash_auth_key(auth_key: &[u8]) -> Result<String> {
    if auth_key.len() != 32 {
        return Err(Error::BadRequest("auth_key must be 32 bytes".into()));
    }
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    hasher()
        .hash_password(auth_key, &salt)
        .map(|h| h.to_string())
        .map_err(|e| Error::Internal(anyhow::anyhow!("hash: {e}")))
}

pub fn verify_auth_key(auth_key: &[u8], phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| hasher().verify_password(auth_key, &h).is_ok())
}

/// Deterministic fake salt for unknown users so `prelogin` does not reveal
/// which accounts exist.
pub fn fake_salt(secret: &[u8; 32], username: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(b"onyx-fake-salt:");
    mac.update(username.trim().to_lowercase().as_bytes());
    mac.finalize().into_bytes()[..16].to_vec()
}

pub async fn create_session(db: &SqlitePool, user_id: i64, client: Option<&str>) -> Result<String> {
    let token = crate::util::new_token();
    let t = now();
    sqlx::query("INSERT INTO sessions (token_hash, user_id, client, created_at, last_used) VALUES (?, ?, ?, ?, ?)")
        .bind(sha256_hex(token.as_bytes()))
        .bind(user_id)
        .bind(client.map(|c| c.chars().take(64).collect::<String>()))
        .bind(t)
        .bind(t)
        .execute(db)
        .await?;
    Ok(token)
}

pub async fn delete_session(db: &SqlitePool, token: &str) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(sha256_hex(token.as_bytes()))
        .execute(db)
        .await?;
    Ok(())
}

/// Sessions idle for longer than this expire.
const SESSION_IDLE_SECS: i64 = 30 * 86400;

pub async fn session_user(db: &SqlitePool, token: &str) -> Result<Option<User>> {
    let h = sha256_hex(token.as_bytes());
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT user_id, last_used FROM sessions WHERE token_hash = ?")
            .bind(&h)
            .fetch_optional(db)
            .await?;
    let Some((uid, last_used)) = row else {
        return Ok(None);
    };
    let t = now();
    if t - last_used > SESSION_IDLE_SECS {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(&h)
            .execute(db)
            .await?;
        return Ok(None);
    }
    if t - last_used > 60 {
        sqlx::query("UPDATE sessions SET last_used = ? WHERE token_hash = ?")
            .bind(t)
            .bind(&h)
            .execute(db)
            .await?;
    }
    let user = store::user_by_id(db, uid).await?;
    Ok(user.filter(|u| u.is_active()))
}

/// Extractor: the authenticated user. Accepts `Authorization: Bearer <token>`,
/// or `?access_token=` (for EventSource, which cannot set headers).
pub struct AuthUser {
    pub user: User,
    pub token: String,
}

fn bearer(parts: &Parts) -> Option<String> {
    if let Some(v) = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(t) = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
    {
        return Some(t.trim().to_string());
    }
    parts.uri.query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("access_token=").map(|t| t.to_string()))
    })
}

impl FromRequestParts<State> for AuthUser {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, st: &State) -> Result<Self> {
        let token = bearer(parts).ok_or(Error::Unauthorized)?;
        let user = session_user(&st.db, &token)
            .await?
            .ok_or(Error::Unauthorized)?;
        Ok(AuthUser { user, token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verify() {
        let k = [3u8; 32];
        let h = hash_auth_key(&k).unwrap();
        assert!(verify_auth_key(&k, &h));
        assert!(!verify_auth_key(&[4u8; 32], &h));
        assert_eq!(fake_salt(&[1; 32], "A@b"), fake_salt(&[1; 32], "a@b"));
    }
}
