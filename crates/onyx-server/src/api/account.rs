use axum::Json;
use axum::extract::{Path, State as S};
use axum::http::HeaderMap;
use onyx_crypto::{KdfParams, PublicKey};
use onyx_proto::*;

use crate::auth::{self, AuthUser};
use crate::error::{Error, Result};
use crate::state::State;
use crate::store::{self, User};
use crate::util::{domain_of, normalize_address, now, sha256_hex};

pub async fn info(S(st): S<State>) -> Json<ServerInfo> {
    Json(ServerInfo {
        name: st.cfg.hostname.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        domains: st.cfg.domains.clone(),
    })
}

fn kdf_of(u: &User) -> Kdf {
    Kdf {
        m_cost: u.kdf_m.unwrap_or(0) as u32,
        t_cost: u.kdf_t.unwrap_or(0) as u32,
        p_cost: u.kdf_p.unwrap_or(0) as u32,
    }
}

fn default_kdf() -> Kdf {
    let d = KdfParams::default();
    Kdf {
        m_cost: d.m_cost,
        t_cost: d.t_cost,
        p_cost: d.p_cost,
    }
}

pub async fn prelogin(
    S(st): S<State>,
    Json(req): Json<PreloginRequest>,
) -> Result<Json<PreloginResponse>> {
    let user = store::user_by_name(&st.db, &req.username)
        .await?
        .filter(|u| u.is_active());
    Ok(Json(match user {
        Some(u) => PreloginResponse {
            salt: B64(u.salt.clone().unwrap_or_default()),
            kdf: kdf_of(&u),
        },
        None => PreloginResponse {
            salt: B64(auth::fake_salt(&st.secret, &req.username)),
            kdf: default_kdf(),
        },
    }))
}

async fn invite_user(st: &State, token: &str) -> Result<User> {
    let uid: Option<i64> =
        sqlx::query_scalar("SELECT user_id FROM invites WHERE token_hash = ? AND expires_at > ?")
            .bind(sha256_hex(token.as_bytes()))
            .bind(now())
            .fetch_optional(&st.db)
            .await?;
    let uid = uid.ok_or(Error::NotFound)?;
    store::user_by_id(&st.db, uid).await?.ok_or(Error::NotFound)
}

pub async fn invite_info(S(st): S<State>, Path(token): Path<String>) -> Result<Json<InviteInfo>> {
    let u = invite_user(&st, &token).await?;
    Ok(Json(InviteInfo {
        username: u.username,
        kdf: default_kdf(),
    }))
}

fn validate_credentials(salt: &[u8], kdf: &Kdf, auth_key: &[u8]) -> Result<()> {
    if salt.len() < 16 || salt.len() > 64 {
        return Err(Error::BadRequest("salt must be 16-64 bytes".into()));
    }
    if auth_key.len() != 32 {
        return Err(Error::BadRequest("auth_key must be 32 bytes".into()));
    }
    let p = KdfParams {
        m_cost: kdf.m_cost,
        t_cost: kdf.t_cost,
        p_cost: kdf.p_cost,
    };
    p.validate().map_err(|e| Error::BadRequest(e.to_string()))?;
    Ok(())
}

pub async fn signup(
    S(st): S<State>,
    Json(req): Json<SignupRequest>,
) -> Result<Json<LoginResponse>> {
    let user = invite_user(&st, &req.invite_token).await?;
    if normalize_address(&req.username) != user.username {
        return Err(Error::BadRequest("username does not match invite".into()));
    }
    validate_credentials(&req.salt.0, &req.kdf, &req.auth_key.0)?;
    let pk = PublicKey::from_bytes(&req.public_key.0)
        .map_err(|e| Error::BadRequest(format!("invalid public key: {e}")))?;
    if !pk.has_email(&user.username) {
        return Err(Error::BadRequest(
            "public key has no user ID for this address".into(),
        ));
    }
    if req.locked_private_key.0.len() < 40 || req.locked_private_key.0.len() > 64 * 1024 {
        return Err(Error::BadRequest("invalid locked key".into()));
    }
    let hash = auth::hash_auth_key(&req.auth_key.0)?;
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "UPDATE users SET display_name = ?, salt = ?, kdf_m = ?, kdf_t = ?, kdf_p = ?, auth_hash = ?, public_key = ?, fingerprint = ?, locked_key = ? WHERE id = ?",
    )
    .bind(req.display_name.as_deref().map(|s| s.trim().chars().take(100).collect::<String>()).filter(|s| !s.is_empty()))
    .bind(&req.salt.0)
    .bind(req.kdf.m_cost as i64)
    .bind(req.kdf.t_cost as i64)
    .bind(req.kdf.p_cost as i64)
    .bind(&hash)
    .bind(pk.to_bytes().map_err(|e| Error::Internal(e.into()))?)
    .bind(pk.fingerprint())
    .bind(&req.locked_private_key.0)
    .bind(user.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM invites WHERE user_id = ?")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(user = user.username, "signup completed");
    let user = store::user_by_id(&st.db, user.id)
        .await?
        .ok_or(Error::NotFound)?;
    let token = auth::create_session(&st.db, user.id, Some("web")).await?;
    Ok(Json(login_response(&st, &user, token).await?))
}

async fn account_of(st: &State, u: &User) -> Result<Account> {
    Ok(Account {
        id: u.id,
        username: u.username.clone(),
        display_name: u.display_name.clone(),
        addresses: store::addresses(&st.db, u).await?,
        public_key: B64(u.public_key.clone().unwrap_or_default()),
        fingerprint: u.fingerprint.clone().unwrap_or_default(),
        is_admin: u.is_admin,
    })
}

async fn login_response(st: &State, u: &User, token: String) -> Result<LoginResponse> {
    Ok(LoginResponse {
        token,
        account: account_of(st, u).await?,
        locked_private_key: B64(u.locked_key.clone().unwrap_or_default()),
    })
}

pub async fn login(
    S(st): S<State>,
    headers: HeaderMap,
    super::Peer(peer): super::Peer,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>> {
    let ip = super::client_ip(&st, &headers, peer);
    let name = normalize_address(&req.username);
    let ip_key = format!("ip:{ip}");
    let user_key = format!("user:{name}");
    if st.login_limiter.is_limited(&ip_key) || st.login_limiter.is_limited(&user_key) {
        return Err(Error::RateLimited);
    }
    let user = store::user_by_name(&st.db, &name)
        .await?
        .filter(|u| u.is_active());
    let ok = match &user {
        Some(u) => auth::verify_auth_key(&req.auth_key.0, u.auth_hash.as_deref().unwrap_or("")),
        None => {
            // Equalise timing with a dummy verification.
            let _ = auth::hash_auth_key(&[0u8; 32]);
            false
        }
    };
    if !ok {
        st.login_limiter.hit(&ip_key);
        st.login_limiter.hit(&user_key);
        tracing::info!(user = name, ip, "login failed");
        return Err(Error::InvalidCredentials);
    }
    let user = user.unwrap();
    st.login_limiter.reset(&user_key);
    let token = auth::create_session(&st.db, user.id, req.client.as_deref()).await?;
    Ok(Json(login_response(&st, &user, token).await?))
}

pub async fn logout(S(st): S<State>, a: AuthUser) -> Result<Json<serde_json::Value>> {
    auth::delete_session(&st.db, &a.token).await?;
    Ok(Json(serde_json::json!({})))
}

pub async fn account(S(st): S<State>, a: AuthUser) -> Result<Json<Account>> {
    Ok(Json(account_of(&st, &a.user).await?))
}

pub async fn change_password(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>> {
    if !auth::verify_auth_key(
        &req.current_auth_key.0,
        a.user.auth_hash.as_deref().unwrap_or(""),
    ) {
        return Err(Error::InvalidCredentials);
    }
    validate_credentials(&req.salt.0, &req.kdf, &req.auth_key.0)?;
    let hash = auth::hash_auth_key(&req.auth_key.0)?;
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE users SET salt = ?, kdf_m = ?, kdf_t = ?, kdf_p = ?, auth_hash = ?, locked_key = ? WHERE id = ?")
        .bind(&req.salt.0)
        .bind(req.kdf.m_cost as i64)
        .bind(req.kdf.t_cost as i64)
        .bind(req.kdf.p_cost as i64)
        .bind(&hash)
        .bind(&req.locked_private_key.0)
        .bind(a.user.id)
        .execute(&mut *tx)
        .await?;
    // Log out every other session.
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
        .bind(a.user.id)
        .bind(sha256_hex(a.token.as_bytes()))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({})))
}

pub async fn list_aliases(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<String>>> {
    let v: Vec<String> =
        sqlx::query_scalar("SELECT address FROM aliases WHERE user_id = ? ORDER BY address")
            .bind(a.user.id)
            .fetch_all(&st.db)
            .await?;
    Ok(Json(v))
}

pub async fn add_alias(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<AliasRequest>,
) -> Result<Json<Vec<String>>> {
    let addr = normalize_address(&req.address);
    if !onyx_smtpd::valid_address(&addr)
        || !domain_of(&addr).is_some_and(|d| st.cfg.is_local_domain(d))
    {
        return Err(Error::BadRequest(
            "alias must be an address on a local domain".into(),
        ));
    }
    let local = addr.split('@').next().unwrap_or("");
    if [
        "postmaster",
        "abuse",
        "mailer-daemon",
        "hostmaster",
        "webmaster",
        "admin",
        "root",
    ]
    .contains(&local)
        && !a.user.is_admin
    {
        return Err(Error::Forbidden("reserved address".into()));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM aliases WHERE user_id = ?")
        .bind(a.user.id)
        .fetch_one(&st.db)
        .await?;
    if count >= st.cfg.limits.max_aliases as i64 {
        return Err(Error::Forbidden("alias limit reached".into()));
    }
    if store::user_by_address(&st.db, &addr).await?.is_some() {
        return Err(Error::Conflict("address already in use".into()));
    }
    sqlx::query("INSERT INTO aliases (address, user_id) VALUES (?, ?)")
        .bind(&addr)
        .bind(a.user.id)
        .execute(&st.db)
        .await?;
    list_aliases(S(st), a).await
}

pub async fn delete_alias(
    S(st): S<State>,
    a: AuthUser,
    Path(address): Path<String>,
) -> Result<Json<Vec<String>>> {
    sqlx::query("DELETE FROM aliases WHERE address = ? AND user_id = ?")
        .bind(normalize_address(&address))
        .bind(a.user.id)
        .execute(&st.db)
        .await?;
    list_aliases(S(st), a).await
}
