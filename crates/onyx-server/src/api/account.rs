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
        features: vec![FEATURE_SPLIT_DELIVERY.into()],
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
    crate::replication::log_user(&mut tx, user.id).await?;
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
        prefs: u.prefs(),
        totp_enabled: u.totp_secret.is_some(),
        passkeys: super::passkeys::count(&st.db, u.id).await?,
    })
}

async fn login_response(st: &State, u: &User, token: String) -> Result<LoginResponse> {
    Ok(LoginResponse {
        token,
        account: account_of(st, u).await?,
        locked_private_key: B64(u.locked_key.clone().unwrap_or_default()),
    })
}

/// Check username and password, counting failures against the rate limit.
/// Returns the user and the limiter keys.
async fn check_password(
    st: &State,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
    req: &LoginRequest,
) -> Result<(User, String, String)> {
    let ip = super::client_ip(st, headers, peer);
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
    Ok((user.unwrap(), ip_key, user_key))
}

/// The second factors an account accepts, after its password checks out;
/// with a passkey challenge when it has passkeys.
pub async fn second_factor_options(
    S(st): S<State>,
    headers: HeaderMap,
    super::Peer(peer): super::Peer,
    Json(req): Json<LoginRequest>,
) -> Result<Json<SecondFactorOptions>> {
    let (user, _, _) = check_password(&st, &headers, peer, &req).await?;
    Ok(Json(SecondFactorOptions {
        totp: user.totp_secret.is_some(),
        passkey: super::passkeys::request(&st, &user).await?,
    }))
}

pub async fn login(
    S(st): S<State>,
    headers: HeaderMap,
    super::Peer(peer): super::Peer,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>> {
    let (user, ip_key, user_key) = check_password(&st, &headers, peer, &req).await?;
    let name = &user.username;
    if super::passkeys::second_factor_required(&st, &user).await? {
        let factor = Factor {
            totp: req.totp.as_deref(),
            recovery: req.recovery_code.as_deref(),
            passkey: req.passkey.as_ref(),
        };
        match second_factor(&st, &user, factor).await {
            Ok(()) => {}
            Err(Error::TotpInvalid) => {
                st.login_limiter.hit(&ip_key);
                st.login_limiter.hit(&user_key);
                tracing::info!(user = name, "login failed: wrong second factor");
                return Err(Error::TotpInvalid);
            }
            Err(e) => return Err(e),
        }
    }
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

pub async fn get_filters(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<Rule>>> {
    Ok(Json(crate::filters::server_rules(&st.db, a.user.id).await?))
}

pub async fn set_filters(
    S(st): S<State>,
    a: AuthUser,
    Json(rules): Json<Vec<Rule>>,
) -> Result<Json<Vec<Rule>>> {
    crate::filters::set_server_rules(&st.db, a.user.id, &rules).await?;
    Ok(Json(crate::filters::server_rules(&st.db, a.user.id).await?))
}

pub async fn get_client_rules(S(st): S<State>, a: AuthUser) -> Result<Json<ClientRules>> {
    Ok(Json(crate::filters::client_rules(&st.db, a.user.id).await?))
}

pub async fn set_client_rules(
    S(st): S<State>,
    a: AuthUser,
    Json(r): Json<ClientRules>,
) -> Result<Json<serde_json::Value>> {
    crate::filters::set_client_rules(&st.db, a.user.id, &r).await?;
    Ok(Json(serde_json::json!({})))
}

pub async fn get_autoreply(S(st): S<State>, a: AuthUser) -> Result<Json<AutoReply>> {
    Ok(Json(crate::autoreply::get(&st.db, a.user.id).await?))
}

pub async fn set_autoreply(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<AutoReply>,
) -> Result<Json<AutoReply>> {
    crate::autoreply::set(&st.db, a.user.id, &req).await?;
    Ok(Json(crate::autoreply::get(&st.db, a.user.id).await?))
}

pub async fn usage(S(st): S<State>, a: AuthUser) -> Result<Json<Usage>> {
    Ok(Json(Usage {
        used: store::usage(&st.db, a.user.id).await?,
        quota: a.user.quota(&st.cfg),
    }))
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
    // Their notifications stop too. The client in use signs up again.
    crate::items::delete_kind(&mut tx, a.user.id, crate::items::kind::PUSH).await?;
    crate::replication::log_user(&mut tx, a.user.id).await?;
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
    if store::user_by_address(&st.db, &addr).await?.is_some()
        || crate::masked::exists(&st.db, &addr).await?
    {
        return Err(Error::Conflict("address already in use".into()));
    }
    sqlx::query("INSERT INTO aliases (address, user_id) VALUES (?, ?)")
        .bind(&addr)
        .bind(a.user.id)
        .execute(&st.db)
        .await?;
    crate::replication::log_user_now(&st.db, a.user.id).await?;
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
    crate::replication::log_user_now(&st.db, a.user.id).await?;
    list_aliases(S(st), a).await
}

/// A second factor as given by the client; at most one is used.
#[derive(Default, Clone, Copy)]
struct Factor<'a> {
    totp: Option<&'a str>,
    recovery: Option<&'a str>,
    passkey: Option<&'a PasskeyAssertion>,
}

/// Check a TOTP code, a recovery code or a passkey for a user with 2FA
/// enabled. A code is consumed: the same TOTP step, recovery code or passkey
/// challenge never works twice.
async fn second_factor(st: &State, user: &User, f: Factor<'_>) -> Result<()> {
    let (totp, recovery) = (f.totp, f.recovery);
    let totp_given = totp.is_some_and(|c| !c.trim().is_empty());
    let recovery_given = recovery.is_some_and(|c| !c.trim().is_empty());
    if let Some(a) = f.passkey {
        return super::passkeys::verify(st, user, a).await;
    }
    if totp_given {
        let Some(sealed) = user.totp_secret.as_deref() else {
            return Err(Error::TotpInvalid);
        };
        let secret = crate::totp::open(&st.secret, sealed)
            .ok_or_else(|| Error::Internal(anyhow::anyhow!("cannot unseal TOTP secret")))?;
        let step = crate::totp::verify(&secret, totp.unwrap(), now(), user.totp_last_step)
            .ok_or(Error::TotpInvalid)?;
        // Compare-and-set, so two concurrent logins cannot share one code.
        let n =
            sqlx::query("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?")
                .bind(step)
                .bind(user.id)
                .bind(step)
                .execute(&st.db)
                .await?
                .rows_affected();
        if n != 1 {
            return Err(Error::TotpInvalid);
        }
        // The used step travels to the peer so the code fails there too.
        crate::replication::log_user_now(&st.db, user.id).await?;
        return Ok(());
    }
    if recovery_given {
        let n = sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
            .bind(user.id)
            .bind(crate::totp::recovery_hash(recovery.unwrap()))
            .execute(&st.db)
            .await?
            .rows_affected();
        if n != 1 {
            return Err(Error::TotpInvalid);
        }
        tracing::info!(user = user.username, "recovery code used");
        crate::replication::log_user_now(&st.db, user.id).await?;
        return Ok(());
    }
    Err(Error::TotpRequired)
}

/// Confirm a sensitive change with a second factor: `code` is a TOTP code
/// (six digits) or a recovery code, or `passkey` is an assertion.
pub(super) async fn confirm(st: &State, user: &User, req: &TotpCodeRequest) -> Result<()> {
    let code = req.code.trim();
    let is_totp = code.chars().filter(|c| !c.is_whitespace()).count() == 6
        && code
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_whitespace());
    let f = Factor {
        totp: is_totp.then_some(code),
        recovery: (!is_totp).then_some(code),
        passkey: req.passkey.as_ref(),
    };
    second_factor(st, user, f).await
}

pub async fn set_prefs(
    S(st): S<State>,
    a: AuthUser,
    Json(prefs): Json<Prefs>,
) -> Result<Json<Account>> {
    prefs.validate().map_err(Error::BadRequest)?;
    sqlx::query("UPDATE users SET prefs = ? WHERE id = ?")
        .bind(serde_json::to_string(&prefs).unwrap())
        .bind(a.user.id)
        .execute(&st.db)
        .await?;
    crate::replication::log_user_now(&st.db, a.user.id).await?;
    let user = store::user_by_id(&st.db, a.user.id)
        .await?
        .ok_or(Error::NotFound)?;
    Ok(Json(account_of(&st, &user).await?))
}

/// Start 2FA enrolment: a new pending secret, active once confirmed.
pub async fn totp_setup(S(st): S<State>, a: AuthUser) -> Result<Json<TotpSetupResponse>> {
    if a.user.totp_secret.is_some() {
        return Err(Error::Conflict(
            "two-factor authentication is already enabled".into(),
        ));
    }
    let secret = crate::totp::new_secret();
    sqlx::query("UPDATE users SET totp_pending = ? WHERE id = ?")
        .bind(crate::totp::seal(&st.secret, &secret))
        .bind(a.user.id)
        .execute(&st.db)
        .await?;
    crate::replication::log_user_now(&st.db, a.user.id).await?;
    Ok(Json(TotpSetupResponse {
        secret: crate::totp::base32_encode(&secret),
        uri: crate::totp::uri(&secret, &st.cfg.hostname, &a.user.username),
    }))
}

pub(super) async fn store_recovery_codes(st: &State, user_id: i64) -> Result<Vec<String>> {
    let codes = crate::totp::new_recovery_codes();
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    for c in &codes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(user_id)
            .bind(crate::totp::recovery_hash(c))
            .execute(&mut *tx)
            .await?;
    }
    crate::replication::log_user(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Confirm enrolment with a first code; returns the recovery codes.
pub async fn totp_enable(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<TotpCodeRequest>,
) -> Result<Json<RecoveryCodes>> {
    if a.user.totp_secret.is_some() {
        return Err(Error::Conflict(
            "two-factor authentication is already enabled".into(),
        ));
    }
    let pending: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_pending FROM users WHERE id = ?")
            .bind(a.user.id)
            .fetch_one(&st.db)
            .await?;
    let sealed = pending.ok_or_else(|| Error::BadRequest("start the setup first".into()))?;
    let secret = crate::totp::open(&st.secret, &sealed)
        .ok_or_else(|| Error::Internal(anyhow::anyhow!("cannot unseal TOTP secret")))?;
    let step = crate::totp::verify(&secret, &req.code, now(), 0).ok_or(Error::TotpInvalid)?;
    let first = !super::passkeys::second_factor_required(&st, &a.user).await?;
    sqlx::query(
        "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?",
    )
    .bind(step)
    .bind(a.user.id)
    .execute(&st.db)
    .await?;
    tracing::info!(user = a.user.username, "two-factor authentication enabled");
    // Users with passkeys already have recovery codes: keep them.
    let codes = if first {
        store_recovery_codes(&st, a.user.id).await?
    } else {
        crate::replication::log_user_now(&st.db, a.user.id).await?;
        Vec::new()
    };
    Ok(Json(RecoveryCodes { codes }))
}

/// Turn 2FA off. Needs a current code (or a recovery code).
pub async fn totp_disable(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<TotpCodeRequest>,
) -> Result<Json<Account>> {
    if a.user.totp_secret.is_none() {
        return Ok(Json(account_of(&st, &a.user).await?));
    }
    confirm(&st, &a.user, &req).await?;
    crate::admin::disable_totp(&st.db, a.user.id).await?;
    tracing::info!(user = a.user.username, "two-factor authentication disabled");
    let user = store::user_by_id(&st.db, a.user.id)
        .await?
        .ok_or(Error::NotFound)?;
    Ok(Json(account_of(&st, &user).await?))
}

/// Replace the recovery codes. Needs a current TOTP code or a passkey.
pub async fn regenerate_recovery_codes(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<TotpCodeRequest>,
) -> Result<Json<RecoveryCodes>> {
    if !super::passkeys::second_factor_required(&st, &a.user).await? {
        return Err(Error::BadRequest(
            "two-factor authentication is not enabled".into(),
        ));
    }
    let f = Factor {
        totp: Some(&req.code),
        passkey: req.passkey.as_ref(),
        ..Default::default()
    };
    second_factor(&st, &a.user, f).await?;
    Ok(Json(RecoveryCodes {
        codes: store_recovery_codes(&st, a.user.id).await?,
    }))
}
