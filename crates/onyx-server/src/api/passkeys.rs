//! Passkeys as a second factor: registration, listing, and the checks login
//! and other second-factor prompts use. The ceremonies are in
//! [`crate::webauthn`].

use axum::Json;
use axum::extract::{Path, State as S};
use onyx_proto::*;
use sqlx::SqlitePool;

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::state::State;
use crate::store::User;
use crate::util::now;
use crate::webauthn;

pub async fn count(db: &SqlitePool, user_id: i64) -> Result<u32> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(db)
        .await?;
    Ok(n as u32)
}

/// The account must give a second factor at login.
pub async fn second_factor_required(st: &State, user: &User) -> Result<bool> {
    Ok(user.totp_secret.is_some() || count(&st.db, user.id).await? > 0)
}

async fn cred_ids(db: &SqlitePool, user_id: i64) -> Result<Vec<B64>> {
    let ids: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT cred_id FROM webauthn_credentials WHERE user_id = ? ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(ids.into_iter().map(B64).collect())
}

/// A sign-in challenge for this user, if they have passkeys.
pub async fn request(st: &State, user: &User) -> Result<Option<PasskeyRequest>> {
    let allow = cred_ids(&st.db, user.id).await?;
    if allow.is_empty() {
        return Ok(None);
    }
    Ok(Some(PasskeyRequest {
        challenge: B64(webauthn::new_challenge(&st.secret, "login", user.id, now())),
        rp_id: st.cfg.rp_id().to_string(),
        allow,
    }))
}

/// Check a passkey assertion for this user and record its use. Any failure
/// is [`Error::TotpInvalid`], like a wrong code.
pub async fn verify(st: &State, user: &User, a: &PasskeyAssertion) -> Result<()> {
    let row: Option<(i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT id, public_key, sign_count FROM webauthn_credentials WHERE user_id = ? AND cred_id = ?",
    )
    .bind(user.id)
    .bind(&a.credential_id.0)
    .fetch_optional(&st.db)
    .await?;
    let Some((id, public_key, sign_count)) = row else {
        tracing::info!(user = user.username, "unknown passkey");
        return Err(Error::TotpInvalid);
    };
    let count = webauthn::verify_assertion(
        &st.cfg,
        &st.secret,
        &st.webauthn_used,
        user.id,
        webauthn::Stored {
            public_key: &public_key,
            sign_count: sign_count as u32,
        },
        &a.client_data_json.0,
        &a.authenticator_data.0,
        &a.signature.0,
        now(),
    )
    .map_err(|e| {
        tracing::info!(user = user.username, "passkey rejected: {e}");
        Error::TotpInvalid
    })?;
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE webauthn_credentials SET sign_count = ?, last_used = ? WHERE id = ?")
        .bind(count as i64)
        .bind(now())
        .bind(id)
        .execute(&mut *tx)
        .await?;
    crate::replication::log_user(&mut tx, user.id).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list_for(db: &SqlitePool, user_id: i64) -> Result<Vec<Passkey>> {
    let rows: Vec<(i64, String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT id, name, alg, created_at, last_used FROM webauthn_credentials
         WHERE user_id = ? ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, alg, created_at, last_used)| Passkey {
            id,
            name,
            alg,
            created_at,
            last_used,
        })
        .collect())
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<Passkey>>> {
    Ok(Json(list_for(&st.db, a.user.id).await?))
}

pub async fn register_start(S(st): S<State>, a: AuthUser) -> Result<Json<PasskeyCreation>> {
    if count(&st.db, a.user.id).await? as i64 >= webauthn::MAX_PER_USER {
        return Err(Error::Conflict(format!(
            "at most {} passkeys per account",
            webauthn::MAX_PER_USER
        )));
    }
    let mut conn = st.db.acquire().await?;
    let guid = crate::store::user_guid(&mut conn, a.user.id).await?;
    Ok(Json(PasskeyCreation {
        challenge: B64(webauthn::new_challenge(
            &st.secret,
            "register",
            a.user.id,
            now(),
        )),
        rp_id: st.cfg.rp_id().to_string(),
        rp_name: "OnyxMail".into(),
        user_id: B64(guid.into_bytes()),
        user_name: a.user.username.clone(),
        display_name: a
            .user
            .display_name
            .clone()
            .filter(|d| !d.trim().is_empty())
            .unwrap_or_else(|| a.user.username.clone()),
        algs: webauthn::ALGS.to_vec(),
        exclude: cred_ids(&st.db, a.user.id).await?,
    }))
}

fn clean_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(Error::BadRequest(
            "give the passkey a name of at most 64 characters".into(),
        ));
    }
    Ok(name.to_string())
}

pub async fn register_finish(
    S(st): S<State>,
    a: AuthUser,
    Json(req): Json<PasskeyRegistration>,
) -> Result<Json<PasskeyRegistered>> {
    let name = clean_name(&req.name)?;
    let cred = webauthn::verify_registration(
        &st.cfg,
        &st.secret,
        &st.webauthn_used,
        a.user.id,
        &req.client_data_json.0,
        &req.attestation_object.0,
        now(),
    )
    .map_err(|e| Error::BadRequest(e.0))?;
    let first = !second_factor_required(&st, &a.user).await?;
    if count(&st.db, a.user.id).await? as i64 >= webauthn::MAX_PER_USER {
        return Err(Error::Conflict(format!(
            "at most {} passkeys per account",
            webauthn::MAX_PER_USER
        )));
    }
    let mut tx = st.db.begin().await?;
    let id = sqlx::query(
        "INSERT INTO webauthn_credentials
         (user_id, cred_id, public_key, alg, sign_count, name, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(a.user.id)
    .bind(&cred.cred_id)
    .bind(&cred.public_key)
    .bind(cred.alg)
    .bind(cred.sign_count as i64)
    .bind(&name)
    .bind(now())
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            Error::Conflict("this passkey is already registered".into())
        }
        e => e.into(),
    })?
    .last_insert_rowid();
    crate::replication::log_user(&mut tx, a.user.id).await?;
    tx.commit().await?;
    tracing::info!(user = a.user.username, "passkey added");
    // The first second factor comes with recovery codes, as with TOTP.
    let recovery_codes = if first {
        Some(super::account::store_recovery_codes(&st, a.user.id).await?)
    } else {
        None
    };
    let passkey = list_for(&st.db, a.user.id)
        .await?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or(Error::NotFound)?;
    Ok(Json(PasskeyRegistered {
        passkey,
        recovery_codes,
    }))
}

pub async fn rename(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<RenamePasskey>,
) -> Result<Json<Vec<Passkey>>> {
    let name = clean_name(&req.name)?;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?")
        .bind(&name)
        .bind(id)
        .bind(a.user.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(Error::NotFound);
    }
    crate::replication::log_user(&mut tx, a.user.id).await?;
    tx.commit().await?;
    Ok(Json(list_for(&st.db, a.user.id).await?))
}

/// A challenge for confirming a sensitive change with a passkey.
pub async fn challenge(S(st): S<State>, a: AuthUser) -> Result<Json<PasskeyRequest>> {
    request(&st, &a.user)
        .await?
        .map(Json)
        .ok_or(Error::NotFound)
}

/// Remove a passkey. Needs a second factor (TOTP, recovery code or a
/// passkey). Removing the last second factor also drops the recovery codes.
pub async fn remove(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<i64>,
    Json(req): Json<TotpCodeRequest>,
) -> Result<Json<Vec<Passkey>>> {
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM webauthn_credentials WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(a.user.id)
            .fetch_optional(&st.db)
            .await?;
    if exists.is_none() {
        return Err(Error::NotFound);
    }
    super::account::confirm(&st, &a.user, &req).await?;
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(a.user.id)
        .execute(&mut *tx)
        .await?;
    let left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?")
            .bind(a.user.id)
            .fetch_one(&mut *tx)
            .await?;
    if left == 0 && a.user.totp_secret.is_none() {
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(a.user.id)
            .execute(&mut *tx)
            .await?;
    }
    crate::replication::log_user(&mut tx, a.user.id).await?;
    tx.commit().await?;
    tracing::info!(user = a.user.username, "passkey removed");
    Ok(Json(list_for(&st.db, a.user.id).await?))
}
