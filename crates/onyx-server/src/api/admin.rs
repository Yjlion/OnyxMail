//! Admin API: account management, outbound queue and server status.
//! Only for users with `is_admin`; message content stays unreadable here too.

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State as AxState};
use axum::http::request::Parts;
use onyx_proto::{
    AdminOverview, AdminUser, CatchAll, DmarcFailure, DmarcQuery, DmarcReportDetail,
    DmarcReportInfo, DmarcSummary, DnsRecord, InviteResponse, NewUserRequest, QueueItem,
    QuotaRequest, TlsStatus,
};

use crate::admin;
use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::state::State;
use crate::tls::Source;
use crate::util::now;

/// Extractor: an authenticated administrator.
pub struct Admin(pub AuthUser);

impl FromRequestParts<State> for Admin {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, st: &State) -> Result<Self> {
        let a = AuthUser::from_request_parts(parts, st).await?;
        if !a.user.is_admin {
            return Err(Error::Forbidden("administrators only".into()));
        }
        Ok(Admin(a))
    }
}

fn bad(e: anyhow::Error) -> Error {
    Error::BadRequest(format!("{e:#}"))
}

pub async fn overview(_a: Admin, AxState(st): AxState<State>) -> Result<Json<AdminOverview>> {
    let (users, active): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(public_key IS NOT NULL AND disabled = 0), 0) FROM users",
    )
    .fetch_one(&st.db)
    .await?;
    let (messages, bytes): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM messages")
            .fetch_one(&st.db)
            .await?;
    let queue_len: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbound")
        .fetch_one(&st.db)
        .await?;
    let tls = st.tls.get().map(|r| {
        let details = r.details();
        TlsStatus {
            source: match r.source {
                Source::Acme => "acme",
                Source::Files => "files",
            }
            .into(),
            names: details.as_ref().map(|d| d.1.clone()).unwrap_or_default(),
            expires_at: details.map(|d| d.0),
            pending: r.is_placeholder(),
        }
    });
    let cfg = &st.cfg;
    Ok(Json(AdminOverview {
        version: env!("CARGO_PKG_VERSION").into(),
        hostname: cfg.hostname.clone(),
        domains: cfg.domains.clone(),
        uptime_secs: now() - st.started_at,
        users,
        active_users: active,
        messages,
        storage_bytes: bytes,
        queue_len,
        tls,
        relay: cfg.relay.as_ref().map(|r| format!("{}:{}", r.host, r.port)),
        lmtp: cfg.lmtp.as_ref().map(|l| l.listen.to_string()),
        smtp_listen: cfg.smtp.listen.map(|a| a.to_string()),
        dkim_selector: cfg.dkim.enabled.then(|| cfg.dkim.selector.clone()),
        replication: crate::replication::status(&st).await?,
    }))
}

pub async fn dns(_a: Admin, AxState(st): AxState<State>) -> Result<Json<Vec<DnsRecord>>> {
    Ok(Json(admin::dns_records(&st.cfg)?))
}

pub async fn catchall(_a: Admin, AxState(st): AxState<State>) -> Result<Json<Vec<CatchAll>>> {
    Ok(Json(admin::list_catchall(&st.db).await?))
}

pub async fn set_catchall(
    _a: Admin,
    AxState(st): AxState<State>,
    Json(req): Json<CatchAll>,
) -> Result<Json<CatchAll>> {
    let c = admin::set_catchall(&st.db, &st.cfg, &req.domain, &req.user)
        .await
        .map_err(bad)?;
    tracing::info!(domain = c.domain, user = c.user, "admin set catch-all");
    Ok(Json(c))
}

pub async fn clear_catchall(
    _a: Admin,
    AxState(st): AxState<State>,
    Path(domain): Path<String>,
) -> Result<()> {
    if !admin::clear_catchall(&st.db, &domain).await? {
        return Err(Error::NotFound);
    }
    tracing::info!(domain, "admin removed catch-all");
    Ok(())
}

pub async fn set_quota(
    _a: Admin,
    AxState(st): AxState<State>,
    Path(id): Path<i64>,
    Json(req): Json<QuotaRequest>,
) -> Result<Json<Vec<AdminUser>>> {
    let u = admin::user_by_id(&st.db, id)
        .await
        .map_err(|_| Error::NotFound)?;
    admin::set_quota(&st.db, id, req.quota).await?;
    tracing::info!(user = u.username, quota = ?req.quota, "admin set quota");
    Ok(Json(admin::list_users(&st.db, &st.cfg).await?))
}

pub async fn users(_a: Admin, AxState(st): AxState<State>) -> Result<Json<Vec<AdminUser>>> {
    Ok(Json(admin::list_users(&st.db, &st.cfg).await?))
}

pub async fn add_user(
    _a: Admin,
    AxState(st): AxState<State>,
    Json(req): Json<NewUserRequest>,
) -> Result<Json<InviteResponse>> {
    let days = req.days.unwrap_or(admin::DEFAULT_INVITE_DAYS);
    let inv = admin::add_user(&st.db, &st.cfg, &req.address, req.is_admin, days)
        .await
        .map_err(bad)?;
    tracing::info!(address = inv.address, "admin created user");
    Ok(Json(inv))
}

/// Refuse actions that would lock the caller (or everyone) out of administration.
fn guard_self(a: &Admin, id: i64, action: &str) -> Result<()> {
    if a.0.user.id == id {
        return Err(Error::Forbidden(format!(
            "you cannot {action} your own account here"
        )));
    }
    Ok(())
}

pub async fn user_action(
    a: Admin,
    AxState(st): AxState<State>,
    Path((id, action)): Path<(i64, String)>,
) -> Result<Json<Option<InviteResponse>>> {
    let u = admin::user_by_id(&st.db, id)
        .await
        .map_err(|_| Error::NotFound)?;
    let out = match action.as_str() {
        "disable" => {
            guard_self(&a, id, "disable")?;
            admin::set_disabled(&st.db, id, true).await?;
            None
        }
        "enable" => {
            admin::set_disabled(&st.db, id, false).await?;
            None
        }
        "reset" => {
            guard_self(&a, id, "reset")?;
            Some(admin::reset_user(&st.db, &st.cfg, id).await?)
        }
        "reset-2fa" => {
            admin::reset_2fa(&st.db, id).await?;
            None
        }
        "invite" => {
            if u.public_key.is_some() {
                return Err(Error::Conflict(
                    "this user has already signed up; use reset instead".into(),
                ));
            }
            Some(
                admin::issue_invite(&st.db, &st.cfg, id, &u.username, admin::DEFAULT_INVITE_DAYS)
                    .await?,
            )
        }
        _ => return Err(Error::NotFound),
    };
    tracing::info!(
        user = u.username,
        action,
        by = a.0.user.username,
        "admin action"
    );
    Ok(Json(out))
}

pub async fn delete_user(
    a: Admin,
    AxState(st): AxState<State>,
    Path(id): Path<i64>,
) -> Result<Json<()>> {
    guard_self(&a, id, "delete")?;
    let u = admin::user_by_id(&st.db, id)
        .await
        .map_err(|_| Error::NotFound)?;
    admin::delete_user(&st.db, &st.cfg, id).await?;
    tracing::info!(
        user = u.username,
        by = a.0.user.username,
        "admin deleted user"
    );
    Ok(Json(()))
}

pub async fn queue(_a: Admin, AxState(st): AxState<State>) -> Result<Json<Vec<QueueItem>>> {
    Ok(Json(admin::queue_list(&st.db).await?))
}

pub async fn queue_retry(_a: Admin, AxState(st): AxState<State>) -> Result<Json<u64>> {
    let n = admin::queue_retry(&st.db).await?;
    st.queue_notify.notify_one();
    Ok(Json(n))
}

pub async fn queue_delete(
    _a: Admin,
    AxState(st): AxState<State>,
    Path(id): Path<i64>,
) -> Result<Json<()>> {
    if !admin::queue_delete(&st.db, id).await? {
        return Err(Error::NotFound);
    }
    Ok(Json(()))
}

pub async fn dmarc_summary(
    _a: Admin,
    AxState(st): AxState<State>,
    Query(q): Query<DmarcQuery>,
) -> Result<Json<DmarcSummary>> {
    Ok(Json(crate::dmarc_reports::summary(&st.db, &q).await?))
}

pub async fn dmarc_reports(
    _a: Admin,
    AxState(st): AxState<State>,
    Query(q): Query<DmarcQuery>,
) -> Result<Json<Vec<DmarcReportInfo>>> {
    Ok(Json(crate::dmarc_reports::reports(&st.db, &q).await?))
}

pub async fn dmarc_report(
    _a: Admin,
    AxState(st): AxState<State>,
    Path(id): Path<i64>,
) -> Result<Json<DmarcReportDetail>> {
    crate::dmarc_reports::report(&st.db, id)
        .await?
        .map(Json)
        .ok_or(Error::NotFound)
}

pub async fn dmarc_failures(
    _a: Admin,
    AxState(st): AxState<State>,
    Query(q): Query<DmarcQuery>,
) -> Result<Json<Vec<DmarcFailure>>> {
    Ok(Json(crate::dmarc_reports::failures(&st.db, &q).await?))
}
