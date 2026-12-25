//! Encrypted calendars. The server can read when events take place, and
//! nothing else about them.

use axum::Json;
use axum::extract::{Path, Query, State as S};
use onyx_crypto::{PublicKey, contact::verify_detached, message::is_pgp_message};
use onyx_proto::{
    CalendarData, EVENTS_PER_REQUEST, EventData, EventsRequest, EventsResponse, SealedCard,
    SignedCard, StoredCalendar, StoredEvent,
};

use crate::auth::AuthUser;
use crate::error::{Error, Result};
use crate::items::{self, Item, kind};
use crate::state::State;

const MAX_CALENDARS: i64 = 50;
const MAX_READABLE: usize = 64 * 1024;
const MAX_SEALED: usize = 512 * 1024;
const MAX_KEY: usize = 16 * 1024;

fn bad(m: &str) -> Error {
    Error::BadRequest(m.into())
}

fn user_key(a: &AuthUser) -> Result<PublicKey> {
    a.user
        .public_key
        .as_deref()
        .and_then(|k| PublicKey::from_bytes(k).ok())
        .ok_or_else(|| Error::Forbidden("the account has no key".into()))
}

fn check_sealed(c: &SealedCard) -> Result<()> {
    if c.key_packet.0.len() > MAX_KEY || c.data.0.len() > MAX_SEALED {
        return Err(Error::TooLarge);
    }
    // 0xC1 starts an encrypted session key, 0xD2 encrypted data. Never
    // store readable text by mistake.
    if c.key_packet.0.first() != Some(&0xC1) || c.data.0.first() != Some(&0xD2) {
        return Err(bad("the card is not encrypted"));
    }
    Ok(())
}

fn check_signed(key: &PublicKey, c: &SignedCard) -> Result<()> {
    if c.text.len() > MAX_READABLE || c.signature.0.len() > MAX_KEY {
        return Err(Error::TooLarge);
    }
    verify_detached(key, c.text.as_bytes(), &c.signature.0)
        .map_err(|_| bad("the event's signature is not valid"))
}

pub async fn list(S(st): S<State>, a: AuthUser) -> Result<Json<Vec<StoredCalendar>>> {
    let all = items::list(&st.db, a.user.id, kind::CALENDAR, "").await?;
    Ok(Json(
        all.into_iter()
            .filter_map(|i| {
                Some(StoredCalendar {
                    data: serde_json::from_slice(&i.data).ok()?,
                    id: i.tag,
                })
            })
            .collect(),
    ))
}

pub async fn put(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<String>,
    Json(c): Json<CalendarData>,
) -> Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad("invalid calendar id"));
    }
    check_sealed(&c.details)?;
    if c.key.0.len() > MAX_KEY || c.members.is_empty() || c.members.len() > 100 {
        return Err(bad("invalid calendar"));
    }
    if c.members.iter().any(|m| {
        !is_pgp_message(&m.passphrase.0)
            || m.passphrase.0.len() > MAX_KEY
            || m.signature.0.len() > MAX_KEY
            || m.email.len() > 320
    }) {
        return Err(bad("invalid calendar member"));
    }
    let mut tx = st.db.begin().await?;
    let new = items::get(&mut tx, a.user.id, kind::CALENDAR, "", &id)
        .await?
        .is_none_or(|i| i.deleted());
    if new && items::count(&mut tx, a.user.id, kind::CALENDAR).await? >= MAX_CALENDARS {
        return Err(Error::Forbidden("calendar limit reached".into()));
    }
    let data = serde_json::to_vec(&c).map_err(|e| Error::Internal(e.into()))?;
    let m = items::put(&mut tx, a.user.id, Item::new(kind::CALENDAR, "", &id, data)).await?;
    tx.commit().await?;
    st.events.notify(a.user.id, m);
    Ok(())
}

/// Delete a calendar and all events in it.
pub async fn delete(S(st): S<State>, a: AuthUser, Path(id): Path<String>) -> Result<()> {
    let events = items::list(&st.db, a.user.id, kind::EVENT, &id).await?;
    let mut tx = st.db.begin().await?;
    let mut m = items::delete(&mut tx, a.user.id, kind::CALENDAR, "", &id).await?;
    for e in events {
        m = items::delete(&mut tx, a.user.id, kind::EVENT, &id, &e.tag).await?;
    }
    tx.commit().await?;
    st.events.notify(a.user.id, m);
    Ok(())
}

#[derive(serde::Deserialize)]
pub struct EventsQuery {
    from: Option<i64>,
    to: Option<i64>,
    /// Everything changed after this, deleted events too.
    since: Option<i64>,
    /// All events whose id starts with this.
    prefix: Option<String>,
}

pub async fn events(
    S(st): S<State>,
    a: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<EventsResponse>> {
    let u = a.user.id;
    let k = kind::EVENT;
    // Read first: what changes meanwhile is then found by the next call.
    let modseq: i64 = sqlx::query_scalar("SELECT modseq FROM users WHERE id = ?")
        .bind(u)
        .fetch_one(&st.db)
        .await?;
    let found = match (q.since, q.prefix) {
        (Some(s), _) => items::changed(&st.db, u, k, &id, s).await?,
        (_, Some(p)) => items::with_prefix(&st.db, u, k, &id, &p).await?,
        _ => {
            let from = q.from.unwrap_or(i64::MIN);
            items::in_range(&st.db, u, k, &id, from, q.to.unwrap_or(i64::MAX)).await?
        }
    };
    let events = found
        .into_iter()
        .map(|i| StoredEvent {
            data: serde_json::from_slice(&i.data).ok(),
            id: i.tag,
            modseq: i.modseq,
        })
        .collect();
    Ok(Json(EventsResponse { events, modseq }))
}

/// Check an event and work out the time it covers.
fn check_event(key: &PublicKey, id: &str, e: &EventData) -> Result<(i64, Option<i64>)> {
    check_signed(key, &e.times)?;
    check_signed(key, &e.reminders)?;
    check_sealed(&e.details)?;
    check_sealed(&e.notes)?;
    let read = crate::reminders::read(e).map_err(|e| Error::BadRequest(e.to_string()))?;
    if read.id() != id {
        return Err(bad("the event id does not match the event"));
    }
    Ok(onyx_calendar::recur::span(&read))
}

/// Store and delete events, all or nothing.
pub async fn change_events(
    S(st): S<State>,
    a: AuthUser,
    Path(calendar): Path<String>,
    Json(req): Json<EventsRequest>,
) -> Result<()> {
    if req.put.len() + req.delete.len() > EVENTS_PER_REQUEST {
        return Err(Error::TooLarge);
    }
    let u = a.user.id;
    let key = user_key(&a)?;
    // Checking signatures and recurrence takes a while.
    let ready = tokio::task::spawn_blocking(move || -> Result<Vec<Item>> {
        req.put
            .into_iter()
            .map(|e| {
                let (from, to) = check_event(&key, &e.id, &e.data)?;
                let data = serde_json::to_vec(&e.data).map_err(|e| Error::Internal(e.into()))?;
                let mut it = Item::new(kind::EVENT, &calendar, &e.id, data);
                it.starts_at = Some(from);
                it.ends_at = to;
                Ok(it)
            })
            .chain(
                req.delete
                    .iter()
                    .map(|id| Ok(Item::new(kind::EVENT, &calendar, id, Vec::new()))),
            )
            .collect()
    })
    .await
    .map_err(|e| Error::Internal(e.into()))??;
    let mut tx = st.db.begin().await?;
    let mut last = None;
    let mut added = false;
    if let Some(i) = ready.first() {
        items::get(&mut tx, u, kind::CALENDAR, "", &i.parent)
            .await?
            .filter(|c| !c.deleted())
            .ok_or(Error::NotFound)?;
    }
    for i in ready {
        let old = items::get(&mut tx, u, kind::EVENT, &i.parent, &i.tag)
            .await?
            .filter(|o| !o.deleted());
        if i.deleted() && old.is_none() {
            continue;
        }
        added |= old.is_none();
        last = Some(items::put(&mut tx, u, i).await?);
    }
    if added && items::count(&mut tx, u, kind::EVENT).await? > i64::from(st.cfg.limits.max_events) {
        return Err(Error::Forbidden("event limit reached".into()));
    }
    tx.commit().await?;
    if let Some(m) = last {
        st.events.notify(u, m);
    }
    Ok(())
}
