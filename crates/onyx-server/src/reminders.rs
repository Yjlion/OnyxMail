//! Reminders of calendar events, sent as push notifications. The server
//! knows when an event starts and when to remind, not what it is about.

use std::time::Duration;

use onyx_calendar::{Event, When, event::uid_prefix, ical, time::ZoneMap};
use onyx_proto::EventData;

use crate::error::Result;
use crate::items::{self, kind};
use crate::state::State;
use crate::util::now;

/// How often to look for reminders that are due.
const INTERVAL: Duration = Duration::from_secs(20);
/// A reminder this late (the server was down) is not worth sending.
const LATE: i64 = 3600;

/// The readable parts of an event: when it is, and the reminders.
pub fn read(data: &EventData) -> onyx_calendar::Result<Event> {
    let mut parts = ical::parse(&data.times.text)?;
    parts.extend(ical::parse(&data.reminders.text)?);
    match parts.as_slice() {
        [a, b] if a.name == "VEVENT" && b.name == "VEVENT" => {
            let same = |n: &str| a.text(n) == b.text(n);
            if !["UID", "DTSTAMP", "RECURRENCE-ID"].into_iter().all(same) {
                return Err(onyx_calendar::Error::Invalid(
                    "the parts are of different events".into(),
                ));
            }
            Event::read(&[a, b], &ZoneMap::default())
        }
        _ => Err(onyx_calendar::Error::Invalid("not one event".into())),
    }
}

/// When the next reminder of a stored event is due, and when the event
/// starts then.
pub fn next(data: &[u8], after: i64) -> Option<(i64, i64)> {
    let e = read(&serde_json::from_slice(data).ok()?).ok()?;
    e.next_reminder(after, &e.home)
}

pub async fn run(st: State) {
    // Reminders missed long ago are skipped, not sent.
    loop {
        tokio::time::sleep(INTERVAL).await;
        if let Err(e) = send_due(&st).await {
            tracing::warn!("reminders: {e}");
        }
    }
}

#[derive(sqlx::FromRow)]
struct Due {
    id: i64,
    user_id: i64,
    parent: String,
    data: Vec<u8>,
    remind_at: i64,
}

/// Send what is due and work out when the next is. Returns the number sent.
pub async fn send_due(st: &State) -> Result<usize> {
    let t = now();
    let due: Vec<Due> = sqlx::query_as(
        "SELECT id, user_id, parent, data, remind_at FROM items
         WHERE remind_at IS NOT NULL AND remind_at <= ? ORDER BY remind_at LIMIT 500",
    )
    .bind(t)
    .fetch_all(&st.db)
    .await?;
    let mut sent = 0;
    for d in due {
        let event = serde_json::from_slice(&d.data)
            .ok()
            .and_then(|x| read(&x).ok());
        let this = event
            .as_ref()
            .and_then(|e| e.next_reminder(d.remind_at, &e.home));
        let next = event
            .as_ref()
            .and_then(|e| e.next_reminder(d.remind_at.max(t - LATE) + 1, &e.home));
        // Only if the event was not changed meanwhile.
        let changed = sqlx::query("UPDATE items SET remind_at = ? WHERE id = ? AND remind_at = ?")
            .bind(next.map(|(at, _)| at))
            .bind(d.id)
            .bind(d.remind_at)
            .execute(&st.db)
            .await?;
        let (Some(e), Some((_, start))) = (event, this) else {
            continue;
        };
        if changed.rows_affected() == 0 || d.remind_at < t - LATE {
            continue;
        }
        let Some(p) = &st.push else { continue };
        if is_replaced(st, &d, &e, start).await? {
            continue;
        }
        let (p, user, day) = (p.clone(), d.user_id, e.start.is_day());
        tokio::spawn(async move {
            if let Err(e) = p.remind(user, start, day).await {
                tracing::warn!("reminders: {e:#}");
            }
        });
        sent += 1;
    }
    Ok(sent)
}

/// Whether the occurrence at `start` was changed: then it is an event of
/// its own, with its own reminders.
async fn is_replaced(st: &State, d: &Due, e: &Event, start: i64) -> Result<bool> {
    if !e.is_recurring() {
        return Ok(false);
    }
    let prefix = uid_prefix(&e.uid);
    let all = items::with_prefix(&st.db, d.user_id, kind::EVENT, &d.parent, &prefix).await?;
    Ok(all
        .iter()
        .filter_map(|i| serde_json::from_slice(&i.data).ok())
        .filter_map(|x| read(&x).ok())
        .filter_map(|x| x.recurrence_id)
        .any(|r: When| r.unix(&e.home) == start))
}
