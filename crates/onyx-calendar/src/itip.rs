//! Invitations by mail (iTIP, RFC 5546): requests, replies and
//! cancellations, and what they change.
//!
//! Anyone can send such mail, so nothing here is applied unless `sender`,
//! the address that was verified for the message, is entitled to it.

use crate::event::{Attendee, Event, PartStat, Person, calendar};
use crate::time::When;
use crate::{Result, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Request,
    Reply,
    Cancel,
    /// An event to look at, without an answer expected.
    Publish,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Request => "REQUEST",
            Method::Reply => "REPLY",
            Method::Cancel => "CANCEL",
            Method::Publish => "PUBLISH",
        }
    }
}

/// The calendar part of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub method: Method,
    /// One event, and possibly changed occurrences of it.
    pub events: Vec<Event>,
}

impl Message {
    pub fn parse(text: &str) -> Result<Self> {
        let cals = crate::ical::parse(text)?;
        let cal = cals
            .iter()
            .find(|c| c.name == "VCALENDAR")
            .ok_or_else(|| invalid("no calendar"))?;
        let method = match cal.text("METHOD").trim().to_ascii_uppercase().as_str() {
            "REQUEST" => Method::Request,
            "REPLY" => Method::Reply,
            "CANCEL" => Method::Cancel,
            "" | "PUBLISH" => Method::Publish,
            m => return Err(invalid(format!("method {m}"))),
        };
        let (mut events, _) = Event::from_ics(text)?;
        let uid = events.first().map(|e| e.uid.clone()).unwrap_or_default();
        events.retain(|e| e.uid == uid);
        if events.is_empty() {
            return Err(invalid("no event"));
        }
        // The event itself first.
        events.sort_by_key(|e| e.recurrence_id.is_some());
        Ok(Self { method, events })
    }

    pub fn event(&self) -> &Event {
        &self.events[0]
    }

    pub fn to_ics(&self) -> String {
        calendar(&self.events, Some(self.method.as_str())).to_string()
    }

    /// Whether `sender` may say this: the organizer invites and cancels,
    /// an attendee answers for themselves.
    pub fn is_from(&self, sender: &str) -> bool {
        let same = |p: &Person| p.email.eq_ignore_ascii_case(sender);
        !sender.is_empty()
            && self.events.iter().all(|e| match self.method {
                Method::Reply => {
                    matches!(e.attendees.as_slice(), [a] if same(&a.who))
                }
                _ => e.organizer.as_ref().is_some_and(same),
            })
    }
}

/// What others get to see: not the owner's own notes and reminders.
fn outward(e: &Event) -> Event {
    let mut e = e.clone();
    e.reminders.clear();
    e.extra_components.clear();
    e.extra
        .retain(|p| !p.name.starts_with("X-") && p.name != "COMMENT" && p.name != "CLASS");
    e
}

/// An invitation to `events` (the event and its changed occurrences).
pub fn request(events: &[Event]) -> Message {
    Message {
        method: Method::Request,
        events: events.iter().map(outward).collect(),
    }
}

/// Tell attendees that an event, or one occurrence, does not take place.
pub fn cancel(e: &Event, now: i64) -> Message {
    let mut e = outward(e);
    e.cancelled = true;
    e.sequence += 1;
    e.stamp = now;
    Message {
        method: Method::Cancel,
        events: vec![e],
    }
}

/// The answer of the attendee `email`.
pub fn reply(events: &[Event], email: &str, status: PartStat, now: i64) -> Message {
    let events = events
        .iter()
        .map(|e| {
            let mut e = outward(e);
            let mut me = e
                .attendee(email)
                .cloned()
                .unwrap_or_else(|| Attendee::new(email, ""));
            me.status = status;
            me.params.retain(|(k, _)| k != "RSVP");
            e.attendees = vec![me];
            // The rest is the organizer's own text.
            e.description.clear();
            e.stamp = now;
            e
        })
        .collect();
    Message {
        method: Method::Reply,
        events,
    }
}

/// Whether `new` replaces `old`: a higher sequence, or as high and made
/// later.
pub fn is_newer(new: &Event, old: &Event) -> bool {
    (new.sequence, new.stamp) > (old.sequence, old.stamp)
}

fn same_occurrence(a: &Option<When>, b: &Option<When>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.unix("UTC") == b.unix("UTC"),
        (None, None) => true,
        _ => false,
    }
}

/// Apply a changed invitation to the stored events: what the user added
/// (reminders, notes) stays, and so does their answer unless the time
/// changed. Returns the events to store; none if this is old news.
pub fn update(stored: &[Event], new: &Message, me: &str) -> Vec<Event> {
    new.events
        .iter()
        .filter_map(|n| {
            let old = stored
                .iter()
                .find(|o| same_occurrence(&o.recurrence_id, &n.recurrence_id));
            let mut n = n.clone();
            if let Some(o) = old {
                if !is_newer(&n, o) {
                    return None;
                }
                // Another organizer cannot take over the event.
                if o.organizer != n.organizer
                    && o.organizer.as_ref().map(|p| &p.email)
                        != n.organizer.as_ref().map(|p| &p.email)
                {
                    return None;
                }
                n.reminders = o.reminders.clone();
                n.extra = o.extra.clone();
                n.extra_components = o.extra_components.clone();
                n.free = o.free;
                let same_time = n.start == o.start && n.end == o.end && n.rule == o.rule;
                if let Some(mine) = o.attendee(me).filter(|_| same_time)
                    && let Some(a) = n
                        .attendees
                        .iter_mut()
                        .find(|a| a.who.email.eq_ignore_ascii_case(me))
                {
                    a.status = mine.status;
                }
            }
            Some(n)
        })
        .collect()
}

/// Note an attendee's answer in the organizer's events. Returns the
/// changed ones.
pub fn record_reply(stored: &[Event], reply: &Message, sender: &str) -> Vec<Event> {
    if reply.method != Method::Reply || !reply.is_from(sender) {
        return Vec::new();
    }
    let mut out: Vec<Event> = Vec::new();
    for r in &reply.events {
        let answer = &r.attendees[0];
        let Some(o) = stored
            .iter()
            .find(|o| same_occurrence(&o.recurrence_id, &r.recurrence_id))
        else {
            continue;
        };
        // An answer to an earlier version of the event says nothing about
        // this one.
        if r.sequence < o.sequence {
            continue;
        }
        let mut o = o.clone();
        let Some(a) = o
            .attendees
            .iter_mut()
            .find(|a| a.who.email.eq_ignore_ascii_case(sender))
        else {
            continue; // not invited
        };
        if a.status != answer.status {
            a.status = answer.status;
            out.push(o);
        }
    }
    out
}

/// Apply a cancellation. Returns the events to store, marked as cancelled.
pub fn record_cancel(stored: &[Event], cancel: &Message, sender: &str) -> Vec<Event> {
    if cancel.method != Method::Cancel || !cancel.is_from(sender) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for c in &cancel.events {
        let organizer = |o: &Event| {
            o.organizer
                .as_ref()
                .is_some_and(|p| p.email.eq_ignore_ascii_case(sender))
        };
        let exact = stored
            .iter()
            .find(|o| same_occurrence(&o.recurrence_id, &c.recurrence_id));
        let master = stored.iter().find(|o| o.recurrence_id.is_none());
        let mut e = match (exact, master) {
            (Some(e), _) => e.clone(),
            // One occurrence of a series that was not changed before.
            (None, Some(m)) if c.recurrence_id.is_some() => {
                let mut e = m.clone();
                e.recurrence_id = c.recurrence_id.clone();
                e.start = c.start.clone();
                e.end = c.end.clone();
                e.rule = None;
                e.rdates.clear();
                e.exdates.clear();
                e
            }
            _ => continue,
        };
        if !organizer(&e) || c.sequence < e.sequence || e.cancelled {
            continue;
        }
        e.cancelled = true;
        e.reminders.clear();
        e.sequence = c.sequence;
        e.stamp = c.stamp;
        out.push(e);
    }
    out
}

/// Whether attendees must hear about a change from `old` to `new`.
pub fn matters(old: &Event, new: &Event) -> bool {
    let people = |e: &Event| -> Vec<String> {
        let mut v: Vec<String> = e.attendees.iter().map(|a| a.who.email.clone()).collect();
        v.sort();
        v
    };
    old.start != new.start
        || old.end != new.end
        || old.rule != new.rule
        || old.rdates != new.rdates
        || old.exdates != new.exdates
        || old.title != new.title
        || old.description != new.description
        || old.location != new.location
        || people(old) != people(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        let mut e = Event::new("u@x", When::utc(1_800_000_000), When::utc(1_800_003_600));
        e.title = "Plan".into();
        e.stamp = 100;
        e.organizer = Some(Person {
            email: "ann@x.test".into(),
            name: "Ann".into(),
        });
        e.attendees = vec![
            Attendee::new("bob@y.test", "Bob"),
            Attendee::new("cat@y.test", ""),
        ];
        e.reminders = vec![10];
        e
    }

    fn through_mail(m: &Message) -> Message {
        Message::parse(&m.to_ics()).unwrap()
    }

    #[test]
    fn answer() {
        let e = event();
        let req = through_mail(&request(std::slice::from_ref(&e)));
        assert_eq!(req.method, Method::Request);
        assert!(req.event().reminders.is_empty());
        assert!(req.is_from("Ann@x.test"));
        assert!(!req.is_from("bob@y.test") && !req.is_from(""));

        let r = through_mail(&reply(&req.events, "bob@y.test", PartStat::Accepted, 200));
        assert!(r.is_from("bob@y.test"));
        let done = record_reply(std::slice::from_ref(&e), &r, "bob@y.test");
        assert_eq!(
            done[0].attendee("bob@y.test").unwrap().status,
            PartStat::Accepted
        );
        assert_eq!(done[0].reminders, [10]);
        // Not for somebody else, not twice, not for an older version.
        assert!(record_reply(std::slice::from_ref(&e), &r, "cat@y.test").is_empty());
        assert!(record_reply(&done, &r, "bob@y.test").is_empty());
        let mut later = e.clone();
        later.sequence = 1;
        assert!(record_reply(&[later], &r, "bob@y.test").is_empty());
        // Somebody who was not invited.
        let r = reply(
            std::slice::from_ref(&e),
            "eve@y.test",
            PartStat::Accepted,
            200,
        );
        assert!(record_reply(&[e], &r, "eve@y.test").is_empty());
    }

    #[test]
    fn change_and_cancel() {
        let mut mine = event();
        mine.attendees[0].status = PartStat::Accepted;
        let mut n = event();
        n.sequence = 1;
        n.title = "New plan".into();
        let up = update(&[mine.clone()], &request(&[n.clone()]), "bob@y.test");
        assert_eq!(up[0].title, "New plan");
        assert_eq!(up[0].reminders, [10]);
        assert_eq!(up[0].attendees[0].status, PartStat::Accepted);
        // Another time needs another answer.
        n.start = When::utc(1_800_000_600);
        let up = update(&[mine.clone()], &request(&[n.clone()]), "bob@y.test");
        assert_eq!(up[0].attendees[0].status, PartStat::NeedsAction);
        // Old news, and another organizer.
        assert!(update(&up, &request(&[event()]), "bob@y.test").is_empty());
        n.organizer.as_mut().unwrap().email = "eve@y.test".into();
        assert!(update(&[mine.clone()], &request(&[n]), "bob@y.test").is_empty());

        let c = through_mail(&cancel(&event(), 300));
        assert!(record_cancel(&[mine.clone()], &c, "eve@y.test").is_empty());
        assert!(record_cancel(&[mine.clone()], &c, "ann@x.test")[0].cancelled);
        assert!(matters(&mine, &up[0]) && !matters(&mine, &event()));
    }

    #[test]
    fn cancel_one_of_a_series() {
        let mut s = event();
        s.rule = Some(crate::Rule::parse("FREQ=DAILY;COUNT=3").unwrap());
        let mut one = s.clone();
        one.rule = None;
        one.start = When::utc(1_800_086_400);
        one.recurrence_id = Some(one.start.clone());
        one.end = Some(When::utc(1_800_090_000));
        let out = record_cancel(&[s.clone()], &through_mail(&cancel(&one, 9)), "ann@x.test");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].recurrence_id, one.recurrence_id);
        assert!(out[0].cancelled && !s.cancelled);
    }
}
