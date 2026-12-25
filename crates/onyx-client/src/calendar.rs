//! Encrypted calendars: opening and storing them, and invitations.
//!
//! Every card is signed with the account's key, and that is checked each
//! time a calendar or event is opened. The parts of an event all name the
//! event and its version, so the server can neither change an event nor put
//! parts of different events (or versions) together.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use onyx_calendar::event::uid_prefix;
use onyx_calendar::ical::{self, Component};
use onyx_calendar::itip::{self, Message, Method};
use onyx_calendar::time::ZoneMap;
use onyx_calendar::{Event, Part, PartStat};
use onyx_crypto::calendar::{self as cal, CalendarKey};
use onyx_crypto::contact::{sign_detached, verify_detached};
use onyx_proto::*;
use serde::{Deserialize, Serialize};

use crate::{Error, Result, SendOptions, Session, now_secs};

/// Name and look of a calendar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarInfo {
    pub name: String,
    /// `#rrggbb`
    pub color: String,
}

/// An opened calendar.
#[derive(Clone, Debug)]
pub struct Calendar {
    pub id: String,
    pub info: CalendarInfo,
    key: CalendarKey,
    stored: CalendarData,
    /// Opened events by id, with the change number they had: opening one
    /// takes several public-key operations.
    opened: Arc<Mutex<HashMap<String, (i64, Event)>>>,
}

impl PartialEq for Calendar {
    fn eq(&self, o: &Self) -> bool {
        self.id == o.id && self.info == o.info
    }
}

/// The calendars of an account. `refused` counts those whose key was not
/// signed by the user: somebody tampered with them.
#[derive(Debug, Clone, Default)]
pub struct Calendars {
    pub list: Vec<Calendar>,
    pub refused: usize,
}

/// Events, and how many could not be trusted or read.
#[derive(Debug, Clone, Default)]
pub struct Events {
    pub list: Vec<Event>,
    pub refused: usize,
    pub modseq: i64,
}

fn sealed(c: cal::SealedCard) -> SealedCard {
    SealedCard {
        key_packet: B64(c.key_packet),
        data: B64(c.data),
    }
}

fn unsealed(c: &SealedCard) -> cal::SealedCard {
    cal::SealedCard {
        key_packet: c.key_packet.0.clone(),
        data: c.data.0.clone(),
    }
}

fn other(m: &str) -> Error {
    Error::Other(m.into())
}

/// Marks the encrypted name with the calendar it is for.
#[derive(Serialize, Deserialize)]
struct Details {
    calendar: String,
    #[serde(flatten)]
    info: CalendarInfo,
}

impl Session {
    fn own_address(&self) -> String {
        self.account.addresses.first().cloned().unwrap_or_default()
    }

    fn own_key(&self) -> onyx_crypto::PublicKey {
        self.public_key()
    }

    pub async fn calendars(&self) -> Result<Calendars> {
        let stored: Vec<StoredCalendar> = self.client.get("/calendars").await?;
        let mut out = Calendars::default();
        for c in stored {
            match self.open_calendar(c) {
                Ok(c) => out.list.push(c),
                Err(_) => out.refused += 1,
            }
        }
        Ok(out)
    }

    fn open_calendar(&self, c: StoredCalendar) -> Result<Calendar> {
        // Calendars of our own; the owner is always a member.
        let m = c
            .data
            .members
            .iter()
            .find(|m| m.permissions & cal::OWNER != 0)
            .ok_or_else(|| other("the calendar has no owner"))?;
        let member = cal::Member {
            email: m.email.clone(),
            permissions: m.permissions,
            passphrase: m.passphrase.0.clone(),
            signature: m.signature.0.clone(),
        };
        let me = self.own_key();
        let key = CalendarKey::open(&c.id, &c.data.key.0, &member, self.private_key(), &me)?;
        let d: Details = serde_json::from_str(&key.unseal(&me, &unsealed(&c.data.details))?)
            .map_err(onyx_crypto::Error::Json)?;
        if d.calendar != c.id {
            return Err(other("the name is of another calendar"));
        }
        Ok(Calendar {
            id: c.id,
            info: d.info,
            key,
            stored: c.data,
            opened: Default::default(),
        })
    }

    fn seal_info(&self, id: &str, key: &CalendarKey, info: &CalendarInfo) -> Result<SealedCard> {
        let d = Details {
            calendar: id.into(),
            info: info.clone(),
        };
        let text = serde_json::to_string(&d).map_err(onyx_crypto::Error::Json)?;
        Ok(sealed(key.seal(self.private_key(), &text)?))
    }

    pub async fn create_calendar(&self, info: &CalendarInfo) -> Result<Calendar> {
        let id = format!("{:032x}", rand::random::<u128>());
        self.create_calendar_as(id, info).await
    }

    /// The id for a calendar that an app calls `name`. Says nothing about
    /// the name to others.
    pub fn calendar_id(&self, name: &str) -> Result<String> {
        let id: String = name.chars().filter(|c| *c != '-').collect();
        let id = id.to_lowercase();
        if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(id);
        }
        let mut id = self.private_tag("onyx-calendar-id", name)?;
        id.truncate(32);
        Ok(id)
    }

    /// Create a calendar with an id of 32 hexadecimal digits.
    pub async fn create_calendar_as(&self, id: String, info: &CalendarInfo) -> Result<Calendar> {
        let (key, locked) = CalendarKey::generate(&id)?;
        let m = key.member(
            &id,
            &self.own_address(),
            cal::OWNER,
            &self.own_key(),
            self.private_key(),
        )?;
        let stored = CalendarData {
            key: B64(locked),
            members: vec![CalendarMember {
                email: m.email,
                permissions: m.permissions,
                passphrase: B64(m.passphrase),
                signature: B64(m.signature),
            }],
            details: self.seal_info(&id, &key, info)?,
        };
        self.put_calendar(&id, &stored).await?;
        Ok(Calendar {
            id,
            info: info.clone(),
            key,
            stored,
            opened: Default::default(),
        })
    }

    async fn put_calendar(&self, id: &str, data: &CalendarData) -> Result<()> {
        self.client
            .send_empty(reqwest::Method::PUT, &format!("/calendars/{id}"), data)
            .await
    }

    pub async fn update_calendar(&self, c: &Calendar, info: &CalendarInfo) -> Result<Calendar> {
        let mut c = c.clone();
        c.info = info.clone();
        c.stored.details = self.seal_info(&c.id, &c.key, info)?;
        self.put_calendar(&c.id, &c.stored).await?;
        Ok(c)
    }

    pub async fn delete_calendar(&self, id: &str) -> Result<()> {
        self.delete_path(&format!("/calendars/{id}")).await
    }

    fn open_event(&self, c: &Calendar, id: &str, d: &EventData) -> Result<Event> {
        let me = self.own_key();
        let signed = |s: &SignedCard| -> Result<String> {
            verify_detached(&me, s.text.as_bytes(), &s.signature.0)?;
            Ok(s.text.clone())
        };
        let texts = [
            signed(&d.times)?,
            c.key.unseal(&me, &unsealed(&d.details))?,
            c.key.unseal(&me, &unsealed(&d.notes))?,
            signed(&d.reminders)?,
        ];
        let mut parts: Vec<Component> = Vec::new();
        // The parts say what they are, so that one cannot stand for another.
        for (text, name) in texts.iter().zip(PARTS) {
            let mut p = ical::parse(text)
                .map_err(|e| Error::Other(e.to_string()))?
                .into_iter()
                .next()
                .ok_or_else(|| other("empty event"))?;
            if p.text(PART) != format!("{name} {}", c.id) {
                return Err(other("a part of another kind"));
            }
            p.props.retain(|x| x.name != PART);
            parts.push(p);
        }
        for n in ["UID", "DTSTAMP", "RECURRENCE-ID"] {
            if parts.iter().any(|p| p.text(n) != parts[0].text(n)) {
                return Err(other("the parts are of different events"));
            }
        }
        let refs: Vec<&Component> = parts.iter().collect();
        let e = Event::read(&refs, &ZoneMap::default()).map_err(|e| Error::Other(e.to_string()))?;
        if e.id() != id {
            return Err(other("the event has another id"));
        }
        Ok(e)
    }

    fn seal_event(&self, c: &Calendar, e: &Event) -> Result<EventPut> {
        let text = |part: Part, name: &str| {
            let mut x = e.component(part);
            let mark = format!("{name} {}", c.id);
            x.props.push(onyx_calendar::ical::Prop::text(PART, &mark));
            x.to_string()
        };
        let me = self.private_key();
        let signed = |text: String| -> Result<SignedCard> {
            Ok(SignedCard {
                signature: B64(sign_detached(me, text.as_bytes())?),
                text,
            })
        };
        let [times, details, notes, reminders] = PARTS;
        Ok(EventPut {
            id: e.id(),
            data: EventData {
                times: signed(text(Part::Times, times))?,
                details: sealed(c.key.seal(me, &text(Part::Details, details))?),
                notes: sealed(c.key.seal(me, &text(Part::Notes, notes))?),
                reminders: signed(text(Part::Reminders, reminders))?,
            },
        })
    }

    async fn get_events(&self, c: &Calendar, query: &str) -> Result<Events> {
        let r = self.stored_events(c, query).await?;
        let mut out = Events {
            modseq: r.modseq,
            ..Default::default()
        };
        let mut n = 0;
        for e in &r.events {
            match self.open_stored(c, e, &mut n).await {
                Some(e) => out.list.push(e),
                None => out.refused += 1,
            }
        }
        Ok(out)
    }

    /// Open an event, unless this version was opened before. `n` counts
    /// the work done.
    async fn open_stored(&self, c: &Calendar, e: &StoredEvent, n: &mut usize) -> Option<Event> {
        let cache = || c.opened.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, known)) = cache().get(&e.id).filter(|(m, _)| *m == e.modseq) {
            return Some(known.clone());
        }
        let opened = self.open_event(c, &e.id, e.data.as_ref()?).ok();
        if let Some(o) = &opened {
            cache().insert(e.id.clone(), (e.modseq, o.clone()));
        }
        *n += 1;
        breathe(*n).await;
        opened
    }

    async fn stored_events(&self, c: &Calendar, query: &str) -> Result<EventsResponse> {
        self.client
            .get(&format!("/calendars/{}/events?{query}", c.id))
            .await
    }

    /// Events that may take place between `from` and `to`.
    pub async fn events(&self, c: &Calendar, from: i64, to: i64) -> Result<Events> {
        self.get_events(c, &format!("from={from}&to={to}")).await
    }

    pub async fn all_events(&self, c: &Calendar) -> Result<Events> {
        self.get_events(c, "").await
    }

    /// An event and its changed occurrences.
    pub async fn events_by_uid(&self, c: &Calendar, uid: &str) -> Result<Vec<Event>> {
        let q = format!("prefix={}", uid_prefix(uid));
        let mut v = self.get_events(c, &q).await?.list;
        v.retain(|e| e.uid == uid);
        v.sort_by_key(|e| e.recurrence_id.is_some());
        Ok(v)
    }

    /// Changes after `since`: the events by id, `None` when deleted or not
    /// readable.
    pub async fn event_changes(
        &self,
        c: &Calendar,
        since: i64,
    ) -> Result<(Vec<(String, Option<Event>)>, i64)> {
        let r = self.stored_events(c, &format!("since={since}")).await?;
        let mut out = Vec::new();
        let mut n = 0;
        for e in r.events {
            let opened = self.open_stored(c, &e, &mut n).await;
            out.push((e.id, opened));
        }
        Ok((out, r.modseq))
    }

    /// Store and delete events.
    pub async fn change_events(
        &self,
        c: &Calendar,
        save: &[Event],
        delete: &[Event],
    ) -> Result<()> {
        // A changed occurrence may be both removed and stored again.
        let ids: Vec<String> = save.iter().map(Event::id).collect();
        let mut delete: Vec<String> = delete.iter().map(Event::id).collect();
        delete.retain(|d| !ids.contains(d));
        let mut save = save.iter();
        let path = format!("/calendars/{}/events", c.id);
        loop {
            let mut req = EventsRequest::default();
            // Bounded by size too: an event may have a long description.
            let mut size = 0;
            while req.put.len() < EVENTS_PER_REQUEST && size < 2_000_000 {
                let Some(e) = save.next() else { break };
                let p = self.seal_event(c, e)?;
                size += p.data.details.data.0.len() + p.data.notes.data.0.len() + 4000;
                breathe(req.put.len()).await;
                req.put.push(p);
            }
            let n = delete.len().min(EVENTS_PER_REQUEST - req.put.len());
            req.delete = delete.drain(..n).collect();
            if req.put.is_empty() && req.delete.is_empty() {
                return Ok(());
            }
            self.client
                .send_empty(reqwest::Method::POST, &path, &req)
                .await?;
        }
    }

    /// Add events from a file. Events that are there already are replaced
    /// only by a newer version. Returns how many were stored.
    pub async fn import_events(&self, c: &Calendar, events: Vec<Event>) -> Result<usize> {
        let have: HashMap<String, Event> = self
            .all_events(c)
            .await?
            .list
            .into_iter()
            .map(|e| (e.id(), e))
            .collect();
        let mut new: Vec<Event> = Vec::new();
        for e in events {
            if have.get(&e.id()).is_none_or(|o| itip::is_newer(&e, o)) {
                new.push(e);
            }
        }
        self.change_events(c, &new, &[]).await?;
        Ok(new.len())
    }

    // ----- invitations -----

    /// Look an event up in all calendars.
    pub async fn find_event(&self, uid: &str) -> Result<Option<(Calendar, Vec<Event>)>> {
        for c in self.calendars().await?.list {
            let v = self.events_by_uid(&c, uid).await?;
            if !v.is_empty() {
                return Ok(Some((c, v)));
            }
        }
        Ok(None)
    }

    /// Which of the account's addresses is invited.
    pub fn invited_as(&self, e: &Event) -> Option<String> {
        e.attendees
            .iter()
            .map(|a| &a.who.email)
            .find(|a| {
                self.account
                    .addresses
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(a))
            })
            .cloned()
    }

    /// Whether this account organizes the event.
    pub fn organizes(&self, e: &Event) -> bool {
        e.organizer.as_ref().is_some_and(|o| {
            self.account
                .addresses
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&o.email))
        })
    }

    /// Mail an invitation, change, cancellation or answer. `text` is for
    /// people whose program does not know invitations.
    pub async fn send_itip(
        &self,
        from: (&str, &str),
        to: &[String],
        subject: &str,
        text: &str,
        m: &Message,
    ) -> Result<()> {
        if to.is_empty() {
            return Ok(());
        }
        let ics = m.to_ics();
        let kind = format!("text/calendar; method={}; charset=utf-8", m.method.as_str());
        use mail_builder::mime::MimePart;
        let body = MimePart::new(
            "multipart/mixed",
            vec![
                MimePart::new(
                    "multipart/alternative",
                    vec![
                        MimePart::new("text/plain; charset=utf-8", text.to_string()),
                        MimePart::new(kind, ics.clone()),
                    ],
                ),
                // Some programs only look at attachments.
                MimePart::new("application/ics", ics.into_bytes()).attachment("invite.ics"),
            ],
        );
        let (name, addr) = from;
        for rcpt in to {
            // One message each: attendees get the form their key allows, and
            // one bad address does not stop the others.
            let raw = mail_builder::MessageBuilder::new()
                .from((name.to_string(), addr.to_string()))
                .to(rcpt.as_str())
                .date(now_secs())
                .message_id(format!(
                    "{}@{}",
                    crate::random_id(),
                    addr.rsplit('@').next().unwrap_or("localhost")
                ))
                .subject(subject.to_string())
                .body(body.clone())
                .write_to_vec()
                .map_err(|e| Error::Other(e.to_string()))?;
            self.send_raw_with(
                addr,
                std::slice::from_ref(rcpt),
                &raw,
                &SendOptions::default(),
            )
            .await?;
        }
        Ok(())
    }

    /// Put an invitation in a calendar with the user's answer, or change
    /// the one that is there. Returns the events as stored. `sender` is the
    /// verified sender of the message.
    pub async fn accept_invitation(
        &self,
        c: &Calendar,
        m: &Message,
        sender: Option<&str>,
        status: PartStat,
        home: &str,
        reminders: &[u32],
    ) -> Result<Vec<Event>> {
        let old = self.events_by_uid(c, &m.event().uid).await?;
        let me = self.invited_as(m.event()).unwrap_or_default();
        let mut new = if old.is_empty() {
            m.events.clone()
        } else {
            // Only the organizer can change what is in the calendar.
            if !sender.is_some_and(|s| m.is_from(s)) {
                return Err(other("the sender is not the organizer"));
            }
            itip::update(&old, m, &me)
        };
        if new.is_empty() {
            // The same version again: only the answer changes.
            new = old.clone();
        }
        for e in &mut new {
            // A person who answers is on the list, even if invited through
            // a group address.
            if let Some(a) = e
                .attendees
                .iter_mut()
                .find(|a| a.who.email.eq_ignore_ascii_case(&me))
            {
                a.status = status;
            }
            onyx_calendar::edit::anchor(e, home);
            e.home = home.into();
            if old.is_empty() {
                e.reminders = reminders.to_vec();
            }
            if status == PartStat::Declined {
                e.reminders.clear();
            }
            if e.stamp == 0 {
                e.stamp = now_secs();
            }
        }
        self.change_events(c, &new, &[]).await?;
        Ok(new)
    }

    /// Apply an answer or cancellation to the event it is about. Returns
    /// the changed events; none if nothing was to change, or if the sender
    /// has no say in it.
    pub async fn apply_itip(&self, m: &Message, sender: Option<&str>) -> Result<Vec<Event>> {
        let Some(sender) = sender.filter(|s| m.is_from(s)) else {
            return Ok(Vec::new());
        };
        if !matches!(m.method, Method::Reply | Method::Cancel) {
            return Ok(Vec::new());
        }
        let Some((c, old)) = self.find_event(&m.event().uid).await? else {
            return Ok(Vec::new());
        };
        let new = match m.method {
            // Answers go to the organizer.
            Method::Reply if self.organizes(&old[0]) => itip::record_reply(&old, m, sender),
            Method::Cancel => itip::record_cancel(&old, m, sender),
            _ => Vec::new(),
        };
        self.change_events(&c, &new, &[]).await?;
        Ok(new)
    }
}

/// Property that says which part of an event a card is, and of which
/// calendar.
const PART: &str = "X-ONYX-PART";
const PARTS: [&str; 4] = ["times", "details", "notes", "reminders"];

/// Let a browser draw now and then during long work.
async fn breathe(n: usize) {
    #[cfg(target_arch = "wasm32")]
    if n.is_multiple_of(10) {
        gloo_timers::future::TimeoutFuture::new(0).await;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = n;
}

/// The calendar part of a message, if there is one.
pub fn invitation(raw: &[u8]) -> Option<Message> {
    let msg = mail_parser::MessageParser::new().parse(raw)?;
    let is = |p: &mail_parser::MessagePart, main: &str, sub: &str| {
        p.content_type().is_some_and(|c| {
            c.ctype().eq_ignore_ascii_case(main)
                && c.subtype().is_some_and(|s| s.eq_ignore_ascii_case(sub))
        })
    };
    msg.parts()
        .filter(|p| is(p, "text", "calendar"))
        .chain(msg.parts().filter(|p| is(p, "application", "ics")))
        .map(|p| p.decoded())
        .filter(|d| d.len() < 1_000_000)
        .find_map(|d| Message::parse(&String::from_utf8_lossy(&d)).ok())
}

/// A UID for a new event.
pub fn new_uid() -> String {
    format!("{}@onyxmail", crate::random_id())
}
