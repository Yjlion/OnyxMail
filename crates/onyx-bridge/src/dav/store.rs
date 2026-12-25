//! Contacts and calendars as files, the way address book and calendar apps
//! see them, kept in step with the server.
//!
//! Every file has a version tag made from its content, and every change
//! gets the next number, so that an app can ask what changed since it last
//! looked.

use std::collections::{BTreeMap, HashMap};

use onyx_calendar::event::{to_ics, uid_prefix};
use onyx_calendar::{Event, When};
use onyx_client::calendar::{Calendar, CalendarInfo};
use onyx_client::{Contact, Result, Session};
use onyx_crypto::contact::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::now;

/// Changes made since the last save get their numbers again after a crash.
/// Starting this much further keeps them apart from the ones apps have seen.
const JUMP: u64 = 1_000_000;
/// Deleted files remembered in a collection.
const MAX_GONE: usize = 5000;
/// The server forgets deleted events after 90 days.
const MAX_AGE: i64 = 80 * 86400;

pub fn hash(data: &str) -> String {
    hex::encode(&Sha256::digest(data.as_bytes())[..16])
}

/// A file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub uid: String,
    pub etag: String,
    rev: u64,
    pub body: Body,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Body {
    /// `seen` tells whether the server's copy is still the same.
    Card {
        id: i64,
        seen: String,
        contact: Box<Contact>,
    },
    /// An event with its changed occurrences, as iCalendar text.
    Event(String),
}

impl Item {
    fn new(uid: &str, body: Body) -> Self {
        let mut i = Self {
            uid: uid.into(),
            etag: String::new(),
            rev: 0,
            body,
        };
        i.etag = hash(&i.text(Version::V3));
        i
    }

    pub fn text(&self, version: Version) -> String {
        match &self.body {
            Body::Card { contact, .. } => contact.to_vcard(version),
            Body::Event(t) => t.clone(),
        }
    }
}

/// An address book or calendar.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Folder {
    pub items: BTreeMap<String, Item>,
    /// Deleted files, and the number of the change.
    gone: BTreeMap<String, u64>,
    /// Older changes than this are forgotten.
    floor: u64,
    /// Number of the last change.
    pub rev: u64,
}

impl Folder {
    fn at(rev: u64) -> Self {
        Self {
            floor: rev,
            rev,
            ..Default::default()
        }
    }

    fn put(&mut self, next: &mut u64, name: &str, mut item: Item) {
        match self.items.get(name) {
            Some(old) if old.etag == item.etag => item.rev = old.rev,
            _ => {
                *next += 1;
                item.rev = *next;
                self.rev = *next;
            }
        }
        self.gone.remove(name);
        self.items.insert(name.into(), item);
    }

    fn remove(&mut self, next: &mut u64, name: &str) {
        if self.items.remove(name).is_none() {
            return;
        }
        *next += 1;
        self.rev = *next;
        self.gone.insert(name.into(), *next);
        while self.gone.len() > MAX_GONE {
            let Some((n, r)) = self.gone.iter().min_by_key(|(_, r)| **r) else {
                break;
            };
            let (n, r) = (n.clone(), *r);
            self.floor = self.floor.max(r);
            self.gone.remove(&n);
        }
    }

    /// Names of files changed and deleted after `rev`; `None` if that is
    /// not known any more.
    pub fn since(&self, rev: u64) -> Option<(Vec<&String>, Vec<&String>)> {
        if rev < self.floor {
            return None;
        }
        let changed = self.items.iter().filter(|(_, i)| i.rev > rev);
        let gone = self.gone.iter().filter(|(_, r)| **r > rev);
        Some((
            changed.map(|(n, _)| n).collect(),
            gone.map(|(n, _)| n).collect(),
        ))
    }

    pub fn by_uid(&self, uid: &str) -> Option<&String> {
        self.items.iter().find(|(_, i)| i.uid == uid).map(|x| x.0)
    }

    /// The name for a file: what the app called it, or one made from the
    /// UID. Two files never get the same one.
    fn name_for(&self, uid: &str, wanted: Option<String>, ext: &str) -> String {
        if let Some(n) = self.by_uid(uid) {
            return n.clone();
        }
        let free = |n: &String| !self.items.contains_key(n);
        wanted
            .filter(|n| valid_name(n))
            .filter(free)
            .or_else(|| Some(default_name(uid, ext)).filter(free))
            .unwrap_or_else(|| format!("{}.{ext}", hash(uid)))
    }
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 500 && !matches!(n, "." | "..") && !n.contains(['/', '\0'])
}

/// The name of a file that did not come from an app.
pub fn default_name(uid: &str, ext: &str) -> String {
    let u = uid.strip_prefix("urn:uuid:").unwrap_or(uid);
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-_.@".contains(&b);
    if !u.is_empty() && u.len() < 200 && !u.starts_with('.') && u.bytes().all(safe) {
        format!("{u}.{ext}")
    } else {
        format!("{}.{ext}", hash(uid))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cal {
    pub info: CalendarInfo,
    pub folder: Folder,
    /// The server's change number this is up to date with.
    modseq: i64,
}

/// Everything, as saved on disk.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Store {
    /// Made with the store; an app that knows another one starts over.
    epoch: String,
    next: u64,
    synced_at: i64,
    /// Changes of the account up to here are in.
    modseq: i64,
    book_tag: String,
    pub book: Folder,
    pub cals: BTreeMap<String, Cal>,
    #[serde(skip)]
    open: HashMap<String, Calendar>,
}

/// The time zone of this computer.
pub fn home() -> String {
    let tz = jiff::tz::TimeZone::system();
    let name = tz.iana_name().unwrap_or("UTC");
    if onyx_calendar::time::is_zone(name) {
        name.into()
    } else {
        "UTC".into()
    }
}

/// Events in the order of a file: the event itself, then its changes.
fn event_item(events: &mut [Event]) -> Option<Item> {
    events.sort_by_key(Event::id);
    Some(Item::new(&events.first()?.uid, Body::Event(to_ics(events))))
}

impl Store {
    pub fn new() -> Self {
        Self {
            epoch: hex::encode(rand::random::<[u8; 8]>()),
            ..Default::default()
        }
    }

    /// One read from disk, if it can still be brought up to date.
    pub fn resume(mut self) -> Option<Self> {
        let ok = self.is_loaded() && now() - self.synced_at < MAX_AGE;
        self.next += JUMP;
        ok.then_some(self)
    }

    /// Whether this holds the account's data. Until then nothing may be
    /// served: an empty address book would make apps delete theirs.
    pub fn is_loaded(&self) -> bool {
        self.synced_at > 0
    }

    /// Whether the calendars can be written to.
    pub fn is_open(&self) -> bool {
        self.cals.keys().all(|c| self.open.contains_key(c))
    }

    pub fn modseq(&self) -> i64 {
        self.modseq
    }

    pub fn token(&self, f: &Folder) -> String {
        format!("data:,{}-{}", self.epoch, f.rev)
    }

    /// The change number in a token of ours.
    pub fn read_token(&self, token: &str) -> Option<u64> {
        let (epoch, rev) = token.trim().strip_prefix("data:,")?.split_once('-')?;
        let rev = rev.parse().ok()?;
        (epoch == self.epoch && rev <= self.next).then_some(rev)
    }

    pub fn calendar(&self, id: &str) -> Option<&Calendar> {
        self.open.get(id)
    }

    /// Bring everything up to date. `modseq` is the account's change
    /// number from before this call.
    pub async fn sync(&mut self, s: &Session, modseq: i64) -> Result<()> {
        if let Some((list, tag)) = s.stored_contacts(&self.book_tag).await? {
            let mut old: HashMap<i64, (String, Item)> = HashMap::new();
            for (n, i) in &self.book.items {
                if let Body::Card { id, .. } = &i.body {
                    old.insert(*id, (n.clone(), i.clone()));
                }
            }
            for c in &list {
                let known = old.remove(&c.id);
                let seen = seen(c);
                if let Some((_, i)) = &known
                    && matches!(&i.body, Body::Card { seen: s, .. } if *s == seen)
                {
                    continue;
                }
                match s.open_contact(c) {
                    Ok(e) if e.verified => self.put_contact(c.id, seen, e.contact),
                    // Changed by somebody else: do not pass it on.
                    _ => {
                        tracing::warn!("a contact is not signed by you; left out");
                        if let Some((n, _)) = known {
                            self.book.remove(&mut self.next, &n);
                        }
                    }
                }
            }
            for (_, (name, _)) in old {
                self.book.remove(&mut self.next, &name);
            }
            self.book_tag = tag;
        }

        let cals = s.calendars().await?;
        if cals.refused > 0 {
            tracing::warn!("{} calendars are not signed by you; left out", cals.refused);
        }
        self.cals
            .retain(|id, _| cals.list.iter().any(|c| c.id == *id));
        self.open.clear();
        for c in cals.list {
            match self.cals.get_mut(&c.id) {
                Some(have) => {
                    let (changes, m) = s.event_changes(&c, have.modseq).await?;
                    if m < have.modseq {
                        // Another server took over, which counts from
                        // elsewhere.
                        self.load_calendar(s, &c).await?;
                    } else {
                        have.info = c.info.clone();
                        have.modseq = m;
                        self.apply(&c.id, changes);
                    }
                }
                None => self.load_calendar(s, &c).await?,
            }
            self.open.insert(c.id.clone(), c);
        }
        self.modseq = modseq;
        self.synced_at = now();
        Ok(())
    }

    async fn load_calendar(&mut self, s: &Session, c: &Calendar) -> Result<()> {
        let all = s.all_events(c).await?;
        if all.refused > 0 {
            tracing::warn!("{} events are not signed by you; left out", all.refused);
        }
        let mut by_uid: BTreeMap<String, Vec<Event>> = BTreeMap::new();
        for e in all.list {
            by_uid.entry(e.uid.clone()).or_default().push(e);
        }
        self.next += 1;
        let start = self.next;
        let cal = self.cals.entry(c.id.clone()).or_insert_with(|| Cal {
            info: c.info.clone(),
            folder: Folder::at(start),
            modseq: 0,
        });
        cal.info = c.info.clone();
        cal.modseq = all.modseq;
        let left: Vec<String> = cal
            .folder
            .items
            .iter()
            .filter(|(_, i)| !by_uid.contains_key(&i.uid))
            .map(|(n, _)| n.clone())
            .collect();
        for n in left {
            cal.folder.remove(&mut self.next, &n);
        }
        for (uid, mut events) in by_uid {
            let wanted = events.iter().find_map(Event::href);
            let name = cal.folder.name_for(&uid, wanted, "ics");
            if let Some(i) = event_item(&mut events) {
                cal.folder.put(&mut self.next, &name, i);
            }
        }
        Ok(())
    }

    /// Changed and deleted events (by event id) of a calendar.
    fn apply(&mut self, cal: &str, changes: Vec<(String, Option<Event>)>) {
        let Some(cal) = self.cals.get_mut(cal) else {
            return;
        };
        if changes.is_empty() {
            return;
        }
        let names: HashMap<String, String> = cal
            .folder
            .items
            .iter()
            .map(|(n, i)| (uid_prefix(&i.uid), n.clone()))
            .collect();
        let mut by_prefix: BTreeMap<String, Vec<(String, Option<Event>)>> = BTreeMap::new();
        for c in changes {
            let p = c.0.find('-').map_or(c.0.len(), |i| i + 1);
            by_prefix.entry(c.0[..p].to_string()).or_default().push(c);
        }
        for (prefix, changes) in by_prefix {
            let name = names.get(&prefix);
            let mut events = name.map(|n| cal.folder.events(n)).unwrap_or_default();
            for (id, e) in changes {
                events.retain(|x| x.id() != id);
                events.extend(e);
            }
            let wanted = events.iter().find_map(Event::href);
            match (event_item(&mut events), name) {
                (Some(i), n) => {
                    let n = match n {
                        Some(n) => n.clone(),
                        None => cal.folder.name_for(&i.uid, wanted, "ics"),
                    };
                    cal.folder.put(&mut self.next, &n, i);
                }
                (None, Some(n)) => cal.folder.remove(&mut self.next, n),
                (None, None) => {}
            }
        }
    }

    fn put_contact(&mut self, id: i64, seen: String, contact: Contact) {
        let old = self.book.items.iter().find_map(|(n, i)| match &i.body {
            Body::Card { id: x, .. } if *x == id => Some(n.clone()),
            _ => None,
        });
        let wanted = Some(contact.href.clone()).filter(|h| !h.is_empty());
        let name = match old {
            Some(n) => n,
            None => self.book.name_for(&contact.uid, wanted, "vcf"),
        };
        let uid = contact.uid.clone();
        let body = Body::Card {
            id,
            seen,
            contact: Box::new(contact),
        };
        self.book.put(&mut self.next, &name, Item::new(&uid, body));
    }

    // ----- changes by an app: to the server first, then here -----

    pub async fn save_contact(&mut self, s: &Session, name: &str, mut c: Contact) -> Result<()> {
        c.href = match default_name(&c.uid, "vcf") == name {
            true => String::new(),
            false => name.into(),
        };
        let id = match self.book.items.get(name).map(|i| &i.body) {
            Some(Body::Card { id, .. }) => Some(*id),
            _ => None,
        };
        let e = s.save_contact(id, &c).await?;
        // The next sync finds the stored form and compares its content.
        self.put_contact(e.id, String::new(), e.contact);
        Ok(())
    }

    pub async fn delete_contact(&mut self, s: &Session, name: &str) -> Result<()> {
        if let Some(Body::Card { id, .. }) = self.book.items.get(name).map(|i| &i.body) {
            s.delete_contact(*id).await?;
            self.book.remove(&mut self.next, name);
        }
        Ok(())
    }

    /// Store the events of a file. They all have the same UID.
    pub async fn save_events(
        &mut self,
        s: &Session,
        cal: &str,
        name: &str,
        mut events: Vec<Event>,
    ) -> Result<()> {
        let (Some(c), Some(open)) = (self.cals.get_mut(cal), self.open.get(cal)) else {
            return Err(onyx_client::Error::Other("no such calendar".into()));
        };
        let old = c.folder.events(name);
        let home = home();
        for e in &mut events {
            // Only we say these.
            e.extra.retain(|p| !p.name.starts_with("X-ONYX-"));
            if default_name(&e.uid, "ics") != name {
                e.set_href(Some(name));
            }
            e.home = home.clone();
            if e.stamp <= 0 {
                e.stamp = now();
            }
        }
        // As they will be read back.
        let text = |e: &Event| to_ics(std::slice::from_ref(e));
        let save: Vec<Event> = events
            .iter()
            .filter(|e| !old.iter().any(|o| o.id() == e.id() && text(o) == text(e)))
            .cloned()
            .collect();
        let delete: Vec<Event> = old
            .into_iter()
            .filter(|o| !events.iter().any(|e| e.id() == o.id()))
            .collect();
        s.change_events(open, &save, &delete).await?;
        if let Some(i) = event_item(&mut events) {
            c.folder.put(&mut self.next, name, i);
        }
        Ok(())
    }

    pub async fn delete_events(&mut self, s: &Session, cal: &str, name: &str) -> Result<()> {
        if let (Some(c), Some(open)) = (self.cals.get_mut(cal), self.open.get(cal)) {
            s.change_events(open, &[], &c.folder.events(name)).await?;
            c.folder.remove(&mut self.next, name);
        }
        Ok(())
    }

    pub async fn save_calendar(&mut self, s: &Session, id: &str, info: CalendarInfo) -> Result<()> {
        let c = match self.open.get(id) {
            Some(c) => s.update_calendar(c, &info).await?,
            None => s.create_calendar_as(id.into(), &info).await?,
        };
        self.open.insert(id.into(), c);
        self.next += 1;
        let start = self.next;
        let cal = self.cals.entry(id.into()).or_insert_with(|| Cal {
            info: info.clone(),
            folder: Folder::at(start),
            modseq: 0,
        });
        cal.info = info;
        Ok(())
    }

    pub async fn delete_calendar(&mut self, s: &Session, id: &str) -> Result<()> {
        s.delete_calendar(id).await?;
        self.cals.remove(id);
        self.open.remove(id);
        Ok(())
    }
}

impl Folder {
    /// The events in a file.
    fn events(&self, name: &str) -> Vec<Event> {
        match self.items.get(name).map(|i| &i.body) {
            Some(Body::Event(t)) => Event::from_ics(t).unwrap_or_default().0,
            _ => Vec::new(),
        }
    }
}

fn seen(c: &onyx_proto::StoredContact) -> String {
    let mut h = Sha256::new();
    h.update(c.signed_card.as_bytes());
    h.update(&c.signed_sig.0);
    h.update(&c.encrypted_sig.0);
    h.update(Sha256::digest(&c.encrypted_card.0));
    hex::encode(h.finalize())
}

/// Read a calendar file from an app: one event, perhaps with changed
/// occurrences.
pub fn read_events(text: &str) -> std::result::Result<Vec<Event>, &'static str> {
    let (mut events, bad) = Event::from_ics(text).map_err(|_| "not a calendar file")?;
    if bad > 0 {
        return Err("an event cannot be read");
    }
    let Some(uid) = events.first().map(|e| e.uid.clone()) else {
        return Err("there is no event in it");
    };
    if events.iter().any(|e| e.uid != uid) {
        return Err("more than one event");
    }
    let mut ids = std::collections::HashSet::new();
    events.retain(|e| ids.insert(e.id()));
    let floating = |w: &When| w.unix("UTC");
    events.sort_by_key(|e| e.recurrence_id.as_ref().map(floating));
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(n: &str) -> Item {
        let c = Contact::new(n, vec![]);
        Item::new(
            n,
            Body::Card {
                id: 1,
                seen: String::new(),
                contact: Box::new(c),
            },
        )
    }

    #[test]
    fn changes_are_numbered() {
        let mut n = 0;
        let mut f = Folder::default();
        let a = card("a");
        f.put(&mut n, "a", a.clone());
        f.put(&mut n, "b", card("b"));
        f.put(&mut n, "a", a);
        assert_eq!((n, f.rev), (2, 2));
        assert_eq!(f.since(1).unwrap().0, ["b"]);
        f.remove(&mut n, "a");
        f.remove(&mut n, "none");
        let (changed, gone) = f.since(2).unwrap();
        assert!(changed.is_empty());
        assert_eq!(gone, ["a"]);
        for i in 0..=MAX_GONE {
            let name = i.to_string();
            f.put(&mut n, &name, card(&name));
            f.remove(&mut n, &name);
        }
        assert!(f.since(2).is_none());
        assert!(f.since(n - 1).is_some());
    }

    #[test]
    fn names_stay_apart() {
        let mut f = Folder::default();
        assert_eq!(default_name("urn:uuid:1-2", "vcf"), "1-2.vcf");
        assert!(!default_name("../x", "ics").contains(".."));
        assert!(!default_name("a/b", "ics").contains('/'));
        f.put(&mut 0, "x.ics", card("one"));
        assert_eq!(f.name_for("one", None, "ics"), "x.ics");
        assert_eq!(f.name_for("two", Some("x.ics".into()), "ics"), "two.ics");
        assert_ne!(f.name_for("x", None, "ics"), "x.ics");
        assert_eq!(f.name_for("y", Some("a/b".into()), "ics"), "y.ics");
    }

    #[test]
    fn tokens_of_another_store_are_refused() {
        let mut s = Store::new();
        s.next = 5;
        let t = s.token(&s.book);
        assert_eq!(s.read_token(&t), Some(0));
        assert_eq!(s.read_token(&t.replace("-0", "-6")), None);
        assert_eq!(Store::new().read_token(&t), None);
        assert_eq!(s.read_token("nonsense"), None);
    }
}
