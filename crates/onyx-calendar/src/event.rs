//! Events, and how they are divided over iCalendar components.
//!
//! OnyxMail stores an event as several cards (see
//! `onyx_crypto::calendar`): the times are readable by the server, what it
//! is about is not. [`Part`] says which properties go where.

use crate::ical::{Component, Prop};
use crate::recur::Rule;
use crate::time::{When, Zone, ZoneMap, vtimezone};
use crate::{Result, invalid};

/// An organizer or attendee.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    pub email: String,
    pub name: String,
}

/// Whether an attendee is coming.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PartStat {
    #[default]
    NeedsAction,
    Accepted,
    Tentative,
    Declined,
    Delegated,
}

impl PartStat {
    pub fn as_str(self) -> &'static str {
        match self {
            PartStat::NeedsAction => "NEEDS-ACTION",
            PartStat::Accepted => "ACCEPTED",
            PartStat::Tentative => "TENTATIVE",
            PartStat::Declined => "DECLINED",
            PartStat::Delegated => "DELEGATED",
        }
    }

    fn parse(s: &str) -> Self {
        [
            PartStat::Accepted,
            PartStat::Tentative,
            PartStat::Declined,
            PartStat::Delegated,
        ]
        .into_iter()
        .find(|p| p.as_str().eq_ignore_ascii_case(s))
        .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attendee {
    pub who: Person,
    pub status: PartStat,
    /// Other parameters (`ROLE`, `CUTYPE`, `RSVP`...), kept as they came.
    pub params: Vec<(String, String)>,
}

impl Attendee {
    pub fn new(email: &str, name: &str) -> Self {
        Self {
            who: Person {
                email: email.into(),
                name: name.into(),
            },
            status: PartStat::NeedsAction,
            params: vec![
                ("ROLE".into(), "REQ-PARTICIPANT".into()),
                ("RSVP".into(), "TRUE".into()),
            ],
        }
    }
}

/// An event, or one changed occurrence of a recurring event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub uid: String,
    /// When this version was made (seconds since 1970).
    pub stamp: i64,
    /// Raised by the organizer with each change others must know about.
    pub sequence: u32,
    pub start: When,
    /// The end; for whole days, the day after the last.
    pub end: Option<When>,
    pub rule: Option<Rule>,
    /// Extra and removed occurrences.
    pub rdates: Vec<When>,
    pub exdates: Vec<When>,
    /// Set for a changed occurrence: when it would have started.
    pub recurrence_id: Option<When>,

    pub title: String,
    pub description: String,
    pub location: String,
    pub organizer: Option<Person>,
    pub attendees: Vec<Attendee>,

    pub cancelled: bool,
    /// Does not make the user busy.
    pub free: bool,
    /// Minutes before the start.
    pub reminders: Vec<u32>,
    /// The user's time zone when reminders were set, which tells the server
    /// when a day or a floating time starts. Not part of files.
    pub home: String,
    /// What this program does not know, kept for others.
    pub extra: Vec<Prop>,
    pub extra_components: Vec<Component>,
}

/// Which properties of an event to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// Everything, for files and invitations.
    All,
    /// Times and recurrence.
    Times,
    /// What it is about, and who comes.
    Details,
    /// What concerns the calendar's owner, and unknown properties.
    Notes,
    Reminders,
}

/// Property for [`Event::home`].
const HOME: &str = "X-ONYX-HOME";

/// What a calendar app calls the file of this event, with the UID it is for
/// (a copy of the event under another UID is another file).
const HREF: &str = "X-ONYX-HREF";
/// Properties of our own, which never leave the calendar.
const OWN: &str = "X-ONYX-";

/// Longest title and other texts accepted, in characters.
const MAX_TEXT: usize = 64 * 1024;

impl Event {
    pub fn new(uid: &str, start: When, end: When) -> Self {
        Self {
            uid: uid.into(),
            stamp: 0,
            sequence: 0,
            start,
            end: Some(end),
            rule: None,
            rdates: Vec::new(),
            exdates: Vec::new(),
            recurrence_id: None,
            title: String::new(),
            description: String::new(),
            location: String::new(),
            organizer: None,
            attendees: Vec::new(),
            cancelled: false,
            free: false,
            reminders: Vec::new(),
            home: String::new(),
            extra: Vec::new(),
            extra_components: Vec::new(),
        }
    }

    /// Name of an event in a calendar: the same for the same UID and
    /// occurrence. All of one UID start with [`uid_prefix`].
    pub fn id(&self) -> String {
        let r = match &self.recurrence_id {
            None => "0".to_string(),
            Some(w @ When::Day(_)) => w.format(),
            Some(w) => When::utc(w.unix("UTC")).format(),
        };
        format!("{}{r}", uid_prefix(&self.uid))
    }

    /// The file name given by [`Event::set_href`].
    pub fn href(&self) -> Option<String> {
        let mut own = self.extra.iter().filter(|p| p.name == HREF);
        own.find(|p| p.param("UID") == Some(&self.uid))
            .map(Prop::as_text)
    }

    /// Remember a file name; `None` forgets it.
    pub fn set_href(&mut self, name: Option<&str>) {
        self.extra.retain(|p| p.name != HREF);
        if let Some(n) = name {
            self.extra
                .push(Prop::text(HREF, n).with("UID", self.uid.as_str()));
        }
    }

    pub fn is_recurring(&self) -> bool {
        self.rule.is_some() || !self.rdates.is_empty()
    }

    /// Length in seconds. Without an end, a day event lasts the day.
    pub fn length(&self, home: &str) -> i64 {
        match &self.end {
            Some(e) => (e.unix(home) - self.start.unix(home)).max(0),
            None if self.start.is_day() => 86400,
            None => 0,
        }
    }

    pub fn attendee(&self, email: &str) -> Option<&Attendee> {
        self.attendees
            .iter()
            .find(|a| a.who.email.eq_ignore_ascii_case(email))
    }

    /// Write the properties of `part`. All parts carry the UID, the stamp
    /// and the recurrence id, which tie them together.
    pub fn component(&self, part: Part) -> Component {
        let mut c = Component::new("VEVENT");
        let p = &mut c.props;
        let utc = |t: i64| When::utc(t).prop("DTSTAMP");
        p.push(Prop::text("UID", &self.uid));
        p.push(utc(self.stamp));
        if let Some(r) = &self.recurrence_id {
            p.push(r.prop("RECURRENCE-ID"));
        }
        let has = |x: Part| part == x || part == Part::All;
        if has(Part::Times) {
            p.push(self.start.prop("DTSTART"));
            if let Some(e) = &self.end {
                p.push(e.prop("DTEND"));
            }
            if let Some(r) = &self.rule {
                p.push(Prop::new("RRULE", r.to_string()));
            }
            p.extend(self.rdates.iter().map(|d| d.prop("RDATE")));
            p.extend(self.exdates.iter().map(|d| d.prop("EXDATE")));
            p.push(Prop::new("SEQUENCE", self.sequence.to_string()));
        }
        if has(Part::Details) {
            for (n, v) in [
                ("SUMMARY", &self.title),
                ("DESCRIPTION", &self.description),
                ("LOCATION", &self.location),
            ] {
                if !v.is_empty() {
                    p.push(Prop::text(n, v));
                }
            }
            if let Some(o) = &self.organizer {
                p.push(person("ORGANIZER", o));
            }
            for a in &self.attendees {
                let mut x = person("ATTENDEE", &a.who).with("PARTSTAT", a.status.as_str());
                x.params.extend(a.params.iter().cloned());
                p.push(x);
            }
        }
        if has(Part::Notes) {
            if self.cancelled {
                p.push(Prop::new("STATUS", "CANCELLED"));
            }
            if self.free {
                p.push(Prop::new("TRANSP", "TRANSPARENT"));
            }
            let own = |x: &&Prop| part != Part::All || !x.name.starts_with(OWN);
            p.extend(self.extra.iter().filter(own).cloned());
            c.children.extend(self.extra_components.iter().cloned());
        }
        if part == Part::Reminders && !self.home.is_empty() {
            p.push(Prop::text(HOME, &self.home));
        }
        if has(Part::Reminders) {
            for m in &self.reminders {
                let mut a = Component::new("VALARM");
                a.props = vec![
                    Prop::new("ACTION", "DISPLAY"),
                    Prop::new("TRIGGER", format!("-PT{m}M")),
                ];
                if part == Part::All {
                    a.props.push(Prop::text("DESCRIPTION", &self.title));
                }
                c.children.push(a);
            }
        }
        c
    }

    /// Read an event from a component, or from its parts together.
    pub fn read(parts: &[&Component], zones: &ZoneMap) -> Result<Self> {
        let first = |n: &str| parts.iter().find_map(|c| c.prop(n));
        let date = |n: &str| -> Result<Option<When>> {
            match first(n) {
                Some(p) => Ok(zones.read(p)?.into_iter().next()),
                None => Ok(None),
            }
        };
        let uid = first("UID").map(Prop::as_text).unwrap_or_default();
        let uid = uid.trim();
        if uid.is_empty() || uid.len() > 1000 {
            return Err(invalid("an event without a UID"));
        }
        let start = date("DTSTART")?.ok_or_else(|| invalid("an event without a start"))?;
        let mut end = date("DTEND")?;
        if end.is_none()
            && let Some(p) = first("DURATION")
        {
            end = Some(after(&start, duration(&p.value)?));
        }
        // An end before the start, or of the other kind, says nothing.
        let end = end.filter(|e| {
            e.is_day() == start.is_day()
                && (e.unix("UTC") >= start.unix("UTC") - 86400)
                && e.datetime().year() - start.datetime().year() < 100
        });
        let mut e = Event::new(uid, start, When::utc(0));
        e.end = end;
        e.stamp = match date("DTSTAMP")? {
            Some(d) => d.unix("UTC"),
            None => 0,
        };
        e.recurrence_id = date("RECURRENCE-ID")?;
        for c in parts {
            for p in &c.props {
                e.take(p, zones)?;
            }
            for x in &c.children {
                match alarm(x) {
                    Some(m) => e.reminders.push(m),
                    None => e.extra_components.push(x.clone()),
                }
            }
        }
        e.reminders.sort_unstable();
        e.reminders.dedup();
        if e.recurrence_id.is_some() {
            e.rule = None;
            e.rdates.clear();
        }
        Ok(e)
    }

    fn take(&mut self, p: &Prop, zones: &ZoneMap) -> Result<()> {
        let text = || -> String { p.as_text().chars().take(MAX_TEXT).collect() };
        match p.name.as_str() {
            "UID" | "DTSTAMP" | "DTSTART" | "DTEND" | "DURATION" | "RECURRENCE-ID" => {}
            "SEQUENCE" => self.sequence = p.value.trim().parse().unwrap_or(0),
            // A rule we cannot follow is kept, and shown as a single event.
            "RRULE" => match Rule::parse(&p.value) {
                Ok(r) if self.rule.is_none() => self.rule = Some(r),
                _ => self.extra.push(p.clone()),
            },
            "RDATE" => self.rdates.extend(zones.read(p)?),
            "EXDATE" => self.exdates.extend(zones.read(p)?),
            "SUMMARY" => self.title = text(),
            "DESCRIPTION" => self.description = text(),
            "LOCATION" => self.location = text(),
            "ORGANIZER" => self.organizer = Some(read_person(p)),
            "ATTENDEE" => self.attendees.push(Attendee {
                who: read_person(p),
                status: PartStat::parse(p.param("PARTSTAT").unwrap_or_default()),
                params: p
                    .params
                    .iter()
                    .filter(|(k, _)| k != "CN" && k != "PARTSTAT")
                    .cloned()
                    .collect(),
            }),
            "STATUS" if p.value.eq_ignore_ascii_case("CANCELLED") => self.cancelled = true,
            "TRANSP" => self.free = p.value.eq_ignore_ascii_case("TRANSPARENT"),
            HOME => self.home = p.as_text(),
            _ => self.extra.push(p.clone()),
        }
        Ok(())
    }

    /// The events in a file. Those that cannot be read are left out and
    /// counted.
    pub fn from_ics(text: &str) -> Result<(Vec<Event>, usize)> {
        let mut out = Vec::new();
        let mut bad = 0;
        for cal in crate::ical::parse(text)? {
            if cal.name != "VCALENDAR" {
                continue;
            }
            let zones = ZoneMap::new(&cal);
            for c in cal.children_named("VEVENT") {
                match Event::read(&[c], &zones) {
                    Ok(e) => out.push(e),
                    Err(_) => bad += 1,
                }
            }
        }
        Ok((out, bad))
    }

    /// When the next reminder at or after `now` is due, and the start of
    /// the occurrence it is for.
    pub fn next_reminder(&self, now: i64, home: &str) -> Option<(i64, i64)> {
        let most = i64::from(*self.reminders.iter().max()?) * 60;
        let find = |days: i64| {
            crate::recur::expand(
                std::slice::from_ref(self),
                now,
                now + most + days * 86400,
                home,
            )
            .iter()
            .flat_map(|o| {
                self.reminders
                    .iter()
                    .map(|m| (o.start - i64::from(*m) * 60, o.start))
            })
            .filter(|(at, _)| *at >= now)
            .min()
        };
        // Most events recur within weeks; only look further if needed.
        find(40).or_else(|| find(366 * 5))
    }
}

/// What the ids of all events with this UID start with.
pub fn uid_prefix(uid: &str) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(uid.as_bytes());
    let hex: String = h[..20].iter().map(|b| format!("{b:02x}")).collect();
    format!("{hex}-")
}

/// A file with these events and the time zones they use.
pub fn to_ics(events: &[Event]) -> String {
    calendar(events, None).to_string()
}

/// The same, with the name and colour of the calendar.
pub fn to_ics_named(events: &[Event], name: &str, color: &str) -> String {
    let mut c = calendar(events, None);
    c.props.push(Prop::text("X-WR-CALNAME", name));
    c.props.push(Prop::text("X-APPLE-CALENDAR-COLOR", color));
    c.to_string()
}

/// Name and colour in a file, if it has them.
pub fn name_and_color(text: &str) -> (Option<String>, Option<String>) {
    let cals = crate::ical::parse(text).unwrap_or_default();
    let get = |n: &str| {
        let v = cals.iter().find_map(|c| c.prop(n))?.as_text();
        Some(v.trim().to_string()).filter(|v| !v.is_empty())
    };
    // Some programs add transparency to the colour.
    let color = get("X-APPLE-CALENDAR-COLOR").and_then(|c| c.get(..7).map(str::to_lowercase));
    (get("X-WR-CALNAME"), color)
}

pub(crate) fn calendar(events: &[Event], method: Option<&str>) -> Component {
    let mut zones: Vec<(String, i64)> = Vec::new();
    for e in events {
        let all = [Some(&e.start), e.end.as_ref(), e.recurrence_id.as_ref()];
        for w in all.into_iter().flatten().chain(&e.rdates).chain(&e.exdates) {
            if let When::Time(_, Zone::Named(n)) = w
                && !zones.iter().any(|(z, _)| z == n)
            {
                zones.push((n.clone(), e.start.unix("UTC")));
            }
        }
    }
    let children = zones
        .iter()
        .map(|(n, near)| vtimezone(n, *near))
        .chain(events.iter().map(|e| e.component(Part::All)))
        .collect();
    let mut c = Component::calendar(children);
    if let Some(m) = method {
        c.props.push(Prop::new("METHOD", m));
    }
    c
}

fn person(name: &str, p: &Person) -> Prop {
    let email: String = p
        .email
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let x = Prop::new(name, format!("mailto:{email}"));
    if p.name.is_empty() {
        x
    } else {
        x.with("CN", p.name.as_str())
    }
}

fn read_person(p: &Prop) -> Person {
    let v = p.value.trim();
    let email = match v.get(..7) {
        Some(m) if m.eq_ignore_ascii_case("mailto:") => &v[7..],
        // Some programs put the address in a parameter.
        _ => p.param("EMAIL").unwrap_or(v),
    };
    let email = email.trim().to_lowercase();
    let name = p.param("CN").unwrap_or_default().trim();
    Person {
        name: if name.eq_ignore_ascii_case(&email) {
            String::new()
        } else {
            name.to_string()
        },
        email,
    }
}

/// Seconds of a duration such as `-P1DT2H30M` or `P2W`.
fn duration(text: &str) -> Result<i64> {
    let bad = || invalid(format!("duration {text:?}"));
    let t = text.trim();
    let (sign, t) = match t.as_bytes().first() {
        Some(b'-') => (-1, &t[1..]),
        Some(b'+') => (1, &t[1..]),
        _ => (1, t),
    };
    let t = t.strip_prefix('P').ok_or_else(bad)?;
    let mut total = 0i64;
    let mut n = String::new();
    for c in t.chars() {
        let unit = match c {
            '0'..='9' if n.len() < 9 => {
                n.push(c);
                continue;
            }
            'T' if n.is_empty() => continue,
            'W' => 7 * 86400,
            'D' => 86400,
            'H' => 3600,
            'M' => 60,
            'S' => 1,
            _ => return Err(bad()),
        };
        total += n.parse::<i64>().map_err(|_| bad())? * unit;
        n.clear();
    }
    if !n.is_empty() || total > 100 * 366 * 86400 {
        return Err(bad());
    }
    Ok(sign * total)
}

fn after(start: &When, seconds: i64) -> When {
    match start {
        When::Day(d) => When::Day(crate::time::add_days(*d, seconds / 86400)),
        _ => start.at_unix(start.unix("UTC") + seconds, "UTC"),
    }
}

/// Minutes before the start, for an alarm of the kind we show ourselves.
fn alarm(c: &Component) -> Option<u32> {
    let known = c.name == "VALARM"
        && c.text("ACTION").eq_ignore_ascii_case("DISPLAY")
        && c.children.is_empty();
    let t = c.prop("TRIGGER").filter(|_| known)?;
    if !t
        .params
        .iter()
        .all(|(k, v)| k == "RELATED" && v == "START" || k == "VALUE" && v == "DURATION")
    {
        return None;
    }
    let before = -duration(&t.value).ok()?;
    (0..=366 * 86400)
        .contains(&before)
        .then_some((before / 60) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a@b\r\nDTSTAMP:20261201T100000Z\r\nDTSTART;TZID=Europe/Amsterdam:20261225T140000\r\nDURATION:PT1H30M\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nEXDATE;TZID=Europe/Amsterdam:20270101T140000\r\nSEQUENCE:2\r\nSUMMARY:Tea\\, cake\r\nLOCATION:Home\r\nORGANIZER;CN=Ann:mailto:Ann@x.test\r\nATTENDEE;CN=\"B, C\";PARTSTAT=ACCEPTED;ROLE=CHAIR:MAILTO:b@x.test\r\nX-FOO;A=1:bar\r\nCATEGORIES:one,two\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-P1D\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn everything_survives() {
        let (v, bad) = Event::from_ics(TEXT).unwrap();
        assert_eq!((v.len(), bad), (1, 0));
        let e = &v[0];
        assert_eq!(e.title, "Tea, cake");
        assert_eq!(e.length("UTC"), 5400);
        assert_eq!(e.attendees[0].who.name, "B, C");
        assert_eq!(e.attendee("B@x.test").unwrap().status, PartStat::Accepted);
        assert_eq!(e.organizer.as_ref().unwrap().email, "ann@x.test");
        assert_eq!(e.reminders, [15]);
        assert_eq!(e.extra.len(), 2);
        assert_eq!(e.extra_components.len(), 1);
        // As a file, and in parts.
        assert_eq!(&Event::from_ics(&to_ics(&v)).unwrap().0, &v);
        let parts =
            [Part::Times, Part::Details, Part::Notes, Part::Reminders].map(|p| e.component(p));
        let refs: Vec<&Component> = parts.iter().collect();
        assert_eq!(&Event::read(&refs, &ZoneMap::default()).unwrap(), e);
        // Nothing private where the server can read it.
        for p in [&parts[0], &parts[3]] {
            let s = p.to_string();
            for secret in ["Tea", "Home", "x.test", "bar", "one", "EMAIL"] {
                assert!(!s.contains(secret), "{secret} in {s}");
            }
        }
    }

    #[test]
    fn reminders() {
        let (v, _) = Event::from_ics(TEXT).unwrap();
        let first = v[0].start.unix("UTC");
        let week = 7 * 86400;
        let next = |t| v[0].next_reminder(t, "UTC");
        assert_eq!(next(first - 5000), Some((first - 900, first)));
        // The second occurrence is removed.
        let third = first + 2 * week;
        assert_eq!(next(first - 899), Some((third - 900, third)));
        assert_eq!(next(third), None);
    }

    #[test]
    fn broken_files() {
        let bad = |l: &str| {
            let t =
                format!("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x\n{l}\nEND:VEVENT\nEND:VCALENDAR\n");
            Event::from_ics(&t).unwrap()
        };
        assert_eq!(bad("SUMMARY:no start").1, 1);
        assert_eq!(bad("DTSTART:2026").1, 1);
        // An end before the start is ignored.
        let e = &bad("DTSTART:20261225T100000Z\nDTEND:20251225T100000Z").0[0];
        assert_eq!(e.end, None);
        // Unknown frequency: kept as it is.
        let e = &bad("DTSTART:20261225T100000Z\nRRULE:FREQ=HOURLY").0[0];
        assert!(e.rule.is_none() && e.extra[0].name == "RRULE");
        assert!(Event::from_ics("hello").unwrap().0.is_empty());
    }
}
