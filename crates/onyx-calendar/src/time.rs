//! Dates, times and zones as calendars use them.

use jiff::civil::{Date, DateTime};
use jiff::tz::{Offset, TimeZone};
use jiff::{Timestamp, ToSpan};

use crate::ical::{Component, Prop};
use crate::{Result, invalid};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Zone {
    Utc,
    /// The same clock time wherever the user is.
    Floating,
    /// An IANA name, such as `Europe/Amsterdam`.
    Named(String),
}

/// When something starts or ends: a whole day or a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum When {
    Day(Date),
    Time(DateTime, Zone),
}

/// The zone called `name`, or UTC if there is none.
pub fn zone(name: &str) -> TimeZone {
    TimeZone::get(name).unwrap_or(TimeZone::UTC)
}

pub fn is_zone(name: &str) -> bool {
    TimeZone::get(name).is_ok()
}

/// Names of all zones, for a menu.
pub fn zone_names() -> Vec<String> {
    let mut v: Vec<String> = jiff::tz::db()
        .available()
        .map(|n| n.to_string())
        .filter(|n| n.contains('/') && !n.starts_with("Etc/") && !n.starts_with("SystemV/"))
        .collect();
    v.sort();
    v
}

fn to_unix(dt: DateTime, tz: &TimeZone) -> i64 {
    tz.to_ambiguous_zoned(dt)
        .compatible()
        .map(|z| z.timestamp().as_second())
        .unwrap_or(0)
}

/// Clock time in `tz` at a moment.
pub fn local(unix: i64, tz: &str) -> DateTime {
    zone(tz).to_datetime(Timestamp::from_second(unix).unwrap_or(Timestamp::UNIX_EPOCH))
}

/// The moment a day starts in `tz`.
pub fn day_start(d: Date, tz: &str) -> i64 {
    to_unix(d.to_datetime(jiff::civil::Time::midnight()), &zone(tz))
}

pub fn add_days(d: Date, n: i64) -> Date {
    d.checked_add(n.days()).unwrap_or(d)
}

/// Days from `a` to `b`.
pub fn days_between(a: Date, b: Date) -> i64 {
    a.until(b).map_or(0, |s| i64::from(s.get_days()))
}

impl When {
    pub fn utc(unix: i64) -> Self {
        When::Time(local(unix, "UTC"), Zone::Utc)
    }

    pub fn is_day(&self) -> bool {
        matches!(self, When::Day(_))
    }

    /// The zone the time is in; `home` for floating times and days.
    pub fn tz<'a>(&'a self, home: &'a str) -> &'a str {
        match self {
            When::Time(_, Zone::Utc) => "UTC",
            When::Time(_, Zone::Named(n)) => n,
            _ => home,
        }
    }

    /// Seconds since 1970. `home` is the user's zone, which decides when a
    /// day starts.
    pub fn unix(&self, home: &str) -> i64 {
        to_unix(self.datetime(), &zone(self.tz(home)))
    }

    /// The date and clock time as written; midnight for a day.
    pub fn datetime(&self) -> DateTime {
        match self {
            When::Day(d) => d.to_datetime(jiff::civil::Time::midnight()),
            When::Time(t, _) => *t,
        }
    }

    /// The same kind of value (day, or time in the same zone) for another
    /// date and clock time.
    pub fn at(&self, dt: DateTime) -> Self {
        match self {
            When::Day(_) => When::Day(dt.date()),
            When::Time(_, z) => When::Time(dt, z.clone()),
        }
    }

    /// The same kind of value for a moment.
    pub fn at_unix(&self, unix: i64, home: &str) -> Self {
        self.at(local(unix, self.tz(home)))
    }

    pub(crate) fn format(&self) -> String {
        let day = |d: Date| format!("{:04}{:02}{:02}", d.year(), d.month(), d.day());
        match self {
            When::Day(d) => day(*d),
            When::Time(t, z) => format!(
                "{}T{:02}{:02}{:02}{}",
                day(t.date()),
                t.hour(),
                t.minute(),
                t.second(),
                if *z == Zone::Utc { "Z" } else { "" }
            ),
        }
    }

    pub(crate) fn prop(&self, name: &str) -> Prop {
        let p = Prop::new(name, self.format());
        match self {
            When::Day(_) => p.with("VALUE", "DATE"),
            When::Time(_, Zone::Named(n)) => p.with("TZID", n.as_str()),
            _ => p,
        }
    }

    /// Parse `20261225`, `20261225T140000` or `20261225T140000Z`.
    pub(crate) fn parse(value: &str, zone: &Zone) -> Result<Self> {
        let bad = || invalid(format!("date {value:?}"));
        let v = value.trim();
        let num = |r: std::ops::Range<usize>| -> Result<i16> {
            v.get(r)
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .ok_or_else(bad)
        };
        let date = Date::new(num(0..4)?, num(4..6)? as i8, num(6..8)? as i8).map_err(|_| bad())?;
        // jiff handles the years -9999 to 9999; leave room for arithmetic.
        if !(1..=9000).contains(&date.year()) {
            return Err(bad());
        }
        if v.len() == 8 {
            return Ok(When::Day(date));
        }
        if v.as_bytes().get(8) != Some(&b'T') {
            return Err(bad());
        }
        // A leap second is read as the one before.
        let sec = num(13..15)?.min(59) as i8;
        let t = jiff::civil::Time::new(num(9..11)? as i8, num(11..13)? as i8, sec, 0)
            .map_err(|_| bad())?;
        let zone = match v.get(15..) {
            Some("Z" | "z") => Zone::Utc,
            Some("") => zone.clone(),
            _ => return Err(bad()),
        };
        Ok(When::Time(date.to_datetime(t), zone))
    }
}

/// Turns the zone names in a file into IANA ones. Files bring their own
/// definitions (`VTIMEZONE`) under any name.
#[derive(Debug, Default)]
pub struct ZoneMap(Vec<(String, Zone)>);

impl ZoneMap {
    pub fn new(calendar: &Component) -> Self {
        Self(
            calendar
                .children_named("VTIMEZONE")
                .map(|c| {
                    let id = c.text("TZID");
                    let z = known(&id)
                        .or_else(|| known(&c.text("X-LIC-LOCATION")))
                        .or_else(|| fixed(c))
                        .unwrap_or(Zone::Floating);
                    (id, z)
                })
                .collect(),
        )
    }

    /// The values of a date property.
    pub fn read(&self, p: &Prop) -> Result<Vec<When>> {
        let zone = match p.param("TZID") {
            None => Zone::Floating,
            Some(id) => known(id)
                .or_else(|| self.0.iter().find(|(n, _)| n == id).map(|(_, z)| z.clone()))
                .unwrap_or(Zone::Floating),
        };
        p.value
            .split(',')
            .map(|v| {
                // A period (RDATE) counts from its start.
                When::parse(v.split('/').next().unwrap_or(v), &zone)
            })
            .collect()
    }
}

/// An IANA or Windows zone name, possibly with a path in front
/// (`/freeassociation.sourceforge.net/Europe/Amsterdam`).
fn known(id: &str) -> Option<Zone> {
    let id = id.trim();
    if matches!(id, "UTC" | "Etc/UTC" | "GMT" | "Z") {
        return Some(Zone::Utc);
    }
    if !id.is_empty()
        && let Ok(tz) = TimeZone::get(id)
        && let Some(n) = tz.iana_name()
    {
        return Some(Zone::Named(n.to_string()));
    }
    if let Some(n) = crate::windows::iana(id) {
        return Some(Zone::Named(n.into()));
    }
    let (_, rest) = id.split_once('/')?;
    known(rest)
}

/// The standard-time offset of an unknown zone, if it is whole hours.
fn fixed(c: &Component) -> Option<Zone> {
    let std = c.children_named("STANDARD").next()?;
    let to = std.text("TZOFFSETTO");
    let (sign, digits) = (to.get(..1)?, to.get(1..5)?);
    let n: i32 = digits.parse().ok()?;
    if n % 100 != 0 {
        return None;
    }
    // The names have the sign the other way round.
    let name = match (sign, n / 100) {
        (_, 0) => return Some(Zone::Utc),
        ("+", h) => format!("Etc/GMT-{h}"),
        (_, h) => format!("Etc/GMT+{h}"),
    };
    is_zone(&name).then_some(Zone::Named(name))
}

/// A `VTIMEZONE` for a zone, as it is around the moment `near`. Most
/// programs know the zone by its name; this is for those that do not.
pub(crate) fn vtimezone(name: &str, near: i64) -> Component {
    let tz = zone(name);
    let mut c = Component::new("VTIMEZONE");
    c.props.push(Prop::new("TZID", name));
    let year = local(near, name).year();
    let from = Date::new(year, 1, 1).map_or(near, |d| day_start(d, name));
    let start = Timestamp::from_second(from).unwrap_or(Timestamp::UNIX_EPOCH);
    let mut before = tz.to_offset(start);
    let mut found = false;
    for t in tz.following(start).take(2) {
        // Only what happens every year.
        if t.timestamp().as_second() > from + 370 * 86400 {
            break;
        }
        found = true;
        let at = before.to_datetime(t.timestamp());
        let kind = if t.dst().is_dst() {
            "DAYLIGHT"
        } else {
            "STANDARD"
        };
        let mut o = observance(kind, at, before, t.offset(), t.abbreviation());
        o.props.push(Prop::new("RRULE", yearly(at)));
        c.children.push(o);
        before = t.offset();
    }
    if !found {
        let at = jiff::civil::date(1970, 1, 1).to_datetime(jiff::civil::Time::midnight());
        c.children
            .push(observance("STANDARD", at, before, before, name));
    }
    c
}

fn observance(kind: &str, at: DateTime, from: Offset, to: Offset, name: &str) -> Component {
    let offset = |o: Offset| {
        let s = o.seconds();
        let (sign, s) = (if s < 0 { '-' } else { '+' }, s.abs());
        format!("{sign}{:02}{:02}", s / 3600, s / 60 % 60)
    };
    let mut c = Component::new(kind);
    c.props = vec![
        Prop::new("DTSTART", When::Time(at, Zone::Floating).format()),
        Prop::new("TZOFFSETFROM", offset(from)),
        Prop::new("TZOFFSETTO", offset(to)),
        Prop::text("TZNAME", name),
    ];
    c
}

/// "The last Sunday of March", from one such day.
fn yearly(at: DateTime) -> String {
    let nth = match (at.day() - 1) / 7 + 1 {
        _ if at.day() + 7 > at.date().days_in_month() => -1,
        n => n,
    };
    let day = crate::recur::day_name(at.weekday());
    format!("FREQ=YEARLY;BYMONTH={};BYDAY={nth}{day}", at.month())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let z = Zone::Named("Europe/Amsterdam".into());
        for (s, unix) in [
            ("20261225T140000", 1_798_203_600),
            ("20261225T140000Z", 1_798_207_200),
            ("20260701T140000", 1_782_907_200),
            // In the hour that is skipped in spring.
            ("20260329T023000", 1_774_747_800),
        ] {
            let w = When::parse(s, &z).unwrap();
            assert_eq!(w.unix("UTC"), unix, "{s}");
            assert_eq!(w.format(), s);
        }
        let d = When::parse("20261225", &z).unwrap();
        assert_eq!(d.unix("America/New_York"), 1_798_174_800);
        for bad in [
            "",
            "2026",
            "20261301",
            "20261225T25",
            "20261225X140000",
            "２０２６１２２５",
            "99991231",
        ] {
            assert!(When::parse(bad, &z).is_err(), "{bad}");
        }
    }

    #[test]
    fn zones_from_files() {
        let read = |id: &str, def: &str| {
            let text = format!("BEGIN:VCALENDAR\n{def}END:VCALENDAR\n");
            let c = crate::ical::parse(&text).unwrap();
            let p = Prop::new("DTSTART", "20260701T120000").with("TZID", id);
            match ZoneMap::new(&c[0]).read(&p).unwrap().remove(0) {
                When::Time(_, z) => z,
                _ => unreachable!(),
            }
        };
        let named = |n: &str| Zone::Named(n.into());
        assert_eq!(read("Europe/Amsterdam", ""), named("Europe/Amsterdam"));
        assert_eq!(read("W. Europe Standard Time", ""), named("Europe/Berlin"));
        assert_eq!(
            read("/freeassociation.sourceforge.net/Tzfile/Europe/Rome", ""),
            named("Europe/Rome")
        );
        assert_eq!(read("Nowhere", ""), Zone::Floating);
        let def = "BEGIN:VTIMEZONE\nTZID:Custom\nBEGIN:STANDARD\nTZOFFSETTO:+0300\nEND:STANDARD\nEND:VTIMEZONE\n";
        assert_eq!(read("Custom", def), named("Etc/GMT-3"));
    }

    #[test]
    fn definitions() {
        let s = vtimezone("Europe/Amsterdam", 1_798_207_200).to_string();
        for l in [
            "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU",
            "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU",
            "DTSTART:20260329T020000",
            "DTSTART:20261025T030000",
            "TZOFFSETTO:+0200",
        ] {
            assert!(s.contains(l), "{l}\n{s}");
        }
        let s = vtimezone("America/New_York", 1_798_207_200).to_string();
        assert!(s.contains("BYMONTH=3;BYDAY=2SU"), "{s}");
        let s = vtimezone("Asia/Kolkata", 0).to_string();
        assert!(
            s.contains("TZOFFSETTO:+0530") && !s.contains("RRULE"),
            "{s}"
        );
        assert!(zone_names().contains(&"Europe/Amsterdam".to_string()));
    }
}
