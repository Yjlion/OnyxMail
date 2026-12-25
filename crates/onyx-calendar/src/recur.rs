//! Recurring events: rules (RFC 5545, section 3.3.10) and their
//! occurrences.

use std::collections::BTreeSet;
use std::fmt;

use jiff::civil::{Date, DateTime, Time, Weekday};

use crate::event::Event;
use crate::time::{When, Zone, add_days, days_between};
use crate::{Result, invalid};

/// Most occurrences looked at for one event.
const MAX_STEPS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Never,
    Count(u32),
    /// The last moment an occurrence may start.
    Until(When),
}

/// A recurrence rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub freq: Freq,
    pub interval: u32,
    pub end: End,
    /// Weekdays, with "the nth" where that applies (0: every one).
    pub by_day: Vec<(i8, Weekday)>,
    pub by_month_day: Vec<i16>,
    pub by_month: Vec<i16>,
    pub by_year_day: Vec<i16>,
    pub by_week_no: Vec<i16>,
    pub by_set_pos: Vec<i16>,
    pub by_hour: Vec<i16>,
    pub by_minute: Vec<i16>,
    pub week_start: Weekday,
}

const DAYS: [(&str, Weekday); 7] = [
    ("MO", Weekday::Monday),
    ("TU", Weekday::Tuesday),
    ("WE", Weekday::Wednesday),
    ("TH", Weekday::Thursday),
    ("FR", Weekday::Friday),
    ("SA", Weekday::Saturday),
    ("SU", Weekday::Sunday),
];

pub(crate) fn day_name(d: Weekday) -> &'static str {
    DAYS[d.to_monday_zero_offset() as usize].0
}

fn day_from(s: &str) -> Option<Weekday> {
    DAYS.iter().find(|(n, _)| *n == s).map(|(_, d)| *d)
}

impl Rule {
    pub fn new(freq: Freq) -> Self {
        Self {
            freq,
            interval: 1,
            end: End::Never,
            by_day: Vec::new(),
            by_month_day: Vec::new(),
            by_month: Vec::new(),
            by_year_day: Vec::new(),
            by_week_no: Vec::new(),
            by_set_pos: Vec::new(),
            by_hour: Vec::new(),
            by_minute: Vec::new(),
            week_start: Weekday::Monday,
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let bad = || invalid(format!("recurrence rule {text:?}"));
        let mut r = Rule::new(Freq::Daily);
        let mut freq = None;
        for part in text.trim().trim_end_matches(';').split(';') {
            let (k, v) = part.split_once('=').ok_or_else(bad)?;
            let v = v.trim().to_ascii_uppercase();
            let nums = |min: i16, max: i16| -> Result<Vec<i16>> {
                v.split(',')
                    .map(|n| {
                        n.trim()
                            .parse::<i16>()
                            .ok()
                            .filter(|n| (min..=max).contains(&n.abs()) && (*n >= 0 || min == 1))
                            .ok_or_else(bad)
                    })
                    .collect()
            };
            match k.trim().to_ascii_uppercase().as_str() {
                "FREQ" => {
                    freq = Some(match v.as_str() {
                        "DAILY" => Freq::Daily,
                        "WEEKLY" => Freq::Weekly,
                        "MONTHLY" => Freq::Monthly,
                        "YEARLY" => Freq::Yearly,
                        _ => return Err(bad()),
                    })
                }
                "INTERVAL" => {
                    r.interval = v
                        .parse()
                        .ok()
                        .filter(|n| (1..=10_000).contains(n))
                        .ok_or_else(bad)?
                }
                "COUNT" => r.end = End::Count(v.parse().ok().filter(|n| *n > 0).ok_or_else(bad)?),
                "UNTIL" => r.end = End::Until(When::parse(&v, &Zone::Floating)?),
                "BYDAY" => {
                    for d in v.split(',') {
                        let d = d.trim();
                        let cut = d.len().checked_sub(2).ok_or_else(bad)?;
                        let (n, name) = d.split_at_checked(cut).ok_or_else(bad)?;
                        let n: i8 = match n {
                            "" => 0,
                            n => n.parse().map_err(|_| bad())?,
                        };
                        r.by_day.push((n, day_from(name).ok_or_else(bad)?));
                    }
                }
                "BYMONTHDAY" => r.by_month_day = nums(1, 31)?,
                "BYMONTH" => r.by_month = nums(1, 12)?,
                "BYYEARDAY" => r.by_year_day = nums(1, 366)?,
                "BYWEEKNO" => r.by_week_no = nums(1, 53)?,
                "BYSETPOS" => r.by_set_pos = nums(1, 366)?,
                "BYHOUR" => r.by_hour = nums(0, 23)?,
                "BYMINUTE" => r.by_minute = nums(0, 59)?,
                "WKST" => r.week_start = day_from(&v).ok_or_else(bad)?,
                // Nothing recurs at chosen seconds.
                "BYSECOND" => {}
                k if k.starts_with("X-") => {}
                _ => return Err(bad()),
            }
        }
        r.freq = freq.ok_or_else(bad)?;
        Ok(r)
    }

    /// First day and length of period number `k` (day, week, month or
    /// year). `s` is the first day of the event.
    fn period(&self, s: Date, k: i64) -> Option<(Date, i64)> {
        let n = k.checked_mul(i64::from(self.interval))?;
        Some(match self.freq {
            Freq::Daily => (s.checked_add(jiff::Span::new().try_days(n).ok()?).ok()?, 1),
            Freq::Weekly => {
                let back = i64::from(s.weekday().since(self.week_start));
                let d = n.checked_mul(7)? - back;
                (s.checked_add(jiff::Span::new().try_days(d).ok()?).ok()?, 7)
            }
            Freq::Monthly => {
                let m = i64::from(s.year()) * 12 + i64::from(s.month()) - 1 + n;
                let y = i16::try_from(m.div_euclid(12)).ok()?;
                let d = Date::new(y, m.rem_euclid(12) as i8 + 1, 1).ok()?;
                (d, i64::from(d.days_in_month()))
            }
            Freq::Yearly => {
                let d = Date::new(i16::try_from(i64::from(s.year()) + n).ok()?, 1, 1).ok()?;
                (d, i64::from(d.days_in_year()))
            }
        })
    }

    /// The days that match in the period of `len` days from `first`.
    fn dates(&self, s: Date, first: Date, len: i64) -> Vec<Date> {
        // Without a day given, the event's own day repeats.
        let open = self.by_week_no.is_empty()
            && self.by_year_day.is_empty()
            && self.by_month_day.is_empty()
            && self.by_day.is_empty();
        let nth_in_month =
            self.freq == Freq::Monthly || (self.freq == Freq::Yearly && !self.by_month.is_empty());
        let nth_applies = matches!(self.freq, Freq::Monthly | Freq::Yearly);
        let from_end = |v: i16, len: i16| if v < 0 { len + v + 1 } else { v };
        let ok = |d: &Date| {
            if open {
                let same = match self.freq {
                    Freq::Daily => true,
                    Freq::Weekly => d.weekday() == s.weekday(),
                    Freq::Monthly => d.day() == s.day(),
                    Freq::Yearly => {
                        d.day() == s.day() && (!self.by_month.is_empty() || d.month() == s.month())
                    }
                };
                if !same {
                    return false;
                }
            }
            let dim = i16::from(d.days_in_month());
            (self.by_month.is_empty() || self.by_month.contains(&i16::from(d.month())))
                && (self.by_month_day.is_empty()
                    || self
                        .by_month_day
                        .iter()
                        .any(|v| from_end(*v, dim) == i16::from(d.day())))
                && (self.by_year_day.is_empty()
                    || self
                        .by_year_day
                        .iter()
                        .any(|v| from_end(*v, d.days_in_year()) == d.day_of_year()))
                && (self.by_week_no.is_empty() || self.in_weeks(*d, first.year()))
                && (self.by_day.is_empty()
                    || self.by_day.iter().any(|(n, w)| {
                        if *w != d.weekday() {
                            return false;
                        }
                        if *n == 0 || !nth_applies {
                            return true;
                        }
                        let (day, len) = if nth_in_month {
                            (i16::from(d.day()), dim)
                        } else {
                            (d.day_of_year(), d.days_in_year())
                        };
                        let nth = if *n > 0 {
                            (day - 1) / 7 + 1
                        } else {
                            -((len - day) / 7 + 1)
                        };
                        nth == i16::from(*n)
                    }))
        };
        (0..len).map(|i| add_days(first, i)).filter(ok).collect()
    }

    /// Whether `d` is in one of the chosen weeks of `year`. Week 1 is the
    /// first with at least four days in the year.
    fn in_weeks(&self, d: Date, year: i16) -> bool {
        let first_week = |y: i16| -> Option<Date> {
            let jan4 = Date::new(y, 1, 4).ok()?;
            Some(add_days(
                jan4,
                -i64::from(jan4.weekday().since(self.week_start)),
            ))
        };
        let (Some(a), Some(b)) = (first_week(year), first_week(year + 1)) else {
            return false;
        };
        let weeks = (days_between(a, b) / 7) as i16;
        let days = days_between(a, d);
        let no = days.div_euclid(7) as i16 + 1;
        (1..=weeks).contains(&no)
            && self
                .by_week_no
                .iter()
                .any(|v| (if *v < 0 { weeks + v + 1 } else { *v }) == no)
    }

    /// Clock times on each matching day.
    fn times(&self, t: Time) -> Vec<Time> {
        let own = |list: &[i16], v: i8| -> Vec<i8> {
            if list.is_empty() {
                return vec![v];
            }
            let mut l: Vec<i8> = list.iter().map(|n| *n as i8).collect();
            l.sort_unstable();
            l.dedup();
            l
        };
        let minutes = own(&self.by_minute, t.minute());
        own(&self.by_hour, t.hour())
            .iter()
            .flat_map(|h| minutes.iter().map(move |m| (*h, *m)))
            .filter_map(|(h, m)| Time::new(h, m, t.second(), 0).ok())
            .collect()
    }

    /// Start times in order, from the first to about the day `stop`.
    /// `skip_to` may leave out ones well before that day, to save time.
    fn starts(
        &self,
        first: &When,
        skip_to: Option<Date>,
        stop: Date,
    ) -> impl Iterator<Item = DateTime> {
        let s = first.datetime();
        // Counting needs all of them.
        let skip = match (skip_to, &self.end) {
            (_, End::Count(_)) | (None, _) => 0,
            (Some(to), _) => {
                let len = match self.freq {
                    Freq::Daily => 1,
                    Freq::Weekly => 7,
                    Freq::Monthly => 31,
                    Freq::Yearly => 366,
                };
                (days_between(s.date(), to) / (len * i64::from(self.interval)) - 1).max(0)
            }
        };
        let times = if first.is_day() {
            vec![Time::midnight()]
        } else {
            self.times(s.time())
        };
        let me = self.clone();
        (skip..)
            .map_while(move |k| {
                let (from, len) = me.period(s.date(), k)?;
                if from > stop {
                    return None;
                }
                let dates = me.dates(s.date(), from, len);
                let mut all: Vec<DateTime> = dates
                    .iter()
                    .flat_map(|d| times.iter().map(|t| d.to_datetime(*t)))
                    .collect();
                if !me.by_set_pos.is_empty() {
                    let n = all.len() as i16;
                    let pick: BTreeSet<usize> = me
                        .by_set_pos
                        .iter()
                        .map(|p| if *p < 0 { n + p } else { p - 1 })
                        .filter(|i| (0..n).contains(i))
                        .map(|i| i as usize)
                        .collect();
                    all = pick.into_iter().map(|i| all[i]).collect();
                }
                Some(all)
            })
            .take(MAX_STEPS)
            .flatten()
            .filter(move |t| *t >= s)
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.freq {
            Freq::Daily => "FREQ=DAILY",
            Freq::Weekly => "FREQ=WEEKLY",
            Freq::Monthly => "FREQ=MONTHLY",
            Freq::Yearly => "FREQ=YEARLY",
        })?;
        if self.interval > 1 {
            write!(f, ";INTERVAL={}", self.interval)?;
        }
        match &self.end {
            End::Never => {}
            End::Count(n) => write!(f, ";COUNT={n}")?,
            End::Until(w) => write!(f, ";UNTIL={}", w.format())?,
        }
        for (name, list) in [
            ("BYMONTH", &self.by_month),
            ("BYWEEKNO", &self.by_week_no),
            ("BYYEARDAY", &self.by_year_day),
            ("BYMONTHDAY", &self.by_month_day),
            ("BYHOUR", &self.by_hour),
            ("BYMINUTE", &self.by_minute),
            ("BYSETPOS", &self.by_set_pos),
        ] {
            if !list.is_empty() {
                let l: Vec<String> = list.iter().map(i16::to_string).collect();
                write!(f, ";{name}={}", l.join(","))?;
            }
        }
        if !self.by_day.is_empty() {
            let l: Vec<String> = self
                .by_day
                .iter()
                .map(|(n, d)| match n {
                    0 => day_name(*d).to_string(),
                    n => format!("{n}{}", day_name(*d)),
                })
                .collect();
            write!(f, ";BYDAY={}", l.join(","))?;
        }
        if self.week_start != Weekday::Monday {
            write!(f, ";WKST={}", day_name(self.week_start))?;
        }
        Ok(())
    }
}

/// One time an event takes place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    /// Which of the events given to [`expand`] says what happens.
    pub index: usize,
    /// Seconds since 1970.
    pub start: i64,
    pub end: i64,
    /// Which occurrence of a series this is: when it starts by the rule.
    pub id: Option<When>,
}

/// Start times of an event without looking at changed occurrences, up to
/// the moment `to`.
fn series(e: &Event, from: i64, to: i64, home: &str) -> Vec<When> {
    let mut v = Vec::new();
    match &e.rule {
        None => v.push(e.start.clone()),
        Some(rule) => {
            let skip = crate::time::local(from - e.length(home) - 86400, "UTC").date();
            let stop = crate::time::local(to + 86400, "UTC").date();
            let skip = (skip > e.start.datetime().date()).then_some(skip);
            for (i, dt) in rule.starts(&e.start, skip, stop).enumerate() {
                let w = e.start.at(dt);
                let over = match &rule.end {
                    End::Never => false,
                    End::Count(n) => i >= *n as usize,
                    End::Until(When::Day(d)) => dt.date() > *d,
                    End::Until(u) => {
                        // Floating means: in the zone of the event.
                        let tz = u.tz(w.tz(home)).to_string();
                        w.unix(home) > u.unix(&tz)
                    }
                };
                if over || w.unix(home) >= to {
                    break;
                }
                v.push(w);
            }
        }
    }
    for d in &e.rdates {
        if !v.contains(d) {
            v.push(d.clone());
        }
    }
    let cut = |w: &When| {
        e.exdates.iter().any(|x| match x {
            When::Day(d) => w.datetime().date() == *d,
            _ => x.unix(home) == w.unix(home),
        })
    };
    v.retain(|w| !cut(w) && w.unix(home) < to);
    v
}

/// The occurrences between two moments of one event: `events` holds the
/// event itself and its changed occurrences (same UID). `home` is the
/// user's time zone.
pub fn expand(events: &[Event], from: i64, to: i64, home: &str) -> Vec<Occurrence> {
    let mut out = Vec::new();
    let changed: Vec<i64> = events
        .iter()
        .filter_map(|e| e.recurrence_id.as_ref().map(|r| r.unix(home)))
        .collect();
    for (index, e) in events.iter().enumerate() {
        let len = e.length(home);
        let starts = match &e.recurrence_id {
            Some(_) => vec![e.start.clone()],
            None => series(e, from, to, home),
        };
        for w in starts {
            let start = w.unix(home);
            if e.recurrence_id.is_none() && changed.contains(&start) {
                continue;
            }
            let end = match (&w, &e.end) {
                // Days are not always 24 hours long.
                (When::Day(d), Some(When::Day(last))) => {
                    let n = days_between(e.start.datetime().date(), *last).max(1);
                    When::Day(add_days(*d, n)).unix(home)
                }
                _ => start + len,
            };
            if start < to && (end > from || (start == end && start >= from)) {
                let id = match &e.recurrence_id {
                    Some(r) => Some(r.clone()),
                    None => e.is_recurring().then_some(w),
                };
                out.push(Occurrence {
                    index,
                    start,
                    end,
                    id,
                });
            }
        }
    }
    out.sort_by_key(|o| (o.start, o.end));
    out
}

/// The time an event covers from its first to its last occurrence, wide
/// enough for any time zone. The end is `None` when it goes on.
pub fn span(e: &Event) -> (i64, Option<i64>) {
    const DAY: i64 = 86400;
    let len = e.length("UTC").max(0);
    let own = |w: &When| w.unix("UTC");
    let mut first = own(&e.start);
    let mut last = Some(first);
    if let Some(r) = &e.rule {
        last = match &r.end {
            End::Never => None,
            End::Until(u) => Some(own(u) + DAY),
            End::Count(n) if *n > 5000 => None,
            // A rule that matches too rarely to get there in 200 years is
            // cut off.
            End::Count(n) => r
                .starts(
                    &e.start,
                    None,
                    add_days(e.start.datetime().date(), 200 * 366),
                )
                .take(*n as usize)
                .last()
                .map(|t| own(&e.start.at(t)))
                .or(last),
        };
    }
    for w in e.rdates.iter().chain(&e.recurrence_id) {
        first = first.min(own(w));
        last = last.map(|l| l.max(own(w)));
    }
    (first - DAY, last.map(|l| l + len + DAY))
}
