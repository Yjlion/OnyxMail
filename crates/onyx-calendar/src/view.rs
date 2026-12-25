//! What calendar programs need to show and edit events: grids, columns for
//! events at the same time, and repetition as people choose it.

use jiff::civil::{Date, Weekday};

use crate::recur::{End, Freq, Rule};
use crate::time::{When, add_days, day_start, days_between, local};

/// The first day of the week `d` is in.
pub fn week_of(d: Date, first: Weekday) -> Date {
    add_days(d, -i64::from(d.weekday().since(first)))
}

/// The days of whole weeks that show the month of `d`.
pub fn month_days(d: Date, first: Weekday) -> Vec<Date> {
    let start = week_of(d.first_of_month(), first);
    let weeks = days_between(start, d.last_of_month()) / 7 + 1;
    (0..weeks * 7).map(|i| add_days(start, i)).collect()
}

/// Place things side by side that take place at the same time. For each
/// `(start, end)`, in order of start: its column, and the number of columns
/// there.
pub fn columns(times: &[(i64, i64)]) -> Vec<(usize, usize)> {
    let mut out = vec![(0, 1); times.len()];
    let mut ends: Vec<i64> = Vec::new(); // by column
    let mut group = 0;
    for (i, &(start, end)) in times.iter().enumerate() {
        if ends.iter().all(|e| *e <= start) {
            for o in &mut out[group..i] {
                o.1 = ends.len().max(1);
            }
            group = i;
            ends.clear();
        }
        let col = match ends.iter().position(|e| *e <= start) {
            Some(c) => c,
            None => {
                ends.push(0);
                ends.len() - 1
            }
        };
        ends[col] = end.max(start + 1);
        out[i].0 = col;
    }
    for o in &mut out[group..] {
        o.1 = ends.len().max(1);
    }
    out
}

/// Ways to repeat that a simple form offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Never,
    Daily,
    /// Monday to Friday.
    Weekdays,
    Weekly,
    /// On the same date.
    Monthly,
    /// On the same weekday of the month, such as the second Friday.
    MonthlyNth,
    Yearly,
    /// Something else, which is kept as it is.
    Custom,
}

impl Kind {
    pub const ALL: [(Kind, &'static str); 8] = [
        (Kind::Never, "never"),
        (Kind::Daily, "daily"),
        (Kind::Weekdays, "weekdays"),
        (Kind::Weekly, "weekly"),
        (Kind::Monthly, "monthly"),
        (Kind::MonthlyNth, "monthly-nth"),
        (Kind::Yearly, "yearly"),
        (Kind::Custom, "custom"),
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repeat {
    pub kind: Kind,
    pub interval: u32,
    /// For weekly events.
    pub days: Vec<Weekday>,
    pub until: Option<Date>,
    pub count: Option<u32>,
}

/// Which weekday of the month `d` is: 1 to 4, or -1 for the last.
pub fn nth(d: Date) -> i8 {
    match (d.day() - 1) / 7 + 1 {
        n @ 1..=4 => n,
        _ => -1,
    }
}

const WORKDAYS: [Weekday; 5] = [
    Weekday::Monday,
    Weekday::Tuesday,
    Weekday::Wednesday,
    Weekday::Thursday,
    Weekday::Friday,
];

impl Repeat {
    pub fn new(kind: Kind, start: Date) -> Self {
        Self {
            kind,
            interval: 1,
            days: vec![start.weekday()],
            until: None,
            count: None,
        }
    }

    /// The choice that means the same as `rule`, for an event that starts
    /// on `start`.
    pub fn read(rule: Option<&Rule>, start: Date, home: &str) -> Self {
        let Some(rule) = rule else {
            return Self::new(Kind::Never, start);
        };
        let mut r = Self::new(Kind::Custom, start);
        r.interval = rule.interval;
        match &rule.end {
            End::Never => {}
            End::Count(n) => r.count = Some(*n),
            End::Until(When::Day(d)) => r.until = Some(*d),
            End::Until(w) => r.until = Some(local(w.unix(home), home).date()),
        }
        // Say the same without what follows from the start.
        let mut plain = rule.clone();
        plain.week_start = Weekday::Monday;
        if plain.interval > 1 && rule.week_start != Weekday::Monday && plain.freq == Freq::Weekly {
            return r;
        }
        if plain.freq == Freq::Yearly && plain.by_month == [i16::from(start.month())] {
            plain.by_month.clear();
        }
        if plain.by_month_day == [i16::from(start.day())]
            && matches!(plain.freq, Freq::Monthly | Freq::Yearly)
        {
            plain.by_month_day.clear();
        }
        if plain.freq == Freq::Weekly {
            if plain.by_day.is_empty() {
                plain.by_day.push((0, start.weekday()));
            }
            plain.by_day.sort_by_key(|(_, d)| d.to_monday_zero_offset());
            if plain.by_day.iter().all(|(n, _)| *n == 0) {
                r.days = plain.by_day.iter().map(|(_, d)| *d).collect();
            }
        }
        for (kind, _) in &Kind::ALL[1..7] {
            let mut c = r.clone();
            c.kind = *kind;
            if let Some(mut same) = c.rule(start, false, home, None) {
                same.end = plain.end.clone();
                if same == plain {
                    return c;
                }
            }
        }
        r
    }

    /// The rule for this choice; `old` is kept for [`Kind::Custom`].
    /// `days` tells whether the event lasts whole days.
    pub fn rule(&self, start: Date, days: bool, home: &str, old: Option<&Rule>) -> Option<Rule> {
        let freq = match self.kind {
            Kind::Never => return None,
            Kind::Custom => return old.cloned(),
            Kind::Daily => Freq::Daily,
            Kind::Weekdays | Kind::Weekly => Freq::Weekly,
            Kind::Monthly | Kind::MonthlyNth => Freq::Monthly,
            Kind::Yearly => Freq::Yearly,
        };
        let mut r = Rule::new(freq);
        r.interval = self.interval.clamp(1, 999);
        r.by_day = match self.kind {
            Kind::Weekdays => WORKDAYS.map(|d| (0, d)).to_vec(),
            Kind::Weekly => {
                let mut v: Vec<_> = self.days.iter().map(|d| (0, *d)).collect();
                if v.is_empty() {
                    v.push((0, start.weekday()));
                }
                v.sort_by_key(|(_, d)| d.to_monday_zero_offset());
                v
            }
            Kind::MonthlyNth => vec![(nth(start), start.weekday())],
            _ => Vec::new(),
        };
        r.end = match (self.until, self.count) {
            (Some(d), _) if days => End::Until(When::Day(d)),
            (Some(d), _) => End::Until(When::utc(day_start(add_days(d, 1), home) - 1)),
            (_, Some(n)) => End::Count(n.clamp(1, 5000)),
            _ => End::Never,
        };
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn grids() {
        let d = date(2026, 12, 25);
        assert_eq!(week_of(d, Weekday::Monday), date(2026, 12, 21));
        assert_eq!(week_of(d, Weekday::Sunday), date(2026, 12, 20));
        let m = month_days(d, Weekday::Monday);
        assert_eq!((m[0], m.len()), (date(2026, 11, 30), 35));
        assert_eq!(month_days(date(2021, 2, 9), Weekday::Monday).len(), 28);
        assert_eq!(month_days(date(2026, 8, 9), Weekday::Monday).len(), 42);
    }

    #[test]
    fn side_by_side() {
        let t = [(0, 10), (0, 5), (5, 8), (9, 12), (12, 13), (12, 12)];
        assert_eq!(
            columns(&t),
            [(0, 2), (1, 2), (1, 2), (1, 2), (0, 2), (1, 2)]
        );
        assert_eq!(columns(&[]), []);
        assert_eq!(columns(&[(1, 2), (2, 3)]), [(0, 1), (0, 1)]);
    }

    #[test]
    fn repetition() {
        let d = date(2026, 12, 25); // a Friday, the fourth
        let h = "Europe/Amsterdam";
        let read = |s: &str| Repeat::read(Some(&Rule::parse(s).unwrap()), d, h);
        for (s, k) in [
            ("FREQ=DAILY;INTERVAL=3", Kind::Daily),
            ("FREQ=WEEKLY", Kind::Weekly),
            ("FREQ=WEEKLY;WKST=SU;BYDAY=FR,MO", Kind::Weekly),
            ("FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR", Kind::Weekdays),
            ("FREQ=MONTHLY;BYMONTHDAY=25", Kind::Monthly),
            ("FREQ=MONTHLY;BYDAY=4FR;COUNT=3", Kind::MonthlyNth),
            ("FREQ=YEARLY;BYMONTH=12;BYMONTHDAY=25", Kind::Yearly),
            ("FREQ=MONTHLY;BYDAY=1FR", Kind::Custom),
            ("FREQ=MONTHLY;BYMONTHDAY=1", Kind::Custom),
            ("FREQ=DAILY;BYHOUR=9,17", Kind::Custom),
        ] {
            let r = read(s);
            assert_eq!(r.kind, k, "{s}");
            let old = Rule::parse(s).unwrap();
            let again = r.rule(d, false, h, Some(&old)).unwrap();
            assert_eq!(Repeat::read(Some(&again), d, h), r, "{s}");
        }
        assert_eq!(
            read("FREQ=WEEKLY;BYDAY=FR,MO").days,
            [Weekday::Monday, Weekday::Friday]
        );
        let r = read("FREQ=DAILY;UNTIL=20270105T225959Z");
        assert_eq!(r.until, Some(date(2027, 1, 5)));
        let End::Until(u) = r.rule(d, false, h, None).unwrap().end else {
            panic!()
        };
        assert_eq!(u, When::utc(day_start(date(2027, 1, 6), h) - 1));
    }
}
