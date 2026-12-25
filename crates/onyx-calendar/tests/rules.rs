//! Recurrence rules compared with another implementation: `rules.txt` holds
//! examples from RFC 5545 and random rules, with the first occurrences that
//! python-dateutil finds. Left out: weekly rules with BYSETPOS, where it
//! counts from the first day of the event instead of the week.

use onyx_calendar::{Event, Rule, recur};

fn event(start: &str, rule: &str) -> Event {
    let text = format!(
        "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x\nDTSTART:{start}Z\nRRULE:{rule}\nEND:VEVENT\nEND:VCALENDAR\n"
    );
    Event::from_ics(&text).unwrap().0.remove(0)
}

fn starts(e: &Event, from: i64, years: i64) -> Vec<String> {
    let to = from + years * 366 * 86400;
    recur::expand(std::slice::from_ref(e), from, to, "UTC")
        .iter()
        .map(|o| {
            let t = onyx_calendar::time::local(o.start, "UTC");
            format!(
                "{:04}{:02}{:02}T{:02}{:02}",
                t.year(),
                t.month(),
                t.day(),
                t.hour(),
                t.minute()
            )
        })
        .collect()
}

#[test]
fn same_as_dateutil() {
    let mut n = 0;
    for line in include_str!("rules.txt").lines() {
        let mut f = line.split('|');
        let (start, rule, want) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
        let want: Vec<&str> = want.split_whitespace().collect();
        let e = event(start, rule);
        let first = e.start.unix("UTC");
        // Up to a little after the last one, or 60 years when they run out.
        let year = |s: &str| s[..4].parse::<i64>().unwrap();
        let years = match want.last() {
            Some(l) if want.len() == 8 => year(l) - year(start) + 1,
            _ => 60,
        };
        let mut got = starts(&e, first, years);
        got.truncate(8);
        assert_eq!(got, want, "{start} {rule}");
        // The rule survives writing.
        let r = Rule::parse(rule).unwrap();
        assert_eq!(Rule::parse(&r.to_string()).unwrap(), r);
        // Looking at a later window gives the same occurrences.
        if let Some(k) = got.get(4) {
            let all = recur::expand(
                std::slice::from_ref(&e),
                first,
                first + years * 366 * 86400,
                "UTC",
            );
            let window = starts(&e, all[4].start, years);
            assert_eq!(&window[0], k, "window: {start} {rule}");
            let (a, b) = recur::span(&e);
            assert!(
                a <= first && b.is_none_or(|b| b >= all.last().unwrap().end),
                "{rule}"
            );
        }
        n += 1;
    }
    assert!(n > 190);
}

#[test]
fn clock_time_stays_over_summer_time() {
    let text = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x\nDTSTART;TZID=Europe/Amsterdam:20260327T090000\nDTEND;TZID=Europe/Amsterdam:20260327T100000\nRRULE:FREQ=DAILY;UNTIL=20260330T070000Z\nEND:VEVENT\nBEGIN:VEVENT\nUID:y\nDTSTART;VALUE=DATE:20260328\nDTEND;VALUE=DATE:20260330\nEND:VEVENT\nEND:VCALENDAR\n";
    let (v, _) = Event::from_ics(text).unwrap();
    let h = "Europe/Amsterdam";
    let o = recur::expand(&v[..1], 0, 2_000_000_000, h);
    let t: Vec<i64> = o.iter().map(|o| o.start / 3600 % 24).collect();
    assert_eq!(t, [8, 8, 7, 7]);
    // Two days, one of them 23 hours long.
    let o = recur::expand(&v[1..], 0, 2_000_000_000, h);
    assert_eq!(o[0].end - o[0].start, 47 * 3600);
}

#[test]
fn hostile_rules_end() {
    for r in [
        "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30",
        "FREQ=DAILY;INTERVAL=9999;BYMONTH=2;BYMONTHDAY=30",
        "FREQ=DAILY;COUNT=4000000000",
        "FREQ=DAILY;BYHOUR=1,2,3,4,5,6,7,8;BYMINUTE=1,2,3,4,5,6,7,8,9;COUNT=4999",
    ] {
        let e = event("20260101T000000", r);
        recur::expand(
            std::slice::from_ref(&e),
            1_800_000_000,
            1_801_000_000,
            "UTC",
        );
        recur::span(&e);
        e.next_reminder(0, "UTC");
    }
    for r in [
        "",
        "FREQ=",
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=DAILY;COUNT=-1",
        "FREQ=WEEKLY;BYDAY=é",
        "FREQ=DAILY;BYHOUR=-1",
        "FREQ=MONTHLY;BYMONTHDAY=0",
        "X",
    ] {
        assert!(Rule::parse(r).is_err(), "{r}");
    }
}
