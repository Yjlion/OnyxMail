//! Changing or removing part of a recurring event.

use crate::event::Event;
use crate::recur::{End, expand};
use crate::time::{When, Zone};

/// What an edit of a series amounts to: events to store and to delete (by
/// their recurrence id).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub save: Vec<Event>,
    pub delete: Vec<Event>,
}

/// Remove the occurrence `id` from a series. `events` is the event and its
/// changed occurrences.
pub fn remove_one(events: &[Event], id: &When, home: &str) -> Changes {
    let mut c = Changes::default();
    for e in events {
        match &e.recurrence_id {
            Some(r) if r.unix(home) == id.unix(home) => c.delete.push(e.clone()),
            Some(_) => {}
            None => {
                let mut e = e.clone();
                e.exdates.push(id.clone());
                c.save.push(e);
            }
        }
    }
    c
}

/// End a series before the occurrence `id`. When that is the first, all of
/// it is deleted.
pub fn remove_following(events: &[Event], id: &When, home: &str) -> Changes {
    let at = id.unix(home);
    let mut c = Changes::default();
    for e in events {
        match &e.recurrence_id {
            Some(r) if r.unix(home) >= at => c.delete.push(e.clone()),
            Some(_) => {}
            None if e.start.unix(home) >= at => c.delete.push(e.clone()),
            None => {
                let mut e = e.clone();
                if let Some(r) = &mut e.rule {
                    // UNTIL includes its moment, so stop just before.
                    r.end = End::Until(match id {
                        When::Day(d) => When::Day(crate::time::add_days(*d, -1)),
                        _ => When::utc(at - 1),
                    });
                }
                e.rdates.retain(|d| d.unix(home) < at);
                e.exdates.retain(|d| d.unix(home) < at);
                c.save.push(e);
            }
        }
    }
    // Everything before may have been removed one by one.
    if c.delete.iter().any(|e| e.recurrence_id.is_none()) {
        c.delete = events.to_vec();
        c.save.clear();
    }
    c
}

/// Change the occurrence `id` and those after it: the series ends there and
/// `new` continues it. `new` holds the wanted values, starting at that
/// occurrence, with a UID of its own.
pub fn change_following(events: &[Event], id: &When, mut new: Event, home: &str) -> Changes {
    let at = id.unix(home);
    let old = events.iter().find(|e| e.recurrence_id.is_none());
    if let Some(old) = old
        && let (Some(r), Some(n)) = (&old.rule, &mut new.rule)
        && let (End::Count(all), End::Count(left)) = (&r.end, &mut n.end)
        && all == left
    {
        // The same number of times in total.
        let mut whole = old.clone();
        whole.exdates.clear();
        whole.rdates.clear();
        let before = expand(&[whole], i64::MIN / 4, at, home).len() as u32;
        *left = all.saturating_sub(before).max(1);
    }
    new.recurrence_id = None;
    new.rdates.retain(|d| d.unix(home) >= at);
    new.exdates.retain(|d| d.unix(home) >= at);
    let mut c = remove_following(events, id, home);
    c.save.push(new);
    c
}

/// Move the changed occurrences and exceptions of a series along when all
/// of it moves by whole-series editing: they are tied to the original
/// start times.
pub fn moved(events: &[Event], new: &Event) -> Changes {
    let mut c = Changes::default();
    let Some(old) = events.iter().find(|e| e.recurrence_id.is_none()) else {
        c.save.push(new.clone());
        return c;
    };
    if old.start == new.start && old.rule == new.rule {
        c.save.push(new.clone());
        return c;
    }
    let same_days = old.rule == new.rule
        && old.start.datetime().date() == new.start.datetime().date()
        && old.start.is_day() == new.start.is_day();
    let mut new = new.clone();
    if same_days {
        // Only the time of day changed: keep exceptions on their days.
        let shift = |w: &When| match (w, &new.start) {
            (When::Day(d), _) => When::Day(*d),
            (_, s) => s.at(w.datetime().date().to_datetime(s.datetime().time())),
        };
        new.exdates = new.exdates.iter().map(shift).collect();
        for e in events {
            if let Some(r) = &e.recurrence_id {
                let mut x = e.clone();
                x.recurrence_id = Some(shift(r));
                if x.recurrence_id != e.recurrence_id {
                    c.delete.push(e.clone());
                }
                c.save.push(x);
            }
        }
    } else {
        new.exdates.clear();
        c.delete
            .extend(events.iter().filter(|e| e.recurrence_id.is_some()).cloned());
    }
    c.save.insert(0, new);
    c
}

/// Which occurrences of a series a change is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    This,
    Following,
    All,
}

/// Store `new`, the edited form of the occurrence `id` of the series
/// `events` (or of the only event there).
pub fn save(events: &[Event], id: Option<&When>, scope: Scope, new: Event, home: &str) -> Changes {
    let series = events.iter().find(|e| e.recurrence_id.is_none());
    let (Some(old), Some(id)) = (series.filter(|e| e.is_recurring()), id) else {
        return Changes {
            save: vec![new],
            delete: Vec::new(),
        };
    };
    let mut new = new;
    match scope {
        Scope::This => {
            new.recurrence_id = Some(id.clone());
            new.rule = None;
            new.rdates.clear();
            new.exdates.clear();
            Changes {
                save: vec![new],
                delete: Vec::new(),
            }
        }
        Scope::Following if id.unix(home) > old.start.unix(home) => {
            change_following(events, id, new, home)
        }
        _ => {
            // Move the first occurrence as far as this one was moved.
            new.uid.clone_from(&old.uid);
            let days = crate::time::days_between(id.datetime().date(), old.start.datetime().date());
            for w in [Some(&mut new.start), new.end.as_mut()]
                .into_iter()
                .flatten()
            {
                let t = w.datetime();
                *w = w.at(crate::time::add_days(t.date(), days).to_datetime(t.time()));
            }
            new.recurrence_id = None;
            moved(events, &new)
        }
    }
}

/// Delete the occurrence `id`, it and those after it, or all.
pub fn remove(events: &[Event], id: Option<&When>, scope: Scope, home: &str) -> Changes {
    match (id, scope) {
        (Some(id), Scope::This) => remove_one(events, id, home),
        (Some(id), Scope::Following) => remove_following(events, id, home),
        _ => Changes {
            save: Vec::new(),
            delete: events.to_vec(),
        },
    }
}

/// Give floating times a zone, so that they mean the same everywhere.
pub fn anchor(e: &mut Event, home: &str) {
    let zone = Zone::Named(home.to_string());
    let list = [Some(&mut e.start), e.end.as_mut(), e.recurrence_id.as_mut()];
    for w in list
        .into_iter()
        .flatten()
        .chain(&mut e.exdates)
        .chain(&mut e.rdates)
    {
        if let When::Time(_, z @ Zone::Floating) = w {
            *z = zone.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recur::{Freq, Rule};

    const H: &str = "Europe/Amsterdam";

    fn daily(end: End) -> Event {
        let z = Zone::Named(H.into());
        let t = |s: &str| When::parse(s, &z).unwrap();
        let mut e = Event::new("u", t("20261220T100000"), t("20261220T110000"));
        let mut r = Rule::new(Freq::Daily);
        r.end = end;
        e.rule = Some(r);
        e
    }

    fn days(events: &[Event]) -> Vec<i8> {
        let from = daily(End::Never).start.unix(H);
        expand(events, from - 86400, from + 8 * 86400, H)
            .iter()
            .map(|o| crate::time::local(o.start, H).day())
            .collect()
    }

    fn nth(e: &Event, n: usize) -> When {
        let from = e.start.unix(H);
        let all = expand(std::slice::from_ref(e), from, from + 30 * 86400, H);
        all[n].id.clone().unwrap()
    }

    #[test]
    fn remove() {
        let e = daily(End::Count(5));
        assert_eq!(days(std::slice::from_ref(&e)), [20, 21, 22, 23, 24]);
        let id = nth(&e, 2);
        let c = remove_one(std::slice::from_ref(&e), &id, H);
        assert_eq!(days(&c.save), [20, 21, 23, 24]);
        let c = remove_following(std::slice::from_ref(&e), &id, H);
        assert_eq!(days(&c.save), [20, 21]);
        let c = remove_following(std::slice::from_ref(&e), &nth(&e, 0), H);
        assert_eq!((c.save.len(), c.delete.len()), (0, 1));
    }

    #[test]
    fn change() {
        let e = daily(End::Count(5));
        let id = nth(&e, 2);
        // One occurrence moved to another day.
        let mut x = e.clone();
        x.rule = None;
        x.recurrence_id = Some(id.clone());
        x.start = x.start.at_unix(id.unix(H) + 5 * 86400, H);
        x.end = Some(x.start.at_unix(id.unix(H) + 5 * 86400 + 60, H));
        assert_eq!(days(&[e.clone(), x.clone()]), [20, 21, 23, 24, 27]);
        // This and the following.
        let mut n = e.clone();
        n.uid = "new".into();
        n.start = id.clone();
        n.end = Some(id.at_unix(id.unix(H) + 60, H));
        let c = change_following(&[e.clone(), x.clone()], &id, n, H);
        assert_eq!(c.delete, std::slice::from_ref(&x));
        assert_eq!(days(&c.save[..1]), [20, 21]);
        assert_eq!(days(&c.save[1..]), [22, 23, 24]);
        // All, an hour later: the changed one stays changed.
        let mut n = e.clone();
        n.start = n.start.at_unix(n.start.unix(H) + 3600, H);
        n.end = Some(n.start.at_unix(n.start.unix(H) + 60, H));
        let c = moved(&[e.clone(), x], &n);
        assert_eq!((c.save.len(), c.delete.len()), (2, 1));
        assert_eq!(days(&c.save), [20, 21, 23, 24, 27]);
        // The third moved a day and an hour, for all of them.
        let mut n = e.clone();
        n.start = id.at_unix(id.unix(H) + 90000, H);
        n.end = Some(id.at_unix(id.unix(H) + 93600, H));
        let c = save(std::slice::from_ref(&e), Some(&id), Scope::All, n, H);
        assert_eq!(days(&c.save), [21, 22, 23, 24, 25]);
        assert_eq!(c.save[0].start.datetime().hour(), 11);
        assert_eq!(c.save[0].length(H), 3600);
    }
}
