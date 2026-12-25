//! The search conditions of `calendar-query` and `addressbook-query`.

use onyx_calendar::ical::{self, Component, Prop};
use onyx_calendar::time::ZoneMap;
use onyx_calendar::{Event, recur};

use super::xml::{CAL, CARD, Node, child, children, text};

enum Test {
    Missing,
    /// Text, how to compare it, and whether it must *not* match.
    Text(String, String, bool),
}

struct PropFilter {
    name: String,
    all: bool,
    tests: Vec<Test>,
}

#[derive(Default)]
pub struct Filter {
    /// No event or contact can match.
    nothing: bool,
    all: bool,
    props: Vec<PropFilter>,
    range: Option<(i64, i64)>,
}

fn prop_filters(n: Node, ns: &str) -> Vec<PropFilter> {
    children(n, ns, "prop-filter")
        .map(|p| {
            let mut tests: Vec<Test> = children(p, ns, "text-match")
                .map(|t| {
                    Test::Text(
                        text(t).trim().to_lowercase(),
                        t.attribute("match-type").unwrap_or("contains").into(),
                        t.attribute("negate-condition") == Some("yes"),
                    )
                })
                .collect();
            if child(p, ns, "is-not-defined").is_some() {
                tests.push(Test::Missing);
            }
            PropFilter {
                // Perhaps with a group, as in `item1.EMAIL`.
                name: (p.attribute("name").unwrap_or_default())
                    .rsplit('.')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase(),
                all: ns == CAL || p.attribute("test") == Some("allof"),
                tests,
            }
        })
        .collect()
}

fn time(v: Option<&str>, default: i64) -> i64 {
    let read = |v: &str| ZoneMap::default().read(&Prop::new("DTSTART", v)).ok();
    v.and_then(read)
        .and_then(|w| w.first().map(|w| w.unix("UTC")))
        .unwrap_or(default)
}

impl Filter {
    pub fn cards(root: Node) -> Self {
        let Some(f) = child(root, CARD, "filter") else {
            return Self::default();
        };
        Self {
            all: f.attribute("test") == Some("allof"),
            props: prop_filters(f, CARD),
            ..Default::default()
        }
    }

    pub fn events(root: Node) -> Self {
        let mut out = Self {
            all: true,
            ..Default::default()
        };
        let cal = child(root, CAL, "filter").and_then(|f| child(f, CAL, "comp-filter"));
        let Some(cal) = cal else { return out };
        for c in children(cal, CAL, "comp-filter") {
            let event = c.attribute("name") == Some("VEVENT");
            let missing = child(c, CAL, "is-not-defined").is_some();
            // There are only events here: no tasks or journals.
            out.nothing |= event == missing;
            if event {
                out.props = prop_filters(c, CAL);
                out.range = child(c, CAL, "time-range").map(|r| {
                    // Without an end, look a few years ahead: events
                    // may go on forever.
                    let from = time(r.attribute("start"), -(1 << 40));
                    let to = time(r.attribute("end"), i64::MAX);
                    (from, to)
                });
            }
        }
        out
    }

    fn props_match(&self, items: &[&Component]) -> bool {
        if self.props.is_empty() {
            return true;
        }
        let one = |f: &PropFilter| {
            let values: Vec<String> = items
                .iter()
                .flat_map(|c| &c.props)
                .filter(|p| p.name == f.name)
                .map(|p| p.as_text().to_lowercase())
                .collect();
            if f.tests.is_empty() {
                return !values.is_empty();
            }
            let test = |t: &Test| match t {
                Test::Missing => values.is_empty(),
                Test::Text(want, how, not) => {
                    let hit = |v: &String| match how.as_str() {
                        "equals" => v == want,
                        "starts-with" => v.starts_with(want),
                        "ends-with" => v.ends_with(want),
                        _ => v.contains(want),
                    };
                    values.iter().any(hit) != *not
                }
            };
            if f.all {
                f.tests.iter().all(test)
            } else {
                f.tests.iter().any(test)
            }
        };
        if self.all {
            self.props.iter().all(one)
        } else {
            self.props.iter().any(one)
        }
    }

    pub fn matches_card(&self, vcard: &str) -> bool {
        if self.props.is_empty() {
            return true;
        }
        let cards = ical::parse(vcard).unwrap_or_default();
        self.props_match(&cards.iter().collect::<Vec<_>>())
    }

    pub fn matches_event(&self, ics: &str, home: &str) -> bool {
        if self.nothing {
            return false;
        }
        if let Some((from, to)) = self.range {
            let events = Event::from_ics(ics).unwrap_or_default().0;
            let to = to.min(from.max(crate::cache::now()) + 10 * 366 * 86400);
            if recur::expand(&events, from, to, home).is_empty() {
                return false;
            }
        }
        if self.props.is_empty() {
            return true;
        }
        let cals = ical::parse(ics).unwrap_or_default();
        let events: Vec<_> = cals
            .iter()
            .flat_map(|c| c.children_named("VEVENT"))
            .collect();
        self.props_match(&events)
    }
}
