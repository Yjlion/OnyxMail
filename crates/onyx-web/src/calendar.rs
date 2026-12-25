//! The calendar: month, week, day and agenda views. Everything about an
//! event but its time is decrypted here, in the browser.

use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_calendar::civil::{Date, DateTime, Weekday};
use onyx_calendar::edit::Changes;
use onyx_calendar::itip::{self, Notice};
use onyx_calendar::time::{add_days, day_start, days_between, local};
use onyx_calendar::view::{columns, month_days, week_of};
use onyx_calendar::{Event, When, recur};
use onyx_client::calendar::{Calendar, CalendarInfo};
use wasm_bindgen::{JsCast, JsValue};

use crate::event::{CalendarDialog, EventDialog, EventEditor};
use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::state::{Ctx, session};
use crate::util;

/// Height of an hour in the week and day views, in pixels.
const HOUR: i64 = 48;

pub const COLORS: [&str; 8] = [
    "#5b4bdb", "#1d6fd8", "#0f8a7e", "#2e8b46", "#b07400", "#c8501e", "#c0335a", "#8a3fc0",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Month,
    Week,
    Day,
    Agenda,
}

/// An event with its changed occurrences, and the calendar it is in.
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    pub calendar: String,
    pub events: Vec<Event>,
}

/// One occurrence as shown.
#[derive(Clone, Debug, PartialEq)]
pub struct Shown {
    pub calendar: String,
    pub event: Event,
    pub start: i64,
    pub end: i64,
    pub id: Option<When>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Dialog {
    /// Look at an event.
    Event(Box<Shown>),
    /// Edit an event, or make one.
    Edit(Box<Shown>, bool),
    Calendar(Option<Box<Calendar>>),
}

/// What is shared between the calendar page, invitations and reminders.
#[derive(Clone, Copy)]
pub struct CalState {
    pub list: RwSignal<Vec<Calendar>>,
    /// Calendars and events that were not made by the user.
    pub refused: RwSignal<usize>,
    pub loaded: RwSignal<bool>,
    pub hidden: RwSignal<HashSet<String>>,
    pub view: RwSignal<View>,
    pub day: RwSignal<Date>,
    pub events: RwSignal<Vec<Series>>,
    pub dialog: RwSignal<Option<Dialog>>,
    /// Bumped after each change, to load again.
    pub rev: RwSignal<u64>,
}

impl CalState {
    pub fn new() -> Self {
        Self {
            list: RwSignal::new(Vec::new()),
            refused: RwSignal::new(0),
            loaded: RwSignal::new(false),
            hidden: RwSignal::new(HashSet::new()),
            view: RwSignal::new(if is_narrow() {
                View::Agenda
            } else {
                View::Month
            }),
            day: RwSignal::new(today()),
            events: RwSignal::new(Vec::new()),
            dialog: RwSignal::new(None),
            rev: RwSignal::new(0),
        }
    }

    pub fn clear(&self) {
        self.list.set(Vec::new());
        self.events.set(Vec::new());
        self.loaded.set(false);
        self.refused.set(0);
        self.dialog.set(None);
    }

    pub fn find(&self, id: &str) -> Option<Calendar> {
        self.list
            .with_untracked(|l| l.iter().find(|c| c.id == id).cloned())
    }

    fn color(&self, id: &str) -> String {
        self.list
            .with(|l| l.iter().find(|c| c.id == id).map(|c| color(&c.info.color)))
            .unwrap_or_else(|| COLORS[0].into())
    }
}

/// A colour that is safe to put in a style attribute.
pub fn color(c: &str) -> String {
    let ok = c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if ok { c.into() } else { COLORS[0].into() }
}

fn is_narrow() -> bool {
    util::window()
        .inner_width()
        .ok()
        .and_then(|w| w.as_f64())
        .is_some_and(|w| w < 760.0)
}

/// The time zone of this browser.
pub fn home() -> String {
    let opts = js_sys::Intl::DateTimeFormat::new(&js_sys::Array::new(), &js_sys::Object::new())
        .resolved_options();
    js_sys::Reflect::get(&opts, &"timeZone".into())
        .ok()
        .and_then(|v| v.as_string())
        .filter(|z| onyx_calendar::time::is_zone(z))
        .unwrap_or_else(|| "UTC".into())
}

pub fn now() -> i64 {
    onyx_client::now_secs()
}

pub fn today() -> Date {
    local(now(), &home()).date()
}

/// The first day of the week where the user lives.
pub fn first_weekday() -> Weekday {
    let get = |o: &JsValue, k: &str| js_sys::Reflect::get(o, &k.into()).ok();
    let day = || -> Option<f64> {
        let class: js_sys::Function = get(&get(&js_sys::global(), "Intl")?, "Locale")?
            .dyn_into()
            .ok()?;
        let lang = util::window().navigator().language()?;
        let loc = js_sys::Reflect::construct(&class, &js_sys::Array::of1(&lang.into())).ok()?;
        let info = match get(&loc, "getWeekInfo")?.dyn_into::<js_sys::Function>() {
            Ok(f) => f.call0(&loc).ok()?,
            Err(_) => get(&loc, "weekInfo")?,
        };
        get(&info, "firstDay")?.as_f64()
    };
    match day() {
        Some(7.0) => Weekday::Sunday,
        Some(6.0) => Weekday::Saturday,
        _ => Weekday::Monday,
    }
}

/// A date in the language of the app, for example with
/// `[("month", "long")]`.
pub fn fmt_date(d: Date, opts: &[(&str, &str)]) -> String {
    let ms = days_between(Date::constant(1970, 1, 1), d) as f64 * 86_400_000.0;
    let o = js_sys::Object::new();
    for (k, v) in opts.iter().chain(&[("timeZone", "UTC")]) {
        let _ = js_sys::Reflect::set(&o, &(*k).into(), &(*v).into());
    }
    js_sys::Date::new(&JsValue::from_f64(ms))
        .to_locale_date_string(crate::i18n::current().code(), &o)
        .into()
}

pub fn fmt_day(d: Date) -> String {
    let mut o = vec![("weekday", "short"), ("day", "numeric"), ("month", "short")];
    if d.year() != today().year() {
        o.push(("year", "numeric"));
    }
    fmt_date(d, &o)
}

/// A clock time as the user's browser writes it.
pub fn fmt_time(ts: i64) -> String {
    let o = js_sys::Object::new();
    for (k, v) in [("hour", "numeric"), ("minute", "2-digit")] {
        let _ = js_sys::Reflect::set(&o, &k.into(), &v.into());
    }
    let d = js_sys::Date::new(&JsValue::from_f64(ts as f64 * 1000.0));
    d.to_locale_string("default", &o).into()
}

/// "8 AM", or "08:00" where hours go to 24.
fn fmt_hour(ts: i64) -> String {
    let s = fmt_time(ts);
    match s.split_once(":00") {
        Some((h, rest)) if !rest.trim().is_empty() => format!("{h} {}", rest.trim()),
        _ => s,
    }
}

/// "Fri 25 Dec, 14:00 – 15:00", or without times for whole days.
pub fn fmt_span(start: i64, end: i64, days: bool) -> String {
    let h = home();
    let a = local(start, &h).date();
    if days {
        let b = add_days(local(end, &h).date(), -1).max(a);
        return if a == b {
            fmt_day(a)
        } else {
            format!("{} – {}", fmt_day(a), fmt_day(b))
        };
    }
    let b = local(end, &h).date();
    if a == b {
        format!("{}, {} – {}", fmt_day(a), fmt_time(start), fmt_time(end))
    } else {
        format!(
            "{}, {} – {}, {}",
            fmt_day(a),
            fmt_time(start),
            fmt_day(b),
            fmt_time(end)
        )
    }
}

pub fn title(e: &Event) -> String {
    match e.title.trim() {
        "" => t("cal.no_title").into(),
        s => s.into(),
    }
}

/// Load the calendars; makes the first one when there is none and `create`
/// is set.
pub async fn load_calendars(ctx: Ctx, create: bool) -> Option<Vec<Calendar>> {
    let s = session()?;
    match s.calendars().await {
        Ok(mut c) => {
            if c.list.is_empty() && c.refused == 0 && create {
                let info = CalendarInfo {
                    name: t("cal.default_name").into(),
                    color: COLORS[0].into(),
                };
                match s.create_calendar(&info).await {
                    Ok(c1) => c.list.push(c1),
                    Err(e) => ctx.api_error(e),
                }
            }
            // Keep what was opened before: it remembers its events.
            let mut list = ctx.cal.list.get_untracked();
            list.retain(|o| c.list.contains(o));
            for n in c.list {
                if !list.contains(&n) {
                    list.push(n);
                }
            }
            list.sort_by_key(|c| c.info.name.to_lowercase());
            ctx.cal.refused.set(c.refused);
            if ctx.cal.list.get_untracked() != list {
                ctx.cal.list.set(list.clone());
            }
            Some(list)
        }
        Err(e) => {
            ctx.api_error(e);
            None
        }
    }
}

/// Put events in groups with the same UID.
fn group(calendar: &str, events: Vec<Event>) -> Vec<Series> {
    let mut by: HashMap<String, Vec<Event>> = HashMap::new();
    for e in events {
        by.entry(e.uid.clone()).or_default().push(e);
    }
    by.into_values()
        .map(|mut events| {
            events.sort_by_key(|e| e.recurrence_id.is_some());
            Series {
                calendar: calendar.into(),
                events,
            }
        })
        .collect()
}

/// What takes place between two moments, in order.
pub fn occurrences(all: &[Series], from: i64, to: i64, home: &str) -> Vec<Shown> {
    let mut v: Vec<Shown> = all
        .iter()
        .flat_map(|s| {
            recur::expand(&s.events, from, to, home)
                .into_iter()
                .map(|o| Shown {
                    calendar: s.calendar.clone(),
                    event: s.events[o.index].clone(),
                    start: o.start,
                    end: o.end,
                    id: o.id,
                })
        })
        .collect();
    v.sort_by(|a, b| {
        (a.start, !a.event.start.is_day(), &a.event.title).cmp(&(
            b.start,
            !b.event.start.is_day(),
            &b.event.title,
        ))
    });
    v
}

/// Store changes, and tell attendees if `notify` is set.
pub async fn store(
    ctx: Ctx,
    cal: &Calendar,
    old: &[Event],
    mut changes: Changes,
    notify: bool,
) -> bool {
    let Some(s) = session() else { return false };
    let own = s.account.addresses.clone();
    let mine = |a: &str| own.iter().any(|o| o.eq_ignore_ascii_case(a));
    let notices = itip::prepare(old, &mut changes, now(), mine);
    if let Err(e) = s.change_events(cal, &changes.save, &changes.delete).await {
        ctx.api_error(e);
        return false;
    }
    ctx.cal.rev.update(|r| *r += 1);
    if notify {
        let mut sent = 0;
        for n in &notices {
            match send_notice(ctx, &s, n).await {
                Ok(()) => sent += n.to.len(),
                Err(e) => {
                    ctx.error(tf("cal.send_failed", &[("error", &e.to_string())]));
                    return true;
                }
            }
        }
        if sent > 0 {
            ctx.info(tf("cal.sent", &[("n", &sent.to_string())]));
        }
    }
    true
}

async fn send_notice(ctx: Ctx, s: &onyx_client::Session, n: &Notice) -> onyx_client::Result<()> {
    let e = n.message.event();
    let what = title(e);
    let who = s
        .account
        .display_name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| s.account.username.clone());
    let (subject, first) = match n.message.method {
        itip::Method::Cancel => ("cal.mail_cancel_subject", "cal.mail_cancel"),
        _ if e.sequence > 0 => ("cal.mail_invite_subject", "cal.mail_update"),
        _ => ("cal.mail_invite_subject", "cal.mail_invite"),
    };
    let mut text = tf(first, &[("name", &who), ("title", &what)]);
    text.push_str(&format!("\n\n{}\n{}\n", what, describe_time(e)));
    if !e.location.is_empty() {
        text.push_str(&format!("{}\n", e.location));
    }
    if !e.description.is_empty() {
        text.push_str(&format!("\n{}\n", e.description));
    }
    let from = e
        .organizer
        .as_ref()
        .map(|o| o.email.clone())
        .unwrap_or_default();
    let _ = ctx;
    s.send_itip(
        (&who, &from),
        &n.to,
        &tf(subject, &[("title", &what)]),
        &text,
        &n.message,
    )
    .await
}

/// The time of an event for a mail, with the time zone.
pub fn describe_time(e: &Event) -> String {
    let h = home();
    let start = e.start.unix(&h);
    let s = fmt_span(start, start + e.length(&h), e.start.is_day());
    if e.start.is_day() {
        s
    } else {
        format!("{s} ({h})")
    }
}

/// The days a view shows.
fn shown_days(view: View, day: Date, first: Weekday) -> Vec<Date> {
    match view {
        View::Month => month_days(day, first),
        View::Week => (0..7).map(|i| add_days(week_of(day, first), i)).collect(),
        View::Day => vec![day],
        View::Agenda => (0..30).map(|i| add_days(day, i)).collect(),
    }
}

fn step(view: View, day: Date, n: i64) -> Date {
    match view {
        View::Month => {
            let first = day.first_of_month();
            let other = add_days(first, if n > 0 { 32 } else { -1 }).first_of_month();
            add_days(other, i64::from(day.day().min(other.days_in_month())) - 1)
        }
        View::Week => add_days(day, 7 * n),
        View::Day => add_days(day, n),
        View::Agenda => add_days(day, 30 * n),
    }
}

/// A new event at a time, one hour long, or lasting the day.
fn new_event(ctx: Ctx, d: Date, minute: Option<i64>) {
    let h = home();
    let calendar = ctx.cal.list.with_untracked(|l| {
        let hidden = ctx.cal.hidden.get_untracked();
        l.iter()
            .find(|c| !hidden.contains(&c.id))
            .or(l.first())
            .map(|c| c.id.clone())
    });
    let Some(calendar) = calendar else { return };
    let start = match minute {
        Some(m) => day_start(d, &h) + m * 60,
        None if d == today() => (now() / 3600 + 1) * 3600,
        None => day_start(d, &h) + 9 * 3600,
    };
    let zone = onyx_calendar::Zone::Named(h.clone());
    let at = |t: i64| When::Time(local(t, &h), zone.clone());
    let mut e = Event::new(
        &onyx_client::calendar::new_uid(),
        at(start),
        at(start + 3600),
    );
    e.reminders = vec![10];
    let shown = Shown {
        calendar,
        event: e,
        start,
        end: start + 3600,
        id: None,
    };
    ctx.cal
        .dialog
        .set(Some(Dialog::Edit(Box::new(shown), true)));
}

#[component]
pub fn CalendarPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let cal = ctx.cal;
    let h = StoredValue::new(home());
    let first = first_weekday();
    let days = Memo::new(move |_| shown_days(cal.view.get(), cal.day.get(), first));
    let side = RwSignal::new(false);
    let generation = StoredValue::new(0u64);
    let bad_events = RwSignal::new(0usize);

    // Load what the view shows, again after changes here and elsewhere.
    Effect::new(move |_| {
        ctx.tick.track();
        cal.rev.track();
        let (from, to) = days.with(|d| {
            let h = h.get_value();
            (
                day_start(d[0], &h),
                day_start(add_days(d[d.len() - 1], 1), &h),
            )
        });
        generation.update_value(|g| *g += 1);
        let g = generation.get_value();
        spawn_local(async move {
            let Some(list) = load_calendars(ctx, true).await else {
                return;
            };
            let Some(s) = session() else { return };
            let mut all = Vec::new();
            let mut bad = 0;
            for c in &list {
                match s.events(c, from, to).await {
                    Ok(e) => {
                        bad += e.refused;
                        all.extend(group(&c.id, e.list));
                    }
                    Err(e) => return ctx.api_error(e),
                }
            }
            if generation.try_get_value() == Some(g) {
                bad_events.set(bad);
                cal.events.set(all);
                cal.loaded.set(true);
            }
        });
    });

    let shown = Memo::new(move |_| {
        let h = h.get_value();
        let (from, to) = days.with(|d| {
            (
                day_start(d[0], &h),
                day_start(add_days(d[d.len() - 1], 1), &h),
            )
        });
        let hidden = cal.hidden.get();
        cal.events.with(|all| {
            let all: Vec<Series> = all
                .iter()
                .filter(|s| !hidden.contains(&s.calendar))
                .cloned()
                .collect();
            occurrences(&all, from, to, &h)
        })
    });

    let heading = move || {
        let d = cal.day.get();
        let long = [("year", "numeric"), ("month", "long")];
        match cal.view.get() {
            View::Month => fmt_date(d, &long),
            View::Day => fmt_date(
                d,
                &[
                    ("weekday", "long"),
                    ("day", "numeric"),
                    ("month", "long"),
                    ("year", "numeric"),
                ],
            ),
            _ => days.with(|v| {
                let (a, b) = (v[0], v[v.len() - 1]);
                let f = |d: Date| fmt_date(d, &[("day", "numeric"), ("month", "short")]);
                format!("{} – {} {}", f(a), f(b), b.year())
            }),
        }
    };
    let go = move |n: i64| {
        cal.day
            .set(step(cal.view.get_untracked(), cal.day.get_untracked(), n))
    };
    let tab = move |v: View, label: &'static str| {
        view! {
            <button type="button" class="seg" class:active=move || cal.view.get() == v
                aria-pressed=move || (cal.view.get() == v).to_string()
                on:click=move |_| cal.view.set(v)>{label}</button>
        }
    };

    view! {
        <section class="cal" class:side-open=side>
            <header class="cal-head">
                <button type="button" class="primary" on:click=move |_| new_event(ctx, cal.day.get_untracked(), None)>
                    <Icon name="plus" /><span class="wide-only">{t("cal.new_event")}</span>
                </button>
                <button type="button" on:click=move |_| cal.day.set(today())>{t("cal.today")}</button>
                <IconButton name="back" class="cal-prev" label=t("cal.previous") on_click=move |_| go(-1) />
                <IconButton name="chevron" class="cal-next" label=t("cal.next") on_click=move |_| go(1) />
                <h2 aria-live="polite">{heading}</h2>
                <div class="segmented" role="group" aria-label=t("cal.view")>
                    {tab(View::Month, t("cal.month"))}
                    {tab(View::Week, t("cal.week"))}
                    {tab(View::Day, t("cal.day"))}
                    {tab(View::Agenda, t("cal.agenda"))}
                </div>
                <IconButton name="calendar" class="cal-side-btn" label=t("cal.calendars") on_click=move |_| side.update(|s| *s = !*s) />
            </header>
            {move || {
                let n = cal.refused.get() + bad_events.get();
                (n > 0).then(|| view! { <p class="notice cal-refused" role="alert">{tf("cal.refused", &[("n", &n.to_string())])}</p> })
            }}
            <div class="cal-body">
                <CalendarList />
                <div class="cal-view">
                    {move || match cal.view.get() {
                        View::Month => view! { <MonthView days shown first /> }.into_any(),
                        View::Agenda => view! { <AgendaView days shown /> }.into_any(),
                        _ => view! { <WeekView days shown /> }.into_any(),
                    }}
                </div>
            </div>
        </section>
        {move || cal.dialog.get().map(|d| match d {
            Dialog::Event(s) => view! { <EventDialog shown=*s /> }.into_any(),
            Dialog::Edit(s, new) => view! { <EventEditor shown=*s new /> }.into_any(),
            Dialog::Calendar(c) => view! { <CalendarDialog calendar=c.map(|c| *c) /> }.into_any(),
        })}
    }
}

/// The list of calendars, which can be hidden, changed and added.
#[component]
fn CalendarList() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let cal = ctx.cal;
    view! {
        <aside class="cal-side">
            <h3>{t("cal.calendars")}</h3>
            <ul class="plain-list">
                {move || cal.list.get().into_iter().map(|c| {
                    let id = c.id.clone();
                    let id2 = c.id.clone();
                    let name = c.info.name.clone();
                    let style = format!("--c: {}", color(&c.info.color));
                    let c = StoredValue::new(c);
                    view! {
                        <li style=style>
                            <label class="check">
                                <input type="checkbox" prop:checked=move || !cal.hidden.with(|h| h.contains(&id))
                                    on:change=move |_| cal.hidden.update(|h| if !h.remove(&id2) { h.insert(id2.clone()); }) />
                                <span dir="auto">{name}</span>
                            </label>
                            <IconButton name="edit" label=t("cal.edit")
                                on_click=move |_| cal.dialog.set(Some(Dialog::Calendar(Some(Box::new(c.get_value()))))) />
                        </li>
                    }
                }).collect_view()}
            </ul>
            <button type="button" class="link small" on:click=move |_| cal.dialog.set(Some(Dialog::Calendar(None)))>
                <Icon name="plus" />{t("cal.new_calendar")}
            </button>
            <p class="muted small"><Icon name="lock" />{t("cal.privacy")}</p>
        </aside>
    }
}

/// An event as a button.
#[component]
fn Chip(
    shown: Shown,
    #[prop(optional)] time: bool,
    #[prop(optional)] class: &'static str,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let e = &shown.event;
    let style = format!("--c: {}", ctx.cal.color(&shown.calendar));
    let name = title(e);
    let when = fmt_span(shown.start, shown.end, e.start.is_day());
    let label = format!("{name}, {when}");
    let at = (time && !e.start.is_day()).then(|| fmt_time(shown.start));
    let waiting = session()
        .and_then(|s| s.invited_as(e))
        .and_then(|a| e.attendee(&a).map(|a| a.status))
        .is_some_and(|s| s == onyx_calendar::PartStat::NeedsAction);
    let place = e.location.clone();
    view! {
        <button type="button" class=format!("cal-ev {class}") class:whole=e.start.is_day() class:cancelled=e.cancelled class:waiting=waiting
            style=style title=label.clone() aria-label=label
            on:click=move |ev| { ev.stop_propagation(); ctx.cal.dialog.set(Some(Dialog::Event(Box::new(shown.clone())))) }>
            {at.map(|a| view! { <span class="at">{a}</span> })}
            <span class="name" dir="auto">{name}</span>
            {(!class.is_empty() && !place.is_empty()).then(|| view! { <span class="place" dir="auto">{place}</span> })}
        </button>
    }
}

/// Occurrences that touch the day `d`.
fn on_day(all: &[Shown], d: Date, h: &str) -> Vec<Shown> {
    let (from, to) = (day_start(d, h), day_start(add_days(d, 1), h));
    all.iter()
        .filter(|s| s.start < to && (s.end > from || s.start >= from))
        .cloned()
        .collect()
}

#[component]
fn MonthView(days: Memo<Vec<Date>>, shown: Memo<Vec<Shown>>, first: Weekday) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let cal = ctx.cal;
    let h = StoredValue::new(home());
    const MOST: usize = 4;
    let names = (0..7).map(|i| {
        let d = add_days(week_of(today(), first), i);
        view! { <div class="cal-dow">{fmt_date(d, &[("weekday", "short")])}</div> }
    });
    let open_day = move |d: Date| {
        cal.day.set(d);
        cal.view.set(View::Day);
    };
    view! {
        <div class="cal-month">
            <div class="cal-week-head">{names.collect_view()}</div>
            <div class="cal-grid">
                {move || {
                    let month = cal.day.get().month();
                    let all = shown.get();
                    let t0 = today();
                    days.get().into_iter().map(|d| {
                        let evs = on_day(&all, d, &h.get_value());
                        let n = evs.len();
                        let keep = if n > MOST { MOST - 1 } else { n };
                        view! {
                            <div class="cal-cell" class:other=d.month() != month class:today=d == t0
                                on:click=move |_| new_event(ctx, d, None)>
                                <button type="button" class="cal-num" aria-label=fmt_day(d)
                                    on:click=move |ev| { ev.stop_propagation(); open_day(d) }>{d.day()}</button>
                                {evs.into_iter().take(keep).map(|s| view! { <Chip shown=s time=true /> }).collect_view()}
                                {(n > keep).then(|| view! {
                                    <button type="button" class="link small" on:click=move |ev| { ev.stop_propagation(); open_day(d) }>
                                        {tf("cal.more", &[("n", &(n - keep).to_string())])}
                                    </button>
                                })}
                            </div>
                        }
                    }).collect_view()
                }}
            </div>
        </div>
    }
}

#[component]
fn AgendaView(days: Memo<Vec<Date>>, shown: Memo<Vec<Shown>>) -> impl IntoView {
    let h = StoredValue::new(home());
    let ctx = expect_context::<Ctx>();
    view! {
        <div class="cal-agenda">
            {move || {
                let all = shown.get();
                if all.is_empty() {
                    let msg = if ctx.cal.loaded.get() { t("cal.nothing") } else { t("cal.loading") };
                    return view! { <p class="placeholder">{msg}</p> }.into_any();
                }
                let t0 = today();
                days.get().into_iter().filter_map(|d| {
                    let evs = on_day(&all, d, &h.get_value());
                    (!evs.is_empty()).then(|| view! {
                        <section class:today=d == t0>
                            <h3>{fmt_date(d, &[("weekday", "long"), ("day", "numeric"), ("month", "long")])}</h3>
                            {evs.into_iter().map(|s| view! { <Chip shown=s time=true class="wide" /> }).collect_view()}
                        </section>
                    })
                }).collect_view().into_any()
            }}
        </div>
    }
}

/// Days next to each other with a row for each hour; also the day view.
#[component]
fn WeekView(days: Memo<Vec<Date>>, shown: Memo<Vec<Shown>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let cal = ctx.cal;
    let h = StoredValue::new(home());
    let scroll = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if let Some(d) = scroll.get() {
            d.set_scroll_top((HOUR * 8 - 12) as i32);
        }
    });
    // Whole days, and what lasts a day or more, stand above the hours.
    let long = |s: &Shown| s.event.start.is_day() || s.end - s.start >= 86400;
    let columns_style = move || format!("--days: {}", days.with(Vec::len));
    let hour_label = |i: i64| {
        let t: DateTime = Date::constant(2026, 1, 1).at(i as i8, 0, 0, 0);
        fmt_hour(When::Time(t, onyx_calendar::Zone::Floating).unix(&home()))
    };
    view! {
        <div class="cal-week" style=columns_style>
            <div class="cal-days">
                <div></div>
                {move || {
                    let t0 = today();
                    days.get().into_iter().map(|d| view! {
                        <button type="button" class="cal-dayname" class:today=d == t0
                            on:click=move |_| { cal.day.set(d); cal.view.set(View::Day) }>
                            <span>{fmt_date(d, &[("weekday", "short")])}</span><b>{d.day()}</b>
                        </button>
                    }).collect_view()
                }}
            </div>
            <div class="cal-allday">
                <div class="muted small">{t("cal.all_day")}</div>
                {move || {
                    let all = shown.get();
                    days.get().into_iter().map(|d| view! {
                        <div>
                            {on_day(&all, d, &h.get_value()).into_iter().filter(long)
                                .map(|s| view! { <Chip shown=s /> }).collect_view()}
                        </div>
                    }).collect_view()
                }}
            </div>
            <div class="cal-scroll" node_ref=scroll>
                <div class="cal-hours" style=format!("height: {}px", 24 * HOUR)>
                    <div class="cal-times" aria-hidden="true">
                        {(1..24).map(|i| view! { <span style=format!("top: {}px", i * HOUR)>{hour_label(i)}</span> }).collect_view()}
                    </div>
                    {move || {
                        let all = shown.get();
                        let h = h.get_value();
                        let (t0, minute) = {
                            let n = local(now(), &h);
                            (n.date(), i64::from(n.hour()) * 60 + i64::from(n.minute()))
                        };
                        days.get().into_iter().map(|d| {
                            let from = day_start(d, &h);
                            let evs: Vec<Shown> = on_day(&all, d, &h).into_iter().filter(|s| !long(s)).collect();
                            // By the clock, so that days with a time change fit.
                            let clock = |ts: i64| {
                                let l = local(ts, &h);
                                match l.date() {
                                    x if x < d => 0,
                                    x if x > d => 1440,
                                    _ => i64::from(l.hour()) * 60 + i64::from(l.minute()),
                                }
                            };
                            let spans: Vec<(i64, i64)> = evs.iter().map(|s| {
                                let a = clock(s.start.max(from)).min(1440 - 25);
                                (a, clock(s.end).max(a + 25))
                            }).collect();
                            let cols = columns(&spans);
                            view! {
                                <div class="cal-col" on:click=move |ev| {
                                    let y = i64::from(ev.offset_y());
                                    new_event(ctx, d, Some((y * 60 / HOUR / 30 * 30).clamp(0, 1410)));
                                }>
                                    {(d == t0).then(|| view! { <div class="cal-now" style=format!("top: {}px", minute * HOUR / 60)></div> })}
                                    {evs.into_iter().zip(spans).zip(cols).map(|((s, (a, b)), (col, n))| {
                                        let style = format!(
                                            "top: {}px; height: {}px; inset-inline-start: {:.2}%; width: {:.2}%",
                                            a * HOUR / 60, (b - a) * HOUR / 60 - 2,
                                            col as f64 * 100.0 / n as f64, 100.0 / n as f64,
                                        );
                                        view! { <div class="cal-box" style=style><Chip shown=s time=true class="tall" /></div> }
                                    }).collect_view()}
                                </div>
                            }
                        }).collect_view()
                    }}
                </div>
            </div>
        </div>
    }
}

/// Show reminders while the app is open: with the title, which the server's
/// notifications cannot have.
pub fn watch_reminders(ctx: Ctx) {
    thread_local!(static WATCH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
    let me = WATCH.get() + 1;
    WATCH.set(me);
    spawn_local(async move {
        let mut since = now();
        let mut series: Vec<Series> = Vec::new();
        let mut loaded = (0, i64::MIN);
        loop {
            util::sleep(15_000).await;
            let Some(s) = session().filter(|_| WATCH.get() == me) else {
                return;
            };
            let t0 = now();
            // Again after changes, and now and then.
            let stamp = ctx.cal.rev.get_untracked() + ctx.tick.get_untracked();
            if loaded.0 != stamp || t0 - loaded.1 > 6 * 3600 {
                loaded = (stamp, t0);
                let Ok(c) = s.calendars().await else { continue };
                series.clear();
                // Use the calendars whose events were opened already.
                let known = ctx.cal.list.get_untracked();
                for c in c.list {
                    let c = known.iter().find(|k| **k == c).unwrap_or(&c);
                    if let Ok(e) = s.events(c, t0 - 3600, t0 + 8 * 86400).await {
                        series.extend(group(&c.id, e.list));
                    }
                }
            }
            for o in occurrences(&series, t0 - 3600, t0 + 8 * 86400, &home()) {
                let due = |m: &u32| {
                    let at = o.start - i64::from(*m) * 60;
                    since < at && at <= t0
                };
                if o.event.reminders.iter().any(due) && !o.event.cancelled {
                    ctx.info(format!(
                        "{} – {}",
                        title(&o.event),
                        fmt_span(o.start, o.end, o.event.start.is_day())
                    ));
                }
            }
            since = t0;
        }
    });
}
