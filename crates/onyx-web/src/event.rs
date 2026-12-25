//! Dialogs of the calendar: an event, its editor, and a calendar.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_calendar::civil::{Date, Time, Weekday};
use onyx_calendar::edit::{self, Scope};
use onyx_calendar::event::{Attendee, to_ics};
use onyx_calendar::time::{add_days, days_between, local, zone_names};
use onyx_calendar::view::{Kind, Repeat, nth, week_of};
use onyx_calendar::{Event, PartStat, Person, When, Zone};
use onyx_client::calendar::{Calendar, CalendarInfo};

use crate::calendar::{
    COLORS, Dialog, Shown, color, first_weekday, fmt_date, fmt_day, fmt_span, home, store, title,
    today,
};
use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::pure::{format_addr, parse_addrs};
use crate::state::{Ctx, session};
use crate::util;

/// The frame around a dialog: title, close button, Escape.
#[component]
fn Frame(
    #[prop(into)] heading: String,
    #[prop(into)] color: String,
    children: Children,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let close = move || ctx.cal.dialog.set(None);
    let label = heading.clone();
    let dialog = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if let Some(d) = dialog.get() {
            let _ = d.focus();
        }
    });
    view! {
        <div class="modal-backdrop center">
            <div class="dialog cal-dialog" role="dialog" aria-modal="true" tabindex="-1" node_ref=dialog
                aria-label=label style=format!("--c: {color}")
                on:keydown=move |ev| if ev.key() == "Escape" { close() }>
                <header>
                    <h2 dir="auto">{heading}</h2>
                    <IconButton name="close" label=t("compose.close") on_click=move |_| close() />
                </header>
                {children()}
            </div>
        </div>
    }
}

pub fn status_name(s: PartStat) -> &'static str {
    match s {
        PartStat::Accepted => t("cal.accepted"),
        PartStat::Tentative => t("cal.maybe"),
        PartStat::Declined => t("cal.declined"),
        _ => t("cal.no_answer"),
    }
}

fn status_class(s: PartStat) -> &'static str {
    match s {
        PartStat::Accepted => "badge ok",
        PartStat::Declined => "badge bad",
        PartStat::Tentative => "badge warn",
        _ => "badge",
    }
}

/// "Every 2 weeks on Mon, Fri, until 5 Jan".
pub fn repeat_text(e: &Event) -> Option<String> {
    let start = e.start.datetime().date();
    let rule = e.rule.as_ref()?;
    let r = Repeat::read(Some(rule), start, &home());
    let day = |d: Weekday| {
        fmt_date(
            add_days(
                week_of(today(), Weekday::Monday),
                i64::from(d.to_monday_zero_offset()),
            ),
            &[("weekday", "long")],
        )
    };
    let mut s = kind_name(r.kind, start).to_string();
    if r.kind == Kind::Weekly {
        let days: Vec<String> = r.days.iter().map(|d| day(*d)).collect();
        s = format!("{s}: {}", days.join(", "));
    }
    if r.interval > 1 {
        s = format!(
            "{s} ({})",
            tf("cal.each_nth", &[("n", &r.interval.to_string())])
        );
    }
    if let Some(d) = r.until {
        s = format!("{s}, {}", tf("cal.until_date", &[("date", &fmt_day(d))]));
    }
    if let Some(n) = r.count {
        s = format!("{s}, {}", tf("cal.n_times", &[("n", &n.to_string())]));
    }
    Some(s)
}

fn kind_name(k: Kind, start: Date) -> String {
    let day = fmt_date(start, &[("weekday", "long")]);
    match k {
        Kind::Never => t("cal.r_never").into(),
        Kind::Daily => t("cal.r_daily").into(),
        Kind::Weekdays => t("cal.r_weekdays").into(),
        Kind::Weekly => t("cal.r_weekly").into(),
        Kind::Monthly => tf("cal.r_monthly", &[("n", &start.day().to_string())]),
        Kind::MonthlyNth if nth(start) == -1 => tf("cal.r_monthly_last", &[("day", &day)]),
        Kind::MonthlyNth => tf(
            "cal.r_monthly_nth",
            &[("day", &day), ("n", &nth(start).to_string())],
        ),
        Kind::Yearly => tf(
            "cal.r_yearly",
            &[(
                "date",
                &fmt_date(start, &[("day", "numeric"), ("month", "long")]),
            )],
        ),
        Kind::Custom => t("cal.r_custom").into(),
    }
}

fn reminder_name(m: u32) -> String {
    let (key, n) = match m {
        0 => return t("cal.at_start").into(),
        m if m % 10080 == 0 => ("cal.weeks_before", m / 10080),
        m if m % 1440 == 0 => ("cal.days_before", m / 1440),
        m if m % 60 == 0 => ("cal.hours_before", m / 60),
        m => ("cal.minutes_before", m),
    };
    tf(key, &[("n", &n.to_string())])
}

/// Which occurrences to change; only shown for a series.
#[component]
fn ScopeChoice(scope: RwSignal<Scope>) -> impl IntoView {
    let one = move |s: Scope, name: &'static str| {
        view! {
            <label class="check">
                <input type="radio" name="scope" prop:checked=move || scope.get() == s on:change=move |_| scope.set(s) />
                <span>{name}</span>
            </label>
        }
    };
    view! {
        <fieldset class="cal-scope">
            <legend>{t("cal.apply_to")}</legend>
            {one(Scope::This, t("cal.only_this"))}
            {one(Scope::Following, t("cal.following"))}
            {one(Scope::All, t("cal.all_events"))}
        </fieldset>
    }
}

#[component]
pub fn EventDialog(shown: Shown) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let e = shown.event.clone();
    let c = ctx.cal.find(&shown.calendar);
    let look = c
        .as_ref()
        .map_or(COLORS[0].into(), |c| color(&c.info.color));
    let cal_name = c.as_ref().map(|c| c.info.name.clone()).unwrap_or_default();
    let recurring = shown.id.is_some();
    // A changed occurrence stands for itself.
    let changed = e.recurrence_id.is_some();
    let me = session().and_then(|s| s.invited_as(&e));
    let organizer = e.organizer.clone();
    let organized = session().is_some_and(|s| s.organizes(&e));
    let invited = me.is_some() && !organized;
    let answer = me.as_ref().and_then(|m| e.attendee(m)).map(|a| a.status);
    let has_guests = organized && !e.attendees.is_empty();
    let deleting = RwSignal::new(false);
    let scope = RwSignal::new(Scope::This);
    let notify = RwSignal::new(true);
    let busy = RwSignal::new(false);
    let shown = StoredValue::new(shown);

    let edit = move |_| {
        ctx.cal
            .dialog
            .set(Some(Dialog::Edit(Box::new(shown.get_value()), false)))
    };
    let export = move |_| {
        let s = shown.get_value();
        util::download("event.ics", "text/calendar", to_ics(&[s.event]).as_bytes());
    };
    let delete = move |_| {
        let s = shown.get_value();
        let (Some(c), Some(sess)) = (ctx.cal.find(&s.calendar), session()) else {
            return;
        };
        busy.set(true);
        spawn_local(async move {
            let old = match sess.events_by_uid(&c, &s.event.uid).await {
                Ok(v) => v,
                Err(e) => {
                    busy.set(false);
                    return ctx.api_error(e);
                }
            };
            let sc = if recurring {
                scope.get_untracked()
            } else {
                Scope::All
            };
            let ch = edit::remove(&old, s.id.as_ref(), sc, &home());
            if store(ctx, &c, &old, ch, notify.get_untracked()).await {
                ctx.cal.dialog.set(None);
            }
            busy.set(false);
        });
    };
    let respond = move |status: PartStat| {
        let s = shown.get_value();
        busy.set(true);
        spawn_local(async move {
            if crate::invite::answer_stored(ctx, &s, status).await {
                ctx.cal.dialog.set(None);
            }
            busy.set(false);
        });
    };

    let s = shown.get_value();
    view! {
        <Frame heading=title(&e) color=look>
            <div class="dialog-body">
                {e.cancelled.then(|| view! { <p class="notice">{t("cal.cancelled")}</p> })}
                <p class="cal-line"><Icon name="clock" /><span>{fmt_span(s.start, s.end, e.start.is_day())}</span></p>
                {repeat_text(&e).map(|r| view! { <p class="cal-line"><Icon name="refresh" /><span>{r}</span></p> })}
                {(changed).then(|| view! { <p class="muted small">{t("cal.changed_one")}</p> })}
                {(!e.location.is_empty()).then(|| view! { <p class="cal-line"><Icon name="pin" /><span dir="auto">{crate::reader::linkify(&e.location)}</span></p> })}
                {(!e.reminders.is_empty()).then(|| {
                    let r: Vec<String> = e.reminders.iter().map(|m| reminder_name(*m)).collect();
                    view! { <p class="cal-line"><Icon name="bell" /><span>{r.join(", ")}</span></p> }
                })}
                <p class="cal-line"><Icon name="calendar" /><span dir="auto">{cal_name}</span></p>
                {(!e.description.is_empty()).then(|| view! { <pre class="text-body cal-text" dir="auto">{crate::reader::linkify(&e.description)}</pre> })}
                {organizer.map(|o| view! {
                    <p class="cal-line"><Icon name="contacts" /><span dir="auto">{tf("cal.organized_by", &[("name", &format_addr(&o.name, &o.email))])}</span></p>
                })}
                {(!e.attendees.is_empty()).then(|| view! {
                    <ul class="plain-list cal-guests">
                        {e.attendees.iter().map(|a| view! {
                            <li><span dir="auto">{format_addr(&a.who.name, &a.who.email)}</span><span class=status_class(a.status)>{status_name(a.status)}</span></li>
                        }).collect_view()}
                    </ul>
                })}
                {(invited && !e.cancelled).then(|| view! { <AnswerButtons current=answer busy on_answer=respond /> })}
                <Show when=move || deleting.get()>
                    <div class="cal-confirm">
                        {recurring.then(|| view! { <ScopeChoice scope /> })}
                        {has_guests.then(|| view! {
                            <label class="check"><input type="checkbox" bind:checked=notify /><span>{t("cal.tell_guests_cancel")}</span></label>
                        })}
                        <div class="hrow">
                            <button type="button" class="danger" disabled=busy on:click=delete>{t("cal.delete")}</button>
                            <button type="button" class="link" on:click=move |_| deleting.set(false)>{t("contacts.cancel")}</button>
                        </div>
                    </div>
                </Show>
                <Show when=move || !deleting.get()>
                    <div class="hrow wrap">
                        {(!invited).then(|| view! { <button type="button" class="primary" on:click=edit><Icon name="edit" />{t("cal.edit")}</button> })}
                        <button type="button" on:click=move |_| deleting.set(true)><Icon name="trash" />{t("cal.delete")}</button>
                        <button type="button" on:click=export><Icon name="download" />{t("cal.export")}</button>
                    </div>
                </Show>
            </div>
        </Frame>
    }
}

/// Yes, maybe, no.
#[component]
pub fn AnswerButtons(
    current: Option<PartStat>,
    busy: RwSignal<bool>,
    on_answer: impl Fn(PartStat) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let one = move |s: PartStat, name: &'static str| {
        let on = current == Some(s);
        view! {
            <button type="button" class:primary=on aria-pressed=on.to_string() disabled=busy on:click=move |_| on_answer(s)>{name}</button>
        }
    };
    view! {
        <div class="hrow wrap" role="group" aria-label=t("cal.answer")>
            {one(PartStat::Accepted, t("cal.accept"))}
            {one(PartStat::Tentative, t("cal.maybe"))}
            {one(PartStat::Declined, t("cal.decline"))}
        </div>
    }
}

fn hhmm(t: Time) -> String {
    format!("{:02}:{:02}", t.hour(), t.minute())
}

fn parse_time(s: &str) -> Option<Time> {
    let (h, m) = s.split_once(':')?;
    Time::new(h.parse().ok()?, m.get(..2)?.parse().ok()?, 0, 0).ok()
}

const REMINDERS: [u32; 9] = [0, 5, 10, 30, 60, 120, 1440, 2880, 10080];

#[component]
pub fn EventEditor(shown: Shown, new: bool) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let h = home();
    let e = shown.event.clone();
    let recurring = shown.id.is_some();
    let changed = e.recurrence_id.is_some();
    // Times of the occurrence that was opened, in the zone of the event.
    let zone = match &e.start {
        When::Time(_, z) => match z {
            Zone::Named(n) => n.clone(),
            Zone::Utc => "UTC".into(),
            Zone::Floating => h.clone(),
        },
        When::Day(_) => h.clone(),
    };
    let whole = e.start.is_day();
    let from = local(shown.start, if whole { &h } else { &zone });
    let to = local(shown.end, if whole { &h } else { &zone });
    let last = if whole {
        add_days(to.date(), -1).max(from.date())
    } else {
        to.date()
    };
    let first_day = from.date();

    let name = RwSignal::new(e.title.clone());
    let all_day = RwSignal::new(whole);
    let d1 = RwSignal::new(from.date().to_string());
    let d2 = RwSignal::new(last.to_string());
    let t1 = RwSignal::new(if whole {
        "09:00".into()
    } else {
        hhmm(from.time())
    });
    let t2 = RwSignal::new(if whole {
        "10:00".into()
    } else {
        hhmm(to.time())
    });
    let tz = RwSignal::new(zone);
    let place = RwSignal::new(e.location.clone());
    let text = RwSignal::new(e.description.clone());
    let guests = RwSignal::new(
        e.attendees
            .iter()
            .map(|a| format_addr(&a.who.name, &a.who.email))
            .collect::<Vec<_>>()
            .join(", "),
    );
    let had_guests = !e.attendees.is_empty();
    let notify = RwSignal::new(true);
    let busy_time = RwSignal::new(!e.free);
    let reminders = RwSignal::new(e.reminders.clone());
    let calendar = RwSignal::new(shown.calendar.clone());
    let repeat = RwSignal::new(Repeat::read(e.rule.as_ref(), first_day, &h));
    // A changed occurrence, and a single event, are changed by themselves.
    let scope = RwSignal::new(if recurring && !changed {
        Scope::This
    } else {
        Scope::All
    });
    let old_rule = StoredValue::new(e.rule.clone());
    let saving = RwSignal::new(false);
    let look = move || {
        ctx.cal
            .find(&calendar.get())
            .map_or(COLORS[0].into(), |c| color(&c.info.color))
    };
    let start_day = move || d1.get().parse::<Date>().unwrap_or(first_day);

    // Move the end along with the start, and the weekday of the rule.
    let set_start = move |v: String| {
        let (Ok(a), Ok(n)) = (d1.get_untracked().parse::<Date>(), v.parse::<Date>()) else {
            return;
        };
        if let Ok(b) = d2.get_untracked().parse::<Date>() {
            d2.set(add_days(b, days_between(a, n)).to_string());
        }
        repeat.update(|r| {
            if r.days == [a.weekday()] {
                r.days = vec![n.weekday()];
            }
        });
        d1.set(v);
    };
    let set_time = move |v: String| {
        if let (Some(a), Some(n), Some(b)) = (
            parse_time(&t1.get_untracked()),
            parse_time(&v),
            parse_time(&t2.get_untracked()),
        ) && d1.get_untracked() == d2.get_untracked()
        {
            let min = |t: Time| i32::from(t.hour()) * 60 + i32::from(t.minute());
            let end = (min(b) + min(n) - min(a)).clamp(0, 1439);
            t2.set(format!("{:02}:{:02}", end / 60, end % 60));
        }
        t1.set(v);
    };

    let shown = StoredValue::new(shown);
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(sess) = session() else { return };
        let s = shown.get_value();
        let h = home();
        let mut e = s.event.clone();
        let (Ok(a), Ok(b)) = (
            d1.get_untracked().parse::<Date>(),
            d2.get_untracked().parse::<Date>(),
        ) else {
            return ctx.error(t("cal.bad_time"));
        };
        if all_day.get_untracked() {
            e.start = When::Day(a);
            e.end = Some(When::Day(add_days(b, 1)));
        } else {
            let z = Zone::Named(tz.get_untracked());
            let (Some(x), Some(y)) = (
                parse_time(&t1.get_untracked()),
                parse_time(&t2.get_untracked()),
            ) else {
                return ctx.error(t("cal.bad_time"));
            };
            e.start = When::Time(a.to_datetime(x), z.clone());
            e.end = Some(When::Time(b.to_datetime(y), z));
        }
        if e.end.as_ref().is_none_or(|b| b.unix(&h) < e.start.unix(&h)) {
            return ctx.error(t("cal.end_before_start"));
        }
        e.title = name.get_untracked().trim().into();
        e.location = place.get_untracked().trim().into();
        e.description = text.get_untracked();
        e.free = !busy_time.get_untracked();
        e.reminders = reminders.get_untracked();
        e.home = h.clone();
        // Guests: those already there keep their answer.
        let typed = guests.get_untracked();
        let mut list: Vec<Attendee> = Vec::new();
        for g in parse_addrs(&typed) {
            if !g.contains('@') || g.contains(char::is_whitespace) {
                return ctx.error(tf("contacts.bad_email", &[("email", &g)]));
            }
            if list.iter().any(|a| a.who.email.eq_ignore_ascii_case(&g)) {
                continue;
            }
            let known = e.attendee(&g).cloned();
            list.push(known.unwrap_or_else(|| {
                let n = crate::contacts::find_by_email(ctx, &g).map(|c| c.contact.name);
                Attendee::new(&g.to_lowercase(), &n.unwrap_or_default())
            }));
        }
        e.attendees = list;
        if e.attendees.is_empty() {
            if s.event.organizer.is_none() || sess.organizes(&e) {
                e.organizer = None;
            }
        } else if e.organizer.is_none() {
            e.organizer = Some(Person {
                email: sess.account.addresses.first().cloned().unwrap_or_default(),
                name: sess.account.display_name.clone().unwrap_or_default(),
            });
        }
        let sc = scope.get_untracked();
        if sc != Scope::This && !changed {
            let r = repeat.get_untracked();
            // For the whole series the rule follows from its first day,
            // which moves as far as this one.
            let first = match (&s.id, sc) {
                (Some(_), Scope::All) => {
                    add_days(s.event.start.datetime().date(), days_between(first_day, a))
                }
                _ => a,
            };
            let old = old_rule.get_value();
            e.rule = r.rule(first, e.start.is_day(), &h, old.as_ref());
            // An unchanged choice leaves the rule as it was written.
            if old.is_some()
                && r == Repeat::read(old.as_ref(), first_day, &h)
                && a == first_day
                && e.start.is_day() == s.event.start.is_day()
            {
                e.rule = old;
            }
        }
        let (Some(from), Some(to)) = (
            ctx.cal.find(&s.calendar),
            ctx.cal.find(&calendar.get_untracked()),
        ) else {
            return;
        };
        saving.set(true);
        spawn_local(async move {
            let ok = async {
                let old = match new {
                    true => Vec::new(),
                    false => match sess.events_by_uid(&from, &e.uid).await {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.api_error(e);
                            return false;
                        }
                    },
                };
                if sc == Scope::Following && !changed {
                    e.uid = onyx_client::calendar::new_uid();
                }
                let id = s.id.as_ref().filter(|_| !new);
                let sc = if changed { Scope::This } else { sc };
                let mut ch = edit::save(&old, id, sc, e, &h);
                // An event of its own gets a number of its own again.
                if from.id != to.id && !new {
                    let gone = edit::Changes {
                        save: Vec::new(),
                        delete: old.clone(),
                    };
                    for o in old.iter().filter(|o| o.recurrence_id.is_some()) {
                        let same = |x: &Event| x.id() == o.id();
                        if !ch.save.iter().any(same) && !ch.delete.iter().any(same) {
                            ch.save.push(o.clone());
                        }
                    }
                    ch.delete.clear();
                    return store(ctx, &to, &old, ch, notify.get_untracked()).await
                        && store(ctx, &from, &old, gone, false).await;
                }
                store(ctx, &to, &old, ch, notify.get_untracked()).await
            }
            .await;
            saving.set(false);
            if ok {
                ctx.cal.dialog.set(None);
            }
        });
    };

    let zones = StoredValue::new({
        let mut z = zone_names();
        for x in ["UTC".to_string(), tz.get_untracked()] {
            if !z.contains(&x) {
                z.insert(0, x);
            }
        }
        z
    });
    let show_zone = RwSignal::new(tz.get_untracked() != h);
    let heading = if new {
        t("cal.new_event")
    } else {
        t("cal.edit")
    };
    let many = ctx.cal.list.with_untracked(|l| l.len() > 1);
    let has_guests = move || !guests.with(|g| g.trim().is_empty());
    let addresses = crate::contacts::address_list(ctx);
    let suggest = RwSignal::new(String::new());
    let add_guest = move |v: String| {
        if v.contains('@') {
            guests.update(|g| {
                let sep = if g.trim().is_empty() || g.trim_end().ends_with(',') {
                    ""
                } else {
                    ", "
                };
                *g = format!("{}{sep}{v}", g.trim_end());
            });
            suggest.set(String::new());
        }
    };

    view! {
        <Frame heading=heading color=look()>
            <form class="dialog-body cal-form" on:submit=save>
                <input type="text" class="cal-title" dir="auto" placeholder=t("cal.event_title") aria-label=t("cal.event_title") bind:value=name autofocus />
                <label class="check"><input type="checkbox" bind:checked=all_day /><span>{t("cal.all_day")}</span></label>
                <div class="cal-times-form">
                    <label>{t("cal.start")}<span class="hrow">
                        <input type="date" required prop:value=move || d1.get() on:change=move |ev| set_start(util::input_value(&ev)) />
                        <Show when=move || !all_day.get()><input type="time" required aria-label=t("cal.start") prop:value=move || t1.get() on:change=move |ev| set_time(util::input_value(&ev)) /></Show>
                    </span></label>
                    <label>{t("cal.end")}<span class="hrow">
                        <input type="date" required bind:value=d2 />
                        <Show when=move || !all_day.get()><input type="time" required aria-label=t("cal.end") bind:value=t2 /></Show>
                    </span></label>
                </div>
                <Show when=move || !all_day.get()>
                    <Show when=move || show_zone.get() fallback=move || view! {
                        <button type="button" class="link small" on:click=move |_| show_zone.set(true)>{tf("cal.zone_is", &[("zone", &tz.get())])}</button>
                    }>
                        <label>{t("cal.zone")}
                            <select on:change=move |ev| tz.set(util::input_value(&ev))>
                                {zones.get_value().into_iter().map(|z| {
                                    let on = tz.get_untracked() == z;
                                    view! { <option value=z.clone() selected=on>{z.replace('_', " ")}</option> }
                                }).collect_view()}
                            </select>
                        </label>
                    </Show>
                </Show>
                {(recurring && !changed).then(|| view! { <ScopeChoice scope /> })}
                {(!changed).then(|| view! {
                    <Show when=move || scope.get() != Scope::This>
                        <RepeatForm repeat start=Signal::derive(start_day) custom=old_rule.get_value().is_some() />
                    </Show>
                })}
                <label>{t("cal.place")}<input type="text" dir="auto" bind:value=place /></label>
                <label>{t("cal.guests")}
                    <textarea rows="2" dir="auto" placeholder=t("cal.guests_hint") bind:value=guests></textarea>
                </label>
                {(!addresses.is_empty()).then(|| view! {
                    <input type="text" list="cal-people" placeholder=t("cal.add_contact") aria-label=t("cal.add_contact")
                        prop:value=move || suggest.get() on:change=move |ev| add_guest(util::input_value(&ev)) />
                    <datalist id="cal-people">
                        {addresses.into_iter().map(|(n, a)| view! { <option value=format_addr(&n, &a)></option> }).collect_view()}
                    </datalist>
                })}
                <Show when=move || has_guests() || had_guests>
                    <label class="check"><input type="checkbox" bind:checked=notify /><span>{t("cal.tell_guests")}</span></label>
                </Show>
                <label>{t("cal.description")}<textarea rows="3" dir="auto" bind:value=text></textarea></label>
                <div class="cal-reminders">
                    <span class="label">{t("cal.reminders")}</span>
                    {move || reminders.get().into_iter().map(|m| view! {
                        <span class="chip">{reminder_name(m)}
                            <button type="button" class="link" aria-label=t("cal.remove_reminder") on:click=move |_| reminders.update(|r| r.retain(|x| *x != m))>"×"</button>
                        </span>
                    }).collect_view()}
                    <select aria-label=t("cal.add_reminder") prop:value="" on:change=move |ev| {
                        if let Ok(m) = util::input_value(&ev).parse::<u32>() {
                            reminders.update(|r| if !r.contains(&m) && r.len() < 5 { r.push(m); r.sort_unstable(); });
                        }
                    }>
                        <option value="">{t("cal.add_reminder")}</option>
                        {REMINDERS.map(|m| view! { <option value=m.to_string()>{reminder_name(m)}</option> }).collect_view()}
                    </select>
                </div>
                {(many && !recurring).then(|| view! {
                    <label>{t("cal.calendar")}
                        <select on:change=move |ev| calendar.set(util::input_value(&ev))>
                            {ctx.cal.list.get_untracked().into_iter().map(|c| {
                                let on = calendar.get_untracked() == c.id;
                                view! { <option value=c.id.clone() selected=on>{c.info.name.clone()}</option> }
                            }).collect_view()}
                        </select>
                    </label>
                })}
                <label class="check"><input type="checkbox" bind:checked=busy_time /><span>{t("cal.busy")}</span></label>
                <p class="muted small"><Icon name="lock" />{t("cal.editor_privacy")}</p>
                <div class="hrow">
                    <button type="submit" class="primary" disabled=saving>{t("contacts.save")}</button>
                    <button type="button" class="link" on:click=move |_| ctx.cal.dialog.set(None)>{t("contacts.cancel")}</button>
                </div>
            </form>
        </Frame>
    }
}

/// How an event repeats, and until when.
#[component]
fn RepeatForm(repeat: RwSignal<Repeat>, start: Signal<Date>, custom: bool) -> impl IntoView {
    let kind = Memo::new(move |_| repeat.with(|r| r.kind));
    let days = move || {
        let first = week_of(today(), first_weekday());
        (0..7)
            .map(|i| {
                let d = add_days(first, i);
                let w = d.weekday();
                let on = move || repeat.with(|r| r.days.contains(&w));
                view! {
                    <button type="button" class="cal-wd" class:active=on aria-pressed=move || on().to_string()
                        on:click=move |_| repeat.update(|r| {
                            if !r.days.contains(&w) { r.days.push(w) } else if r.days.len() > 1 { r.days.retain(|x| *x != w) }
                        })>{fmt_date(d, &[("weekday", "short")])}</button>
                }
            })
            .collect_view()
    };
    let end = move || {
        repeat.with(|r| match (r.until, r.count) {
            (Some(_), _) => "until",
            (_, Some(_)) => "count",
            _ => "never",
        })
    };
    view! {
        <label>{t("cal.repeat")}
            <select on:change=move |ev| {
                let v = util::input_value(&ev);
                if let Some((k, _)) = Kind::ALL.iter().find(|(_, n)| *n == v) {
                    repeat.update(|r| r.kind = *k);
                }
            }>
                {move || Kind::ALL.iter().filter(|(k, _)| *k != Kind::Custom || custom).map(|(k, n)| {
                    view! { <option value=*n selected=kind.get() == *k>{kind_name(*k, start.get())}</option> }
                }).collect_view()}
            </select>
        </label>
        <Show when=move || !matches!(kind.get(), Kind::Never | Kind::Custom)>
            <Show when=move || kind.get() == Kind::Weekly><div class="hrow wrap" role="group" aria-label=t("cal.on_days")>{days()}</div></Show>
            <div class="cal-times-form">
                <Show when=move || kind.get() != Kind::Weekdays>
                    <label>{t("cal.interval")}
                        <input type="number" min="1" max="999" prop:value=move || repeat.with(|r| r.interval.to_string())
                            on:change=move |ev| { if let Ok(n) = util::input_value(&ev).parse::<u32>() { repeat.update(|r| r.interval = n.clamp(1, 999)) } } />
                    </label>
                </Show>
                <label>{t("cal.ends")}
                    <select on:change=move |ev| {
                        let v = util::input_value(&ev);
                        repeat.update(|r| {
                            r.until = (v == "until").then(|| add_days(start.get_untracked(), 90));
                            r.count = (v == "count").then_some(10);
                        });
                    }>
                        <option value="never" selected=move || end() == "never">{t("cal.ends_never")}</option>
                        <option value="until" selected=move || end() == "until">{t("cal.ends_on")}</option>
                        <option value="count" selected=move || end() == "count">{t("cal.ends_after")}</option>
                    </select>
                </label>
                <Show when=move || end() == "until">
                    <label>{t("cal.last_day")}
                        <input type="date" required prop:value=move || repeat.with(|r| r.until.map(|d| d.to_string()).unwrap_or_default())
                            on:change=move |ev| { if let Ok(d) = util::input_value(&ev).parse::<Date>() { repeat.update(|r| r.until = Some(d)) } } />
                    </label>
                </Show>
                <Show when=move || end() == "count">
                    <label>{t("cal.times")}
                        <input type="number" min="1" max="5000" prop:value=move || repeat.with(|r| r.count.unwrap_or(1).to_string())
                            on:change=move |ev| { if let Ok(n) = util::input_value(&ev).parse::<u32>() { repeat.update(|r| r.count = Some(n.clamp(1, 5000))) } } />
                    </label>
                </Show>
            </div>
        </Show>
    }
}

/// Make a calendar, or change, export, fill or delete one.
#[component]
pub fn CalendarDialog(calendar: Option<Calendar>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let info = calendar.as_ref().map(|c| c.info.clone());
    let info = info.unwrap_or_else(|| CalendarInfo {
        name: String::new(),
        color: COLORS[ctx.cal.list.with_untracked(Vec::len) % COLORS.len()].into(),
    });
    let is_new = calendar.is_none();
    let name = RwSignal::new(info.name.clone());
    let look = RwSignal::new(color(&info.color));
    let busy = RwSignal::new(false);
    let c = StoredValue::new(calendar);
    let done = move || {
        ctx.cal.rev.update(|r| *r += 1);
        ctx.cal.dialog.set(None);
    };
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(s) = session() else { return };
        let info = CalendarInfo {
            name: name.get_untracked().trim().into(),
            color: look.get_untracked(),
        };
        if info.name.is_empty() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let r = match c.get_value() {
                Some(c) => s.update_calendar(&c, &info).await,
                None => s.create_calendar(&info).await,
            };
            busy.set(false);
            match r {
                Ok(_) => done(),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let delete = move |_| {
        let (Some(c), Some(s)) = (c.get_value(), session()) else {
            return;
        };
        if !util::confirm(&tf("cal.delete_confirm", &[("name", &c.info.name)])) {
            return;
        }
        spawn_local(async move {
            match s.delete_calendar(&c.id).await {
                Ok(()) => done(),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let export = move |_| {
        let (Some(c), Some(s)) = (c.get_value(), session()) else {
            return;
        };
        busy.set(true);
        spawn_local(async move {
            match s.all_events(&c).await {
                Ok(e) => {
                    util::download("calendar.ics", "text/calendar", to_ics(&e.list).as_bytes())
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };
    let file = NodeRef::<leptos::html::Input>::new();
    let import = move |_| {
        let (Some(input), Some(c), Some(s)) = (file.get(), c.get_value(), session()) else {
            return;
        };
        busy.set(true);
        spawn_local(async move {
            let (mut n, mut bad) = (0, 0);
            for (_, _, data) in util::read_files(&input).await {
                let r = Event::from_ics(&String::from_utf8_lossy(&data));
                let Ok((events, skipped)) = r else {
                    bad += 1;
                    continue;
                };
                bad += skipped;
                match s.import_events(&c, events).await {
                    Ok(k) => n += k,
                    Err(e) => {
                        ctx.api_error(e);
                        break;
                    }
                }
            }
            input.set_value("");
            busy.set(false);
            let msg = [("n", &*n.to_string()), ("bad", &*bad.to_string())];
            ctx.info(if bad > 0 {
                tf("cal.imported_bad", &msg)
            } else {
                tf("cal.imported", &msg)
            });
            ctx.cal.rev.update(|r| *r += 1);
        });
    };
    let heading = if is_new {
        t("cal.new_calendar")
    } else {
        t("cal.edit")
    };
    view! {
        <Frame heading=heading color=look.get_untracked()>
            <form class="dialog-body cal-form" on:submit=save>
                <label>{t("cal.name")}<input type="text" dir="auto" required maxlength="100" bind:value=name /></label>
                <div class="cal-colors" role="radiogroup" aria-label=t("cal.color")>
                    {COLORS.iter().enumerate().map(|(i, k)| view! {
                        <button type="button" role="radio" style=format!("--c: {k}") class:active=move || look.get() == *k
                            aria-label=format!("{} {}", t("cal.color"), i + 1) aria-checked=move || (look.get() == *k).to_string()
                            on:click=move |_| look.set((*k).into())></button>
                    }).collect_view()}
                </div>
                {(!is_new).then(|| view! {
                    <div class="hrow wrap">
                        <label class="button"><Icon name="upload" />{t("cal.import")}
                            <input type="file" accept=".ics,text/calendar" multiple hidden node_ref=file on:change=import disabled=busy />
                        </label>
                        <button type="button" disabled=busy on:click=export><Icon name="download" />{t("cal.export")}</button>
                        <button type="button" class="danger" disabled=busy on:click=delete><Icon name="trash" />{t("cal.delete")}</button>
                    </div>
                    <p class="muted small">{t("cal.export_warning")}</p>
                })}
                <div class="hrow">
                    <button type="submit" class="primary" disabled=busy>{t("contacts.save")}</button>
                    <button type="button" class="link" on:click=move |_| ctx.cal.dialog.set(None)>{t("contacts.cancel")}</button>
                </div>
            </form>
        </Frame>
    }
}
