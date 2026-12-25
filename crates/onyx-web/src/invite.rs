//! Invitations in mail: a card above the message to answer them, and
//! answers and cancellations applied to the calendar.

use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_calendar::itip::{self, Message, Method};
use onyx_calendar::{Event, PartStat};
use onyx_client::calendar::invitation;
use onyx_proto::MessageMeta;

use crate::calendar::{self, Shown, describe_time, home, load_calendars, now, title};
use crate::event::{AnswerButtons, repeat_text, status_name};
use crate::i18n::{t, tf};
use crate::icons::Icon;
use crate::message::Parsed;
use crate::pure::format_addr;
use crate::state::{Ctx, session};

/// Mail the user's answer to the organizer.
async fn send_answer(ctx: Ctx, events: &[Event], status: PartStat) {
    let Some(s) = session() else { return };
    let e = &events[0];
    let (Some(me), Some(o)) = (s.invited_as(e), e.organizer.clone()) else {
        return;
    };
    if s.organizes(e) {
        return;
    }
    let name = s
        .account
        .display_name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| me.clone());
    let what = title(e);
    let subject = format!("{}: {what}", status_name(status));
    let key = match status {
        PartStat::Accepted => "cal.mail_yes",
        PartStat::Tentative => "cal.mail_maybe",
        _ => "cal.mail_no",
    };
    let text = format!(
        "{}\n\n{what}\n{}\n",
        tf(key, &[("name", &name)]),
        describe_time(e)
    );
    let m = itip::reply(events, &me, status, now());
    match s
        .send_itip((&name, &me), &[o.email], &subject, &text, &m)
        .await
    {
        Ok(()) => ctx.info(t("cal.answer_sent")),
        Err(e) => ctx.error(tf("cal.send_failed", &[("error", &e.to_string())])),
    }
}

/// Answer an invitation that is in the calendar. For one occurrence of a
/// series, the answer is for all of it unless it was changed on its own.
pub async fn answer_stored(ctx: Ctx, shown: &Shown, status: PartStat) -> bool {
    let (Some(s), Some(c)) = (session(), ctx.cal.find(&shown.calendar)) else {
        return false;
    };
    let mut e = shown.event.clone();
    let Some(me) = s.invited_as(&e) else {
        return false;
    };
    for a in &mut e.attendees {
        if a.who.email.eq_ignore_ascii_case(&me) {
            a.status = status;
        }
    }
    if status == PartStat::Declined {
        e.reminders.clear();
    }
    e.home = home();
    if let Err(err) = s.change_events(&c, std::slice::from_ref(&e), &[]).await {
        ctx.api_error(err);
        return false;
    }
    ctx.cal.rev.update(|r| *r += 1);
    send_answer(ctx, &[e], status).await;
    true
}

#[derive(Clone)]
enum State {
    Loading,
    /// An invitation: the verified sender, and what the calendar has.
    Invited(Option<String>, Option<Box<(String, Event)>>),
    /// Something was applied, or not.
    Note(bool, String),
}

/// The card for the calendar part of a message, if it has one.
pub fn card(p: &Arc<Parsed>, meta: Option<MessageMeta>, auth: Option<String>) -> Option<AnyView> {
    let m = invitation(p.inner_raw.as_deref().map_or(&p.raw[..], |r| &r[..]))?;
    let p = p.clone();
    Some(view! { <InviteCard m p meta auth /> }.into_any())
}

#[component]
fn InviteCard(
    m: Message,
    p: Arc<Parsed>,
    meta: Option<MessageMeta>,
    auth: Option<String>,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let state = RwSignal::new(State::Loading);
    let busy = RwSignal::new(false);
    let e = m.event().clone();
    let target = RwSignal::new(String::new());
    let own = session().is_some_and(|s| s.organizes(&e));
    let invited = session().and_then(|s| s.invited_as(&e)).is_some();
    let m = StoredValue::new(m);

    let look = move || {
        let (p, meta, auth) = (p.clone(), meta.clone(), auth.clone());
        spawn_local(async move {
            let Some(s) = session() else { return };
            let sender = match &meta {
                Some(meta) => s
                    .verified_sender(meta, auth.as_deref(), &p.raw)
                    .await
                    .unwrap_or(None),
                None => None,
            };
            let m = m.get_value();
            let trusted = sender.as_deref().is_some_and(|a| m.is_from(a));
            let next = match m.method {
                Method::Reply | Method::Cancel if !trusted => {
                    State::Note(false, t("cal.not_trusted").into())
                }
                Method::Reply => match s.apply_itip(&m, sender.as_deref()).await {
                    Ok(_) => {
                        let a = &m.event().attendees[0];
                        let who = format_addr(&a.who.name, &a.who.email);
                        let answer = status_name(a.status);
                        ctx.cal.rev.update(|r| *r += 1);
                        State::Note(
                            true,
                            tf("cal.they_answered", &[("name", &who), ("answer", answer)]),
                        )
                    }
                    Err(e) => State::Note(false, e.to_string()),
                },
                Method::Cancel => match s.apply_itip(&m, sender.as_deref()).await {
                    Ok(_) => {
                        ctx.cal.rev.update(|r| *r += 1);
                        State::Note(true, t("cal.was_cancelled").into())
                    }
                    Err(e) => State::Note(false, e.to_string()),
                },
                Method::Request | Method::Publish => {
                    let have = s.find_event(&m.event().uid).await.ok().flatten();
                    let list = load_calendars(ctx, false).await.unwrap_or_default();
                    let id = have.as_ref().map(|h| h.0.id.clone());
                    target.set(
                        id.or(list.first().map(|c| c.id.clone()))
                            .unwrap_or_default(),
                    );
                    let have = have.and_then(|(c, v)| {
                        let r = &m.event().recurrence_id;
                        let e = v.iter().find(|e| e.recurrence_id == *r).or(v.first())?;
                        Some(Box::new((c.info.name, e.clone())))
                    });
                    State::Invited(sender.filter(|_| trusted), have)
                }
            };
            let _ = state.try_set(next);
        });
    };
    look();

    let look = StoredValue::new(look);
    let answer = move |status: PartStat, sender: Option<String>| {
        busy.set(true);
        spawn_local(async move {
            let Some(s) = session() else { return };
            let list = load_calendars(ctx, true).await.unwrap_or_default();
            let want = target.get_untracked();
            if let Some(c) = list.iter().find(|c| c.id == want).or(list.first()) {
                let m = m.get_value();
                match s
                    .accept_invitation(c, &m, sender.as_deref(), status, &home(), &[10])
                    .await
                {
                    Ok(events) => {
                        ctx.cal.rev.update(|r| *r += 1);
                        if m.method == Method::Request && invited {
                            send_answer(ctx, &events, status).await;
                        } else {
                            ctx.info(t("cal.added"));
                        }
                        look.with_value(|l| l());
                    }
                    Err(e) => ctx.api_error(e),
                }
            }
            let _ = busy.try_set(false);
        });
    };

    let organizer = e.organizer.clone();
    view! {
        <section class="card invite" aria-label=t("cal.invitation")>
            <h3 dir="auto"><Icon name="calendar" />{title(&e)}</h3>
            <p>{describe_time(&e)}</p>
            {repeat_text(&e).map(|r| view! { <p class="muted small">{r}</p> })}
            {(!e.location.is_empty()).then(|| view! { <p dir="auto">{e.location.clone()}</p> })}
            {organizer.map(|o| view! { <p class="muted small" dir="auto">{tf("cal.organized_by", &[("name", &format_addr(&o.name, &o.email))])}</p> })}
            {move || match state.get() {
                State::Loading => view! { <p class="muted small">{t("cal.loading")}</p> }.into_any(),
                State::Note(ok, text) => view! { <p class:ok-text=ok class:notice=!ok role="status">{text}</p> }.into_any(),
                State::Invited(..) if own => view! { <p class="muted small">{t("cal.you_organize")}</p> }.into_any(),
                State::Invited(sender, have) => {
                    let current = have.as_ref().and_then(|b| {
                        let h = &b.1;
                        let me = session()?.invited_as(h)?;
                        h.attendee(&me).map(|a| a.status)
                    });
                    let newer = have.as_ref().is_some_and(|b| m.with_value(|m| itip::is_newer(m.event(), &b.1)));
                    let trusted = sender.is_some();
                    let blocked = have.is_some() && newer && !trusted;
                    let from = StoredValue::new(sender);
                    let lists = ctx.cal.list.get_untracked();
                    let choose = have.is_none() && lists.len() > 1;
                    view! {
                        {(!trusted).then(|| view! { <p class="notice">{t("cal.sender_unknown")}</p> })}
                        {have.map(|b| *b).map(|(name, h)| view! {
                            <p class="small">{if h.cancelled { t("cal.cancelled").to_string() } else if newer { t("cal.has_changed").to_string() } else { tf("cal.is_in", &[("name", &name)]) }}</p>
                        })}
                        {choose.then(|| view! {
                            <label class="field">{t("cal.calendar")}
                                <select on:change=move |ev| target.set(crate::util::input_value(&ev))>
                                    {lists.into_iter().map(|c| view! { <option value=c.id.clone()>{c.info.name}</option> }).collect_view()}
                                </select>
                            </label>
                        })}
                        {if blocked { ().into_any() } else if invited {
                            view! { <AnswerButtons current busy on_answer=move |s| answer(s, from.get_value()) /> }.into_any()
                        } else {
                            view! { <button type="button" class="primary" disabled=busy on:click=move |_| answer(PartStat::Accepted, from.get_value())>{t("cal.add")}</button> }.into_any()
                        }}
                    }.into_any()
                }
            }}
            <a class="small" href="#/calendar" on:click=move |_| {
                ctx.cal.day.set(onyx_calendar::time::local(e.start.unix(&home()), &home()).date());
                ctx.cal.view.set(calendar::View::Day);
            }>{t("cal.show_day")}</a>
        </section>
    }
}
