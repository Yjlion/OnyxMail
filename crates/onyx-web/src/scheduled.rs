//! Scheduled sending and undo send: the "Send later" choices, the undo
//! toast shown while a sent message is held, and the Scheduled page
//! (`#/scheduled`) listing messages waiting to go out.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::ScheduledItem;
use wasm_bindgen::JsValue;

use crate::i18n::t;
use crate::icons::Icon;
use crate::state::{Ctx, Draft, session};
use crate::util;

/// A sent message held for the undo delay.
#[derive(Clone, Debug, PartialEq)]
pub struct Undo {
    pub id: i64,
    pub send_at: i64,
    pub draft: Draft,
}

/// Show the "Sending… Undo" toast until the message goes out.
pub fn offer_undo(ctx: Ctx, item: ScheduledItem, draft: Draft) {
    let id = item.id;
    ctx.undo.set(Some(Undo {
        id,
        send_at: item.send_at,
        draft,
    }));
    spawn_local(async move {
        let wait = (item.send_at - onyx_client::now_secs()).max(0) as u32 * 1000 + 500;
        util::sleep(wait).await;
        if ctx
            .undo
            .with_untracked(|u| u.as_ref().is_some_and(|u| u.id == id))
        {
            ctx.undo.set(None);
            ctx.info(t("compose.sent_short"));
            ctx.refresh_soon();
        }
    });
}

/// Take the held message back and reopen it in the composer.
fn undo(ctx: Ctx) {
    let Some(u) = ctx.undo.get_untracked() else {
        return;
    };
    ctx.undo.set(None);
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.cancel_scheduled(u.id).await {
            Ok(_) => {
                ctx.compose.set(Some(u.draft));
                ctx.info(t("compose.undone"));
            }
            Err(e) => {
                ctx.api_error(e);
                ctx.refresh_soon();
            }
        }
    });
}

#[component]
pub fn UndoToast() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        ctx.undo.get().map(|_| {
            view! {
                <div class="toast undo" role="status">
                    <span>{t("compose.sending")}</span>
                    <button type="button" class="link" on:click=move |_| undo(ctx)>{t("compose.undo")}</button>
                </div>
            }
        })
    }
}

fn date(ts: i64) -> js_sys::Date {
    js_sys::Date::new(&JsValue::from_f64(ts as f64 * 1000.0))
}

/// Local time `days` from today at `hour`:00.
fn at_hour(days: u32, hour: u32) -> i64 {
    let d = js_sys::Date::new_0();
    d.set_date(d.get_date() + days);
    d.set_hours(hour);
    d.set_minutes(0);
    d.set_seconds(0);
    d.set_milliseconds(0);
    (d.get_time() / 1000.0) as i64
}

/// Quick "Send later" choices: later today, tomorrow morning, next
/// Monday morning.
pub fn presets() -> Vec<(&'static str, i64)> {
    let now = onyx_client::now_secs();
    let mut v = Vec::new();
    let evening = at_hour(0, 18);
    if evening - now > 1800 {
        v.push((t("compose.later_today"), evening));
    }
    v.push((t("compose.tomorrow_morning"), at_hour(1, 8)));
    let dow = js_sys::Date::new_0().get_day(); // 0 = Sunday
    let to_monday = (8 - dow) % 7;
    let to_monday = if to_monday <= 1 {
        to_monday + 7
    } else {
        to_monday
    };
    v.push((t("compose.monday_morning"), at_hour(to_monday, 8)));
    v
}

/// `YYYY-MM-DDTHH:MM` in local time, for `<input type="datetime-local">`.
pub fn local_input(ts: i64) -> String {
    let d = date(ts);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes()
    )
}

/// The time an `<input type="datetime-local">` value means, in local time.
pub fn parse_local(v: &str) -> Option<i64> {
    if v.trim().is_empty() {
        return None;
    }
    let ms = js_sys::Date::new(&JsValue::from_str(v.trim())).get_time();
    (!ms.is_nan()).then_some((ms / 1000.0) as i64)
}

/// A draft from the sender's copy of a cancelled scheduled message.
fn draft_from_raw(ctx: Ctx, raw: Vec<u8>) -> Draft {
    let (bcc, in_reply_to): (Vec<String>, Option<String>) =
        match mail_parser::MessageParser::new().parse_headers(&raw) {
            Some(m) => (
                m.bcc()
                    .map(|l| {
                        l.mailboxes()
                            .filter_map(|a| a.address().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                m.in_reply_to().and_then(|l| l.first().map(str::to_string)),
            ),
            None => (Vec::new(), None),
        };
    let p = crate::message::parse(raw, onyx_client::now_secs(), Default::default());
    let from = crate::pure::bare_addr(&p.from).to_lowercase();
    let own = ctx
        .account
        .get_untracked()
        .is_some_and(|a| a.username.eq_ignore_ascii_case(&from));
    Draft {
        to: p.to.join(", "),
        cc: p.cc.join(", "),
        bcc: bcc.join(", "),
        subject: p.subject,
        body: p.text,
        html: p.html.map(|h| onyx_client::html::sanitize(&h)),
        in_reply_to,
        attachments: p
            .attachments
            .iter()
            .map(|a| (a.name.clone(), a.ctype.clone(), a.data.clone()))
            .collect(),
        draft_id: None,
        from: (!own).then_some(from),
    }
}

/// `#/scheduled`: messages waiting to be sent.
#[component]
pub fn ScheduledPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let items = RwSignal::new(None::<Vec<(ScheduledItem, String, String)>>);
    let reload = move || {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.scheduled().await {
                Ok(list) => items.set(Some(
                    list.into_iter()
                        .map(|i| {
                            let (subject, to) = match s.scheduled_summary(&i) {
                                Ok(sum) => (sum.subject, sum.to.join(", ")),
                                Err(_) => (t("app.could_not_decrypt").to_string(), String::new()),
                            };
                            (i, subject, to)
                        })
                        .collect(),
                )),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    reload();
    Effect::new(move |_| {
        ctx.tick.track();
        ctx.undo.track();
        reload();
    });
    let edit = move |id: i64| {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.cancel_scheduled(id).await {
                Ok(raw) => {
                    ctx.compose.set(Some(draft_from_raw(ctx, raw)));
                    reload();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let move_to = move |id: i64, at: i64| {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.reschedule(id, at).await {
                Ok(_) => {
                    if at <= onyx_client::now_secs() {
                        ctx.info(t("scheduled.sending_now"));
                        util::sleep(2000).await;
                        ctx.refresh_soon();
                    }
                }
                Err(e) => ctx.api_error(e),
            }
            reload();
        });
    };
    let change = move |id: i64, current: i64| {
        let Some(v) = util::prompt(t("scheduled.new_time"), &local_input(current)) else {
            return;
        };
        match parse_local(&v) {
            Some(at) if at > onyx_client::now_secs() => move_to(id, at),
            _ => ctx.error(t("compose.bad_time")),
        }
    };
    view! {
        <section class="settings scheduled">
            <h2><Icon name="clock" />" "{t("scheduled.title")}</h2>
            <p class="muted small">{t("scheduled.hint")}</p>
            {move || match items.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(l) if l.is_empty() => view! { <p class="empty-note">{t("scheduled.empty")}</p> }.into_any(),
                Some(l) => view! {
                    <div class="card">
                        <div class="table-wrap">
                        <table class="table">
                            <thead><tr><th>{t("scheduled.col.when")}</th><th>{t("scheduled.col.subject")}</th><th>{t("scheduled.col.to")}</th><th></th></tr></thead>
                            <tbody>
                                {l.into_iter().map(|(i, subject, to)| {
                                    let (id, at) = (i.id, i.send_at);
                                    view! {
                                        <tr>
                                            <td>{util::long_date(at)}</td>
                                            <td dir="auto">{if subject.is_empty() { t("mail.no_subject").to_string() } else { subject }}</td>
                                            <td dir="ltr" class="small">{to}</td>
                                            <td class="actions">
                                                <button class="small" on:click=move |_| change(id, at)>{t("scheduled.change")}</button>
                                                <button class="small" on:click=move |_| move_to(id, onyx_client::now_secs())>{t("scheduled.send_now")}</button>
                                                <button class="small" on:click=move |_| edit(id)>{t("scheduled.edit")}</button>
                                            </td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                        </div>
                    </div>
                }.into_any(),
            }}
        </section>
    }
}
