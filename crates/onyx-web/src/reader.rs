use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{UpdateMessageRequest, flag, role};

use crate::app::back_to_list;
use crate::i18n::{t, tf};
use crate::message::{Parsed, parse};
use crate::pure::{
    escape_html, frame_doc, has_remote_content, link_spans, prefixed, quote, quote_html,
    reply_all_cc, text_to_html,
};
use crate::state::{Ctx, Draft, mailbox_label, session, sorted_mailboxes};
use crate::util::{self, human_size, long_date};

#[derive(Clone)]
enum State {
    Loading,
    Failed(String),
    Ready(Arc<Parsed>),
}

/// Turn bare http(s) links in plain text into anchors.
fn linkify(text: &str) -> impl IntoView + use<> {
    link_spans(text)
        .into_iter()
        .map(|(is_link, t)| {
            let t = t.to_string();
            if is_link {
                let href = t.clone();
                view! { <a href=href target="_blank" rel="noopener noreferrer">{t}</a> }.into_any()
            } else {
                t.into_any()
            }
        })
        .collect_view()
}

#[component]
pub fn Reader(id: i64) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let state = RwSignal::new(State::Loading);

    let row = ctx
        .rows
        .with_untracked(|rows| rows.iter().find(|r| r.meta.id == id).cloned());
    let received_at = row.as_ref().map(|r| r.sum.date).unwrap_or(0);
    let auth = row.as_ref().and_then(|r| r.sum.auth_results.clone());
    let flagged = RwSignal::new(row.as_ref().is_some_and(|r| r.flagged()));
    let needs_seen = row.as_ref().is_none_or(|r| !r.seen());

    spawn_local(async move {
        let Some(s) = session() else { return };
        match s.fetch_raw(id).await {
            Ok(raw) => {
                let decrypt = |ct: &[u8]| onyx_crypto::message::decrypt(s.private_key(), ct).ok();
                state.set(State::Ready(Arc::new(parse(raw, received_at, &decrypt))))
            }
            Err(e) if e.is_unauthorized() => ctx.api_error(e),
            Err(e) => state.set(State::Failed(e.to_string())),
        }
        if needs_seen {
            let req = UpdateMessageRequest {
                add_flags: vec![flag::SEEN.into()],
                ..Default::default()
            };
            if let Ok(m) = s.update_message(id, &req).await {
                ctx.update_row(m);
                ctx.reload_mailboxes();
            }
        }
    });

    let current_role = Memo::new(move |_| {
        ctx.mailbox_id()
            .and_then(|m| ctx.mailbox_by_id(m))
            .and_then(|m| m.role)
    });

    let move_to = move |target: i64| {
        let Some(s) = session() else { return };
        ctx.select_next_after(id);
        spawn_local(async move {
            let req = UpdateMessageRequest {
                mailbox_id: Some(target),
                ..Default::default()
            };
            match s.update_message(id, &req).await {
                Ok(m) => {
                    ctx.update_row(m);
                    ctx.reload_mailboxes();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let move_role = move |r: &'static str| {
        if let Some(m) = ctx.mailbox_by_role(r) {
            move_to(m.id);
        }
    };
    let delete_forever = move |_| {
        if !util::confirm(t("reader.delete_confirm")) {
            return;
        }
        let Some(s) = session() else { return };
        ctx.select_next_after(id);
        spawn_local(async move {
            match s.delete_message(id).await {
                Ok(()) => {
                    ctx.remove_row(id);
                    ctx.reload_mailboxes();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let mark_unread = move |_| {
        let Some(s) = session() else { return };
        back_to_list(&ctx);
        spawn_local(async move {
            let req = UpdateMessageRequest {
                remove_flags: vec![flag::SEEN.into()],
                ..Default::default()
            };
            match s.update_message(id, &req).await {
                Ok(m) => {
                    ctx.update_row(m);
                    ctx.reload_mailboxes();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    let toggle_star = move |_| {
        let Some(s) = session() else { return };
        let on = flagged.get_untracked();
        spawn_local(async move {
            let mut req = UpdateMessageRequest::default();
            if on {
                req.remove_flags.push(flag::FLAGGED.into());
            } else {
                req.add_flags.push(flag::FLAGGED.into());
            }
            match s.update_message(id, &req).await {
                Ok(m) => {
                    flagged.set(!on);
                    ctx.update_row(m);
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };

    let compose_from = move |kind: &'static str| {
        let State::Ready(p) = state.get_untracked() else {
            return;
        };
        let me: Vec<String> = ctx
            .account
            .get_untracked()
            .map(|a| a.addresses.iter().map(|x| x.to_lowercase()).collect())
            .unwrap_or_default();
        let outgoing = current_role
            .get_untracked()
            .is_some_and(|r| r == role::SENT || r == role::DRAFTS);
        // The original as HTML, for a rich-text reply or forward.
        let original_html = || match &p.html {
            Some(h) => onyx_client::html::sanitize_quoted(h),
            None => text_to_html(&p.text),
        };
        let draft = match kind {
            "edit" => crate::compose::draft_from_parts(
                p.to.clone(),
                p.cc.clone(),
                p.subject.clone(),
                p.text.clone(),
                p.html.clone(),
                p.attachments
                    .iter()
                    .map(|a| (a.name.clone(), a.ctype.clone(), a.data.clone()))
                    .collect(),
                id,
            ),
            "forward" => {
                let fields = [
                    (t("reader.from"), p.from.clone()),
                    (t("reader.date"), long_date(p.date)),
                    (t("reader.subject"), p.subject.clone()),
                    (t("reader.to"), p.to.join(", ")),
                ];
                let mut body = format!("\n\n{}\n", t("reader.forwarded"));
                for (k, v) in &fields {
                    body.push_str(&format!("{k}: {v}\n"));
                }
                body.push('\n');
                body.push_str(&p.text);
                let mut html = format!(
                    "<div><br></div><div><br></div><div>{}</div>",
                    escape_html(t("reader.forwarded"))
                );
                for (k, v) in &fields {
                    html.push_str(&format!(
                        "<div><b>{}:</b> {}</div>",
                        escape_html(k),
                        escape_html(v)
                    ));
                }
                html.push_str("<div><br></div>");
                html.push_str(&original_html());
                Draft {
                    subject: prefixed("Fwd:", &p.subject),
                    body,
                    html: Some(html),
                    attachments: p
                        .attachments
                        .iter()
                        .map(|a| (a.name.clone(), a.ctype.clone(), a.data.clone()))
                        .collect(),
                    ..Default::default()
                }
            }
            _ => {
                let primary = if outgoing {
                    p.to.join(", ")
                } else {
                    p.reply_to.clone().unwrap_or_else(|| p.from.clone())
                };
                let mut cc = String::new();
                if kind == "all" {
                    cc = reply_all_cc(&p.to, &p.cc, &me, &primary).join(", ");
                }
                let intro = tf(
                    "reader.wrote",
                    &[("date", &long_date(p.date)), ("from", &p.from)],
                );
                Draft {
                    to: primary,
                    cc,
                    subject: prefixed("Re:", &p.subject),
                    body: quote(&intro, &p.text),
                    html: Some(quote_html(&intro, &original_html())),
                    in_reply_to: p.message_id.clone(),
                    ..Default::default()
                }
            }
        };
        ctx.compose.set(Some(draft));
    };

    let other_folders = move || {
        let cur = ctx.mailbox_id();
        sorted_mailboxes(ctx.mailboxes.get())
            .into_iter()
            .filter(|m| Some(m.id) != cur && m.role.as_deref() != Some(role::DRAFTS))
            .collect::<Vec<_>>()
    };

    view! {
        <div class="toolbar">
            <button class="icon back" title=t("reader.back") on:click=move |_| back_to_list(&ctx)>"←"</button>
            <Show when=move || current_role.get().as_deref() == Some(role::DRAFTS)>
                <button class="primary" on:click=move |_| compose_from("edit")>{t("reader.edit_draft")}</button>
            </Show>
            <button on:click=move |_| compose_from("reply")>{t("reader.reply")}</button>
            <button on:click=move |_| compose_from("all")>{t("reader.reply_all")}</button>
            <button on:click=move |_| compose_from("forward")>{t("reader.forward")}</button>
            <span class="sep"></span>
            {move || {
                let r = current_role.get();
                let in_trash = r.as_deref() == Some(role::TRASH);
                let in_spam = r.as_deref() == Some(role::SPAM);
                let in_archive = r.as_deref() == Some(role::ARCHIVE);
                view! {
                    {(!in_archive && !in_trash).then(|| view! {
                        <button on:click=move |_| move_role(role::ARCHIVE)>{t("reader.archive")}</button>
                    })}
                    {if in_trash {
                        view! { <button class="danger" on:click=delete_forever>{t("reader.delete_forever")}</button> }.into_any()
                    } else {
                        view! { <button on:click=move |_| move_role(role::TRASH)>{t("reader.delete")}</button> }.into_any()
                    }}
                    {if in_spam {
                        view! { <button on:click=move |_| move_role(role::INBOX)>{t("reader.not_spam")}</button> }.into_any()
                    } else if !in_trash {
                        view! { <button on:click=move |_| move_role(role::SPAM)>{t("reader.spam")}</button> }.into_any()
                    } else {
                        ().into_any()
                    }}
                }
            }}
            <select
                class="move"
                title=t("reader.move_title")
                on:change=move |ev| {
                    if let Ok(target) = util::input_value(&ev).parse::<i64>() { move_to(target) }
                }
            >
                <option value="" selected>{t("reader.move")}</option>
                {move || other_folders().into_iter().map(|m| {
                    view! { <option value=m.id.to_string()>{mailbox_label(&m)}</option> }
                }).collect_view()}
            </select>
            <span class="grow"></span>
            <button class="icon" title=t("mail.star") on:click=toggle_star>
                {move || if flagged.get() { "★" } else { "☆" }}
            </button>
            <button class="icon" title=t("reader.mark_unread") on:click=mark_unread>"●"</button>
            <button class="icon" title=t("reader.download_eml") on:click=move |_| {
                if let State::Ready(p) = state.get_untracked() {
                    util::download(&format!("message-{id}.eml"), "message/rfc822", &p.raw);
                }
            }>"⤓"</button>
        </div>
        {move || match state.get() {
            State::Loading => view! { <p class="placeholder">{t("reader.decrypting")}</p> }.into_any(),
            State::Failed(e) => view! { <p class="error pad">{t("reader.open_failed")} {e}</p> }.into_any(),
            State::Ready(p) => {
                let auth = auth.clone();
                view! { <MessageBody p auth /> }.into_any()
            }
        }}
    }
}

#[component]
fn MessageBody(p: Arc<Parsed>, auth: Option<String>) -> impl IntoView {
    let show_details = RwSignal::new(false);
    let remote_blocked = p.html.as_deref().is_some_and(has_remote_content);
    let atts = p.attachments.clone();
    let pd = p.clone();
    let auth_bad = auth
        .as_deref()
        .is_some_and(|a| a.contains("fail") || a.contains("softfail"));
    view! {
        <article class="message">
            <h1 class="msg-subject" dir="auto">{if p.subject.is_empty() { t("mail.no_subject").to_string() } else { p.subject.clone() }}</h1>
            <div class="msg-head">
                <div class="msg-from">
                    <strong>{p.from.clone()}</strong>
                    {p.pgp_mime.then(|| view! { <span class="badge ok" title=t("reader.pgp_title")>{t("reader.pgp")}</span> })}
                    {auth.clone().map(|a| view! {
                        <span class="badge" class:bad=auth_bad title=t("reader.auth_title")>
                            {if auth_bad { tf("reader.auth_bad", &[("result", &a)]) } else { tf("reader.auth_ok", &[("result", &a)]) }}
                        </span>
                    })}
                </div>
                <div class="msg-date">{long_date(p.date)}</div>
            </div>
            <button class="link small" on:click=move |_| show_details.update(|v| *v = !*v)>
                {move || if show_details.get() { t("reader.hide_details") } else { t("reader.show_details") }}
            </button>
            <Show when=move || show_details.get()>
                <dl class="details">
                    <dt>{t("reader.to")}</dt><dd>{pd.to.join(", ")}</dd>
                    {(!pd.cc.is_empty()).then(|| view! { <dt>{t("reader.cc")}</dt><dd>{pd.cc.join(", ")}</dd> })}
                    {pd.reply_to.clone().map(|r| view! { <dt>{t("reader.reply_to")}</dt><dd>{r}</dd> })}
                    <dt>{t("reader.message_id")}</dt><dd class="mono">{pd.message_id.clone().unwrap_or_default()}</dd>
                </dl>
            </Show>
            {(!atts.is_empty()).then(|| view! {
                <div class="attachments">
                    {atts.into_iter().map(|a| {
                        let label = format!("{} · {}", a.name, human_size(a.data.len()));
                        view! {
                            <button class="chip" title=t("reader.download") on:click=move |_| util::download(&a.name, &a.ctype, &a.data)>
                                "📎 " {label}
                            </button>
                        }
                    }).collect_view()}
                </div>
            })}
            {remote_blocked.then(|| view! {
                <p class="notice">{t("reader.remote_blocked")}</p>
            })}
            {match p.html.clone() {
                Some(h) => view! {
                    <iframe
                        class="html-body"
                        title=t("reader.body")
                        sandbox="allow-popups allow-popups-to-escape-sandbox"
                        referrerpolicy="no-referrer"
                        srcdoc=frame_doc(&h)
                    ></iframe>
                }.into_any(),
                None => view! { <pre class="text-body" dir="auto">{linkify(&p.text)}</pre> }.into_any(),
            }}
        </article>
    }
}
