use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{UpdateMessageRequest, flag, role};

use crate::app::back_to_list;
use crate::message::{Parsed, parse};
use crate::pure::{frame_doc, has_remote_content, link_spans, prefixed, quote, reply_all_cc};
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
        if !util::confirm("Delete this message permanently?") {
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
        let draft = match kind {
            "edit" => crate::compose::draft_from_parts(
                p.to.clone(),
                p.cc.clone(),
                p.subject.clone(),
                p.text.clone(),
                p.attachments
                    .iter()
                    .map(|a| (a.name.clone(), a.ctype.clone(), a.data.clone()))
                    .collect(),
                id,
            ),
            "forward" => {
                let mut body = format!(
                    "\n\n---------- Forwarded message ----------\nFrom: {}\nDate: {}\nSubject: {}\nTo: {}\n\n",
                    p.from,
                    long_date(p.date),
                    p.subject,
                    p.to.join(", ")
                );
                body.push_str(&p.text);
                Draft {
                    subject: prefixed("Fwd:", &p.subject),
                    body,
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
                Draft {
                    to: primary,
                    cc,
                    subject: prefixed("Re:", &p.subject),
                    body: quote(&long_date(p.date), &p.from, &p.text),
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
            <button class="icon back" title="Back" on:click=move |_| back_to_list(&ctx)>"←"</button>
            <Show when=move || current_role.get().as_deref() == Some(role::DRAFTS)>
                <button class="primary" on:click=move |_| compose_from("edit")>"Edit draft"</button>
            </Show>
            <button on:click=move |_| compose_from("reply")>"Reply"</button>
            <button on:click=move |_| compose_from("all")>"Reply all"</button>
            <button on:click=move |_| compose_from("forward")>"Forward"</button>
            <span class="sep"></span>
            {move || {
                let r = current_role.get();
                let in_trash = r.as_deref() == Some(role::TRASH);
                let in_spam = r.as_deref() == Some(role::SPAM);
                let in_archive = r.as_deref() == Some(role::ARCHIVE);
                view! {
                    {(!in_archive && !in_trash).then(|| view! {
                        <button on:click=move |_| move_role(role::ARCHIVE)>"Archive"</button>
                    })}
                    {if in_trash {
                        view! { <button class="danger" on:click=delete_forever>"Delete forever"</button> }.into_any()
                    } else {
                        view! { <button on:click=move |_| move_role(role::TRASH)>"Delete"</button> }.into_any()
                    }}
                    {if in_spam {
                        view! { <button on:click=move |_| move_role(role::INBOX)>"Not spam"</button> }.into_any()
                    } else if !in_trash {
                        view! { <button on:click=move |_| move_role(role::SPAM)>"Spam"</button> }.into_any()
                    } else {
                        ().into_any()
                    }}
                }
            }}
            <select
                class="move"
                title="Move to folder"
                on:change=move |ev| {
                    if let Ok(target) = util::input_value(&ev).parse::<i64>() { move_to(target) }
                }
            >
                <option value="" selected>"Move to…"</option>
                {move || other_folders().into_iter().map(|m| {
                    view! { <option value=m.id.to_string()>{mailbox_label(&m)}</option> }
                }).collect_view()}
            </select>
            <span class="grow"></span>
            <button class="icon" title="Star" on:click=toggle_star>
                {move || if flagged.get() { "★" } else { "☆" }}
            </button>
            <button class="icon" title="Mark as unread" on:click=mark_unread>"●"</button>
            <button class="icon" title="Download original (.eml)" on:click=move |_| {
                if let State::Ready(p) = state.get_untracked() {
                    util::download(&format!("message-{id}.eml"), "message/rfc822", &p.raw);
                }
            }>"⤓"</button>
        </div>
        {move || match state.get() {
            State::Loading => view! { <p class="placeholder">"Decrypting message…"</p> }.into_any(),
            State::Failed(e) => view! { <p class="error pad">"Could not open this message: " {e}</p> }.into_any(),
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
            <h1 class="msg-subject">{if p.subject.is_empty() { "(no subject)".to_string() } else { p.subject.clone() }}</h1>
            <div class="msg-head">
                <div class="msg-from">
                    <strong>{p.from.clone()}</strong>
                    {p.pgp_mime.then(|| view! { <span class="badge ok" title="The sender encrypted this message end-to-end (PGP/MIME)">"PGP encrypted"</span> })}
                    {auth.clone().map(|a| view! {
                        <span class="badge" class:bad=auth_bad title="Sender authentication (SPF / DKIM / DMARC) checked by your server">
                            {if auth_bad { format!("⚠ sender check: {a}") } else { format!("verified sender: {a}") }}
                        </span>
                    })}
                </div>
                <div class="msg-date">{long_date(p.date)}</div>
            </div>
            <button class="link small" on:click=move |_| show_details.update(|v| *v = !*v)>
                {move || if show_details.get() { "Hide details" } else { "Show details" }}
            </button>
            <Show when=move || show_details.get()>
                <dl class="details">
                    <dt>"To"</dt><dd>{pd.to.join(", ")}</dd>
                    {(!pd.cc.is_empty()).then(|| view! { <dt>"Cc"</dt><dd>{pd.cc.join(", ")}</dd> })}
                    {pd.reply_to.clone().map(|r| view! { <dt>"Reply-To"</dt><dd>{r}</dd> })}
                    <dt>"Message-ID"</dt><dd class="mono">{pd.message_id.clone().unwrap_or_default()}</dd>
                </dl>
            </Show>
            {(!atts.is_empty()).then(|| view! {
                <div class="attachments">
                    {atts.into_iter().map(|a| {
                        let label = format!("{} · {}", a.name, human_size(a.data.len()));
                        view! {
                            <button class="chip" title="Download" on:click=move |_| util::download(&a.name, &a.ctype, &a.data)>
                                "📎 " {label}
                            </button>
                        }
                    }).collect_view()}
                </div>
            })}
            {remote_blocked.then(|| view! {
                <p class="notice">"Remote images in this message were blocked to protect your privacy."</p>
            })}
            {match p.html.clone() {
                Some(h) => view! {
                    <iframe
                        class="html-body"
                        title="Message body"
                        sandbox="allow-popups allow-popups-to-escape-sandbox"
                        referrerpolicy="no-referrer"
                        srcdoc=frame_doc(&h)
                    ></iframe>
                }.into_any(),
                None => view! { <pre class="text-body">{linkify(&p.text)}</pre> }.into_any(),
            }}
        </article>
    }
}
