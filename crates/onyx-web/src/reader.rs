use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Learned;
use onyx_crypto::message::Verdict;
use onyx_crypto::pgpmail;
use onyx_proto::{UpdateMessageRequest, flag, role};

use crate::actions;
use crate::app::back_to_list;
use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::menu::anchor_of;
use crate::message::{Parsed, parse};
use crate::pure::{bare_addr, frame_doc, has_remote_content, link_spans};
use crate::state::{Ctx, Modal, mailbox_label, session, sorted_mailboxes};
use crate::util::{self, human_size, long_date};

#[derive(Clone)]
enum State {
    Loading,
    Failed(String),
    Ready(Arc<Parsed>),
}

/// Turn bare http(s) links in plain text into anchors.
pub(crate) fn linkify(text: &str) -> impl IntoView + use<> {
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
    let meta = row.as_ref().map(|r| r.meta.clone());
    let flagged = RwSignal::new(row.as_ref().is_some_and(|r| r.flagged()));
    // Only mail whose sender the server checked may teach us a key.
    let checked = row.as_ref().is_some_and(|r| {
        r.sum.auth_results.as_deref() == Some("pass")
            && !r.meta.flags.iter().any(|f| f == flag::INTERNAL)
    });
    let arrived = row.as_ref().map_or(0, |r| r.meta.received_at);
    let needs_seen = row.as_ref().is_none_or(|r| !r.seen());

    spawn_local(async move {
        let Some(s) = session() else { return };
        match s.fetch_raw(id).await {
            Ok(raw) => {
                let opened = s.open_mail(&raw).await;
                let p = Arc::new(parse(raw, received_at, opened.clone()));
                state.set(State::Ready(p.clone()));
                let junk = matches!(
                    ctx.current_role().as_deref(),
                    Some(role::SPAM | role::TRASH)
                );
                if checked
                    && !junk
                    && let Ok(Some(Learned::Changed(_))) =
                        s.learn_key(&p.raw, &opened, arrived).await
                {
                    let addr = bare_addr(&p.from);
                    ctx.info(tf("reader.key_changed", &[("addr", &addr)]));
                }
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

    let current_role = Memo::new(move |_| ctx.current_role());

    let mark_unread = move |_| {
        back_to_list(&ctx);
        actions::set_flag(ctx, vec![id], flag::SEEN, false);
    };
    let toggle_star = move |_| {
        let on = flagged.get_untracked();
        flagged.set(!on);
        actions::set_flag(ctx, vec![id], flag::FLAGGED, !on);
    };
    let compose_from = move |kind: &'static str| {
        if let State::Ready(p) = state.get_untracked() {
            ctx.compose
                .set(Some(actions::reply_draft(ctx, id, &p, kind)));
        }
    };

    let other_folders = move || {
        let cur = ctx.mailbox_id();
        sorted_mailboxes(ctx.mailboxes.get())
            .into_iter()
            .filter(|m| Some(m.id) != cur && m.role.as_deref() != Some(role::DRAFTS))
            .collect::<Vec<_>>()
    };

    view! {
        <div class="toolbar" role="toolbar" aria-label=t("reader.actions")>
            <IconButton name="back" class="back" label=t("reader.back") on_click=move |_| back_to_list(&ctx) />
            <Show when=move || current_role.get().as_deref() == Some(role::DRAFTS)>
                <button class="primary" on:click=move |_| compose_from("edit")><Icon name="edit" />{t("reader.edit_draft")}</button>
            </Show>
            <IconButton name="reply" label=t("reader.reply") on_click=move |_| compose_from("reply") />
            <IconButton name="reply-all" label=t("reader.reply_all") on_click=move |_| compose_from("all") />
            <IconButton name="forward" label=t("reader.forward") on_click=move |_| compose_from("forward") />
            <span class="sep"></span>
            {move || {
                let r = current_role.get();
                let in_trash = r.as_deref() == Some(role::TRASH);
                let in_spam = r.as_deref() == Some(role::SPAM);
                let in_archive = r.as_deref() == Some(role::ARCHIVE);
                view! {
                    {(!in_archive && !in_trash).then(|| view! {
                        <IconButton name="archive" label=t("reader.archive")
                            on_click=move |_| actions::move_to_role(ctx, vec![id], role::ARCHIVE) />
                    })}
                    {if in_spam {
                        view! { <IconButton name="not-spam" label=t("reader.not_spam")
                            on_click=move |_| actions::move_to_role(ctx, vec![id], role::INBOX) /> }.into_any()
                    } else if !in_trash {
                        view! { <IconButton name="spam" label=t("reader.spam")
                            on_click=move |_| actions::move_to_role(ctx, vec![id], role::SPAM) /> }.into_any()
                    } else {
                        ().into_any()
                    }}
                    {if in_trash {
                        view! { <IconButton name="trash" class="danger" label=t("reader.delete_forever")
                            on_click=move |_| actions::delete_forever(ctx, vec![id]) /> }.into_any()
                    } else {
                        view! { <IconButton name="trash" label=t("reader.delete")
                            on_click=move |_| actions::move_to_role(ctx, vec![id], role::TRASH) /> }.into_any()
                    }}
                }
            }}
            <select
                class="move"
                title=t("reader.move_title")
                aria-label=t("reader.move_title")
                on:change=move |ev| {
                    if let Ok(target) = util::input_value(&ev).parse::<i64>() {
                        actions::move_msgs(ctx, vec![id], target)
                    }
                }
            >
                <option value="" selected>{t("reader.move")}</option>
                {move || other_folders().into_iter().map(|m| {
                    view! { <option value=m.id.to_string()>{mailbox_label(&m)}</option> }
                }).collect_view()}
            </select>
            <span class="grow"></span>
            <IconButton name="star" class=Signal::derive(move || if flagged.get() { "star on".to_string() } else { "star".to_string() }) label=t("mail.star")
                pressed=Signal::derive(move || flagged.get()) on_click=toggle_star />
            <IconButton name="unread" label=t("reader.mark_unread") on_click=mark_unread />
            <IconButton name="source" label=t("menu.view_source") on_click=move |_| ctx.modal.set(Some(Modal::Source(id))) />
            <IconButton name="info" label=t("menu.details") on_click=move |_| ctx.modal.set(Some(Modal::Details(id))) />
            <IconButton name="download" label=t("reader.download_eml") on_click=move |_| {
                if let State::Ready(p) = state.get_untracked() {
                    util::download(&format!("message-{id}.eml"), "message/rfc822", &p.raw);
                }
            } />
            <IconButton name="more" label=t("menu.more") on_click=move |ev| {
                ev.stop_propagation();
                let (x, y) = anchor_of(&ev);
                actions::message_menu(ctx, id, x, y);
            } />
        </div>
        {move || match state.get() {
            State::Loading => view! { <p class="placeholder">{t("reader.decrypting")}</p> }.into_any(),
            State::Failed(e) => view! { <p class="error pad">{t("reader.open_failed")} {e}</p> }.into_any(),
            State::Ready(p) => {
                let auth = auth.clone();
                let ext = onyx_client::external_id(p.inner_raw.as_deref().map_or(&p.raw[..], |r| &r[..]));
                let invite = crate::invite::card(&p, meta.clone(), auth.clone());
                view! {
                    {invite}
                    {ext.map(|id| view! { <crate::secure::ExternalBanner id /> })}
                    <MessageBody p auth />
                }.into_any()
            }
        }}
    }
}

#[component]
pub(crate) fn MessageBody(p: Arc<Parsed>, auth: Option<String>) -> impl IntoView {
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
                    <SignatureBadge p=p.clone() />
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
                                <Icon name="attach" /> {label}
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

/// What we know about the sender's OpenPGP signature, if there is one.
#[component]
fn SignatureBadge(p: Arc<Parsed>) -> impl IntoView {
    let verdict = RwSignal::new(p.verdict.clone());
    let addr = StoredValue::new(bare_addr(&p.from).to_lowercase());
    let raw = StoredValue::new(p.raw.clone());
    // Asking the sender's domain for a key tells it that the message is
    // being read, so this happens only on request.
    let look_up = move |_| {
        let Some(ctx) = use_context::<Ctx>() else {
            return;
        };
        let Some(s) = session() else { return };
        spawn_local(async move {
            let addr = addr.get_value();
            let found = match s.lookup_key(&addr).await {
                Ok(r) => r
                    .public_key
                    .and_then(|k| onyx_crypto::PublicKey::from_bytes(&k.0).ok()),
                Err(e) => return ctx.api_error(e),
            };
            let Some(key) = found else {
                return ctx.info(tf("reader.check_key_none", &[("addr", &addr)]));
            };
            let o = pgpmail::open(&raw.get_value(), Some(s.private_key()), &[key]);
            if o.verdict == Verdict::UnknownKey {
                ctx.info(tf("reader.check_key_other", &[("addr", &addr)]));
            }
            verdict.set(o.verdict);
        });
    };
    move || {
        match verdict.get() {
        Verdict::Unsigned => ().into_any(),
        Verdict::Valid(fp) => view! {
            <span class="badge ok" title=tf("reader.sig_valid_title", &[("fp", &fp)])>{t("reader.sig_valid")}</span>
        }
        .into_any(),
        Verdict::Invalid => view! {
            <span class="badge bad" title=t("reader.sig_invalid_title")>{t("reader.sig_invalid")}</span>
        }
        .into_any(),
        Verdict::UnknownKey => view! {
            <span class="badge" title=t("reader.sig_unknown_title")>{t("reader.sig_unknown")}</span>
            <button type="button" class="link small" on:click=look_up>{t("reader.check_key")}</button>
        }
        .into_any(),
    }
    }
}
