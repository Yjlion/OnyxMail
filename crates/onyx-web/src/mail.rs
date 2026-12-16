use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{UpdateMessageRequest, flag, role};

use crate::i18n::{t, tf};
use crate::reader::Reader;
use crate::state::{Ctx, Row, mailbox_label, session};
use crate::util::{self, display_name, short_date};

#[component]
pub fn MailPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let mailbox = Memo::new(move |_| ctx.mailbox_id());
    let selected = Memo::new(move |_| ctx.selected_msg());

    // Load the list whenever the mailbox changes.
    Effect::new(move |_| {
        if let Some(mb) = mailbox.get() {
            ctx.search.set(String::new());
            ctx.load_list(mb, false);
        }
    });

    let title = move || {
        mailbox
            .get()
            .and_then(|id| ctx.mailbox_by_id(id))
            .map(|m| mailbox_label(&m))
            .unwrap_or_default()
    };
    let outgoing = Memo::new(move |_| {
        mailbox
            .get()
            .and_then(|id| ctx.mailbox_by_id(id))
            .and_then(|m| m.role)
            .is_some_and(|r| r == role::SENT || r == role::DRAFTS)
    });
    let is_trash = Memo::new(move |_| {
        mailbox
            .get()
            .and_then(|id| ctx.mailbox_by_id(id))
            .and_then(|m| m.role)
            .is_some_and(|r| r == role::TRASH || r == role::SPAM)
    });

    let filtered = move || {
        let q = ctx.search.get().to_lowercase();
        let rows = ctx.rows.get();
        if q.is_empty() {
            return rows;
        }
        rows.into_iter()
            .filter(|r| {
                let s = &r.sum;
                s.subject.to_lowercase().contains(&q)
                    || s.from.to_lowercase().contains(&q)
                    || s.snippet.to_lowercase().contains(&q)
                    || s.to.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect()
    };

    let empty_trash = move |_| {
        let Some(mb) = mailbox.get_untracked() else {
            return;
        };
        if !util::confirm(t("mail.empty_confirm")) {
            return;
        }
        let Some(s) = session() else { return };
        let ids: Vec<i64> = ctx
            .rows
            .with_untracked(|r| r.iter().map(|r| r.meta.id).collect());
        spawn_local(async move {
            for id in ids {
                if let Err(e) = s.delete_message(id).await {
                    ctx.api_error(e);
                    break;
                }
            }
            ctx.load_list(mb, false);
            ctx.reload_mailboxes();
        });
    };

    view! {
        <section class="list">
            <header class="list-head">
                <h2>{title}</h2>
                <input
                    type="search"
                    class="search"
                    placeholder=t("mail.search")
                    prop:value=move || ctx.search.get()
                    on:input=move |ev| ctx.search.set(util::input_value(&ev))
                />
                <Show when=move || is_trash.get() && ctx.rows.with(|r| !r.is_empty())>
                    <button class="link small danger" on:click=empty_trash>{t("mail.empty")}</button>
                </Show>
            </header>
            <div class="rows" role="list">
                <For
                    each=filtered
                    key=|r| (r.meta.id, r.meta.flags.clone())
                    children=move |r| view! { <MessageRow row=r selected outgoing /> }
                />
                {move || {
                    let loading = ctx.list_loading.get();
                    let empty = ctx.rows.with(Vec::is_empty);
                    if loading {
                        view! { <p class="placeholder">{t("mail.decrypting")}</p> }.into_any()
                    } else if empty {
                        view! { <p class="placeholder">{t("mail.none")}</p> }.into_any()
                    } else if ctx.next_before.get().is_some() {
                        view! {
                            <button class="link load-more" on:click=move |_| {
                                if let Some(mb) = mailbox.get_untracked() { ctx.load_more(mb) }
                            }>{t("mail.load_more")}</button>
                        }.into_any()
                    } else {
                        ().into_any()
                    }
                }}
            </div>
        </section>
        <main class="reader">
            {move || match selected.get() {
                Some(id) => view! { <Reader id /> }.into_any(),
                None => view! {
                    <div class="placeholder center">
                        <span class="logo big" aria-hidden="true"></span>
                        <p>{t("mail.select")}</p>
                        <p class="muted small">{t("mail.decrypted_here")}</p>
                    </div>
                }.into_any(),
            }}
        </main>
    }
}

#[component]
fn MessageRow(row: Row, selected: Memo<Option<i64>>, outgoing: Memo<bool>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = row.meta.id;
    let mb = row.meta.mailbox_id;
    let seen = row.seen();
    let flagged = row.flagged();
    let sum = row.sum.clone();
    let who = move || {
        if outgoing.get() {
            let to: Vec<String> = sum.to.iter().map(|t| display_name(t)).collect();
            tf("mail.to_list", &[("list", &to.join(", "))])
        } else {
            display_name(&sum.from)
        }
    };

    let toggle_star = move |ev: leptos::ev::MouseEvent| {
        ev.stop_propagation();
        ev.prevent_default();
        let Some(s) = session() else { return };
        let req = if flagged {
            UpdateMessageRequest {
                remove_flags: vec![flag::FLAGGED.into()],
                ..Default::default()
            }
        } else {
            UpdateMessageRequest {
                add_flags: vec![flag::FLAGGED.into()],
                ..Default::default()
            }
        };
        spawn_local(async move {
            match s.update_message(id, &req).await {
                Ok(m) => ctx.update_row(m),
                Err(e) => ctx.api_error(e),
            }
        });
    };

    view! {
        <a
            href=format!("#/mail/{mb}/{id}")
            class="row"
            role="listitem"
            class:unread=!seen
            class:selected=move || selected.get() == Some(id)
        >
            <button class="star" class:on=flagged on:click=toggle_star title=t("mail.star") aria-label=t("mail.star")>
                {if flagged { "★" } else { "☆" }}
            </button>
            <div class="row-main">
                <div class="row-top">
                    <span class="from">{who}</span>
                    {row.sum.has_attachments.then(|| view! { <span class="clip" title=t("mail.has_attachments")>"📎"</span> })}
                    <span class="date">{short_date(row.sum.date)}</span>
                </div>
                <div class="subject">
                    {if row.sum.subject.is_empty() { t("mail.no_subject").to_string() } else { row.sum.subject.clone() }}
                </div>
                <div class="snippet">{row.sum.snippet.clone()}</div>
            </div>
        </a>
    }
}
