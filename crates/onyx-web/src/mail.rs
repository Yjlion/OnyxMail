use std::collections::HashSet;

use leptos::prelude::*;
use onyx_proto::{flag, role};

use crate::actions;
use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::menu::anchor_of;
use crate::reader::Reader;
use crate::search::IndexState;
use crate::state::{Ctx, Row, mailbox_label, sorted_mailboxes};
use crate::util::{self, display_name, short_date};

#[component]
pub fn MailPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let mailbox = Memo::new(move |_| ctx.mailbox_id());
    let selected = Memo::new(move |_| ctx.selected_msg());
    let indexed = Memo::new(move |_| ctx.search_state.with(IndexState::usable));
    // With the content index, a search covers all folders and stays while
    // its results are opened.
    let all_folders =
        Memo::new(move |_| indexed.get() && ctx.search.with(|q| !q.trim().is_empty()));

    // Load the list whenever the mailbox changes.
    Effect::new(move |_| {
        if let Some(mb) = mailbox.get() {
            if !all_folders.get_untracked() {
                ctx.search.set(String::new());
            }
            ctx.checked.set(HashSet::new());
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
        if let Some(mb) = mailbox.get_untracked() {
            actions::empty_folder(ctx, mb);
        }
    };

    view! {
        <section class="list">
            <header class="list-head">
                <h2>{title}</h2>
                <input
                    type="search"
                    class="search"
                    placeholder=move || if indexed.get() { t("search.placeholder") } else { t("mail.search") }
                    aria-label=move || if indexed.get() { t("search.placeholder") } else { t("mail.search") }
                    title=move || if indexed.get() { t("search.tips") } else { "" }
                    prop:value=move || ctx.search.get()
                    on:input=move |ev| ctx.search.set(util::input_value(&ev))
                />
                <Show when=move || is_trash.get() && ctx.rows.with(|r| !r.is_empty())>
                    <button class="link small danger" on:click=empty_trash><Icon name="empty" />{t("mail.empty")}</button>
                </Show>
            </header>
            <Show when=move || all_folders.get()>
                <SearchResults selected />
            </Show>
            <Show when=move || !all_folders.get()>
            <ListToolbar mailbox />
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
            </Show>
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

/// Select-all and actions on the ticked rows.
#[component]
fn ListToolbar(mailbox: Memo<Option<i64>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let n = Memo::new(move |_| ctx.checked.with(HashSet::len));
    let none = Signal::derive(move || n.get() == 0);
    let all_checked = move || {
        let n = n.get();
        n > 0 && ctx.rows.with(|r| r.len() == n)
    };
    let some_checked = move || {
        let n = n.get();
        n > 0 && ctx.rows.with(|r| r.len() != n)
    };
    let ids = move || {
        let mut v: Vec<i64> = ctx.checked.with_untracked(|c| c.iter().copied().collect());
        v.sort_unstable();
        v
    };
    let role = Memo::new(move |_| ctx.current_role());
    let toggle_all = move |_| {
        if all_checked() {
            ctx.checked.set(HashSet::new());
        } else {
            ctx.checked.set(
                ctx.rows
                    .with_untracked(|r| r.iter().map(|r| r.meta.id).collect()),
            );
        }
    };
    let other_folders = move || {
        let cur = mailbox.get();
        sorted_mailboxes(ctx.mailboxes.get())
            .into_iter()
            .filter(|m| Some(m.id) != cur && m.role.as_deref() != Some(role::DRAFTS))
            .collect::<Vec<_>>()
    };

    view! {
        <div class="toolbar list-tools" role="toolbar" aria-label=t("mail.list_actions")>
            <input
                type="checkbox"
                class="check-all"
                title=t("mail.select_all")
                aria-label=t("mail.select_all")
                prop:checked=all_checked
                prop:indeterminate=some_checked
                on:change=toggle_all
            />
            <span class="muted small count">
                {move || (n.get() > 0).then(|| tf("mail.n_selected", &[("n", &n.get().to_string())]))}
            </span>
            <span class="grow"></span>
            {move || {
                let r = role.get();
                let in_trash = r.as_deref() == Some(role::TRASH);
                let in_spam = r.as_deref() == Some(role::SPAM);
                let in_archive = r.as_deref() == Some(role::ARCHIVE);
                view! {
                    {(!in_archive && !in_trash).then(|| view! {
                        <IconButton name="archive" label=t("reader.archive") disabled=none
                            on_click=move |_| actions::move_to_role(ctx, ids(), role::ARCHIVE) />
                    })}
                    {if in_spam {
                        view! { <IconButton name="not-spam" label=t("reader.not_spam") disabled=none
                            on_click=move |_| actions::move_to_role(ctx, ids(), role::INBOX) /> }.into_any()
                    } else if !in_trash {
                        view! { <IconButton name="spam" label=t("reader.spam") disabled=none
                            on_click=move |_| actions::move_to_role(ctx, ids(), role::SPAM) /> }.into_any()
                    } else {
                        ().into_any()
                    }}
                    <IconButton
                        name="trash"
                        label=if in_trash || in_spam { t("reader.delete_forever") } else { t("reader.delete") }
                        class=if in_trash || in_spam { "danger" } else { "" }
                        disabled=none
                        on_click=move |_| actions::delete_msgs(ctx, ids())
                    />
                }
            }}
            <span class="sep"></span>
            <IconButton name="read" label=t("menu.mark_read") disabled=none
                on_click=move |_| actions::set_flag(ctx, ids(), flag::SEEN, true) />
            <IconButton name="unread" label=t("reader.mark_unread") disabled=none
                on_click=move |_| actions::set_flag(ctx, ids(), flag::SEEN, false) />
            <IconButton name="star" label=t("menu.star") disabled=none
                on_click=move |_| actions::set_flag(ctx, ids(), flag::FLAGGED, true) />
            <select
                class="move"
                title=t("reader.move_title")
                aria-label=t("reader.move_title")
                disabled=none
                on:change=move |ev| {
                    if let Ok(target) = util::input_value(&ev).parse::<i64>() {
                        actions::move_msgs(ctx, ids(), target);
                    }
                    event_target::<web_sys::HtmlSelectElement>(&ev).set_selected_index(0);
                }
            >
                <option value="" selected>{t("reader.move")}</option>
                {move || other_folders().into_iter().map(|m| {
                    view! { <option value=m.id.to_string()>{mailbox_label(&m)}</option> }
                }).collect_view()}
            </select>
        </div>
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
    let checked = Memo::new(move |_| ctx.checked.with(|c| c.contains(&id)));
    let dragging = RwSignal::new(false);

    let toggle_star = move |ev: leptos::ev::MouseEvent| {
        ev.stop_propagation();
        ev.prevent_default();
        actions::set_flag(ctx, vec![id], flag::FLAGGED, !flagged);
    };
    let toggle_check = move |ev: leptos::ev::MouseEvent| {
        ev.stop_propagation();
        // Shift-click extends from the last ticked row.
        let shift = ev.shift_key();
        ctx.checked.update(|c| {
            if shift && !c.is_empty() {
                ctx.rows.with_untracked(|rows| {
                    let pos = |x: i64| rows.iter().position(|r| r.meta.id == x);
                    let anchor = rows
                        .iter()
                        .rposition(|r| c.contains(&r.meta.id))
                        .or_else(|| pos(id));
                    if let (Some(a), Some(b)) = (anchor, pos(id)) {
                        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                        for r in &rows[lo..=hi] {
                            c.insert(r.meta.id);
                        }
                    }
                });
            } else if !c.remove(&id) {
                c.insert(id);
            }
        });
    };
    let open_menu = move |ev: leptos::ev::MouseEvent| {
        ev.prevent_default();
        let (x, y) = if ev.client_x() == 0 && ev.client_y() == 0 {
            anchor_of(&ev)
        } else {
            (ev.client_x(), ev.client_y())
        };
        actions::message_menu(ctx, id, x, y);
    };

    view! {
        <a
            href=format!("#/mail/{mb}/{id}")
            class="row"
            role="listitem"
            class:unread=!seen
            class:checked=checked
            class:dragging=dragging
            class:selected=move || selected.get() == Some(id)
            draggable="true"
            on:dragstart=move |ev| {
                dragging.set(true);
                actions::drag_start(ctx, id, &ev);
            }
            on:dragend=move |_| dragging.set(false)
            on:contextmenu=open_menu
        >
            <span class="row-side">
                <input
                    type="checkbox"
                    class="row-check"
                    aria-label=t("mail.select_row")
                    prop:checked=checked
                    on:click=toggle_check
                />
                <button class="star" class:on=flagged on:click=toggle_star title=t("mail.star") aria-label=t("mail.star") aria-pressed=if flagged { "true" } else { "false" }>
                    <Icon name="star" />
                </button>
            </span>
            <div class="row-main">
                <div class="row-top">
                    <span class="from">{who}</span>
                    {row.sum.has_attachments.then(|| view! { <span class="clip" title=t("mail.has_attachments")><Icon name="attach" /></span> })}
                    <span class="date">{short_date(row.sum.date)}</span>
                </div>
                <div class="subject">
                    {row.meta.flags.iter().filter(|f| !f.starts_with('\\') && !f.starts_with('$')).map(|l| view! { <span class="label-chip">{l.clone()}</span> }).collect_view()}
                    {if row.sum.subject.is_empty() { t("mail.no_subject").to_string() } else { row.sum.subject.clone() }}
                </div>
                <div class="snippet">{row.sum.snippet.clone()}</div>
            </div>
        </a>
    }
}

/// Content search results from all folders (the encrypted local index).
#[component]
fn SearchResults(selected: Memo<Option<i64>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let results = Memo::new(move |_| {
        ctx.search_rev.track();
        let q = ctx.search.get();
        let (hits, total) = crate::search::search(&ctx, &q);
        (hits, total)
    });
    let building = move || matches!(ctx.search_state.get(), IndexState::Building { .. });
    let folder = move |mb: i64| {
        ctx.mailbox_by_id(mb)
            .map(|m| mailbox_label(&m))
            .unwrap_or_default()
    };
    view! {
        <div class="search-head">
            <span>{move || tf("search.results", &[("n", &results.with(|r| r.1).to_string())])}</span>
            <Show when=building>
                <span class="muted small">{t("search.incomplete")}</span>
            </Show>
        </div>
        <div class="rows" role="list">
            {move || {
                let (hits, total) = results.get();
                if total == 0 {
                    return view! { <p class="placeholder">{t("search.no_results")}</p> }.into_any();
                }
                hits.iter().map(|h| {
                    let (id, mb) = (h.id, h.mailbox);
                    let subject = if h.subject.is_empty() { t("mail.no_subject").to_string() } else { h.subject.clone() };
                    view! {
                        <a href=format!("#/mail/{mb}/{id}") class="row hit" role="listitem"
                            class:selected=move || selected.get() == Some(id)>
                            <div class="row-main">
                                <div class="row-top">
                                    <span class="from">{display_name(&h.from)}</span>
                                    {h.has_attachments.then(|| view! { <span class="clip" title=t("mail.has_attachments")><Icon name="attach" /></span> })}
                                    <span class="chip">{folder(mb)}</span>
                                    <span class="date">{short_date(h.date)}</span>
                                </div>
                                <div class="subject">{subject}</div>
                                <div class="snippet">
                                    {h.snippet.iter().map(|(text, hit)| if *hit {
                                        view! { <mark>{text.clone()}</mark> }.into_any()
                                    } else {
                                        text.clone().into_any()
                                    }).collect_view()}
                                </div>
                            </div>
                        </a>
                    }
                }).collect_view().into_any()
            }}
            {move || (results.with(|r| r.1) > results.with(|r| r.0.len())).then(|| view! {
                <p class="placeholder small">{tf("search.more", &[("n", &results.with(|r| r.0.len()).to_string())])}</p>
            })}
        </div>
    }
}
