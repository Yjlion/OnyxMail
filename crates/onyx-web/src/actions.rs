//! Message and folder actions shared by the reader toolbar, the list
//! toolbar, context menus and drag and drop.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Session;
use onyx_proto::{Mailbox, UpdateMessageRequest, flag, role};

use crate::i18n::{t, tf};
use crate::menu::{Entry, MenuItem, open_menu};
use crate::message::{Parsed, parse};
use crate::pure::{escape_html, prefixed, quote, quote_html, reply_all_cc, text_to_html};
use crate::state::{Ctx, Draft, Modal, mailbox_label, session, sorted_mailboxes};
use crate::util::{self, long_date, navigate};

/// Close the reader if it shows one of `ids` (they are about to leave the list).
fn leave_reader_if_open(ctx: Ctx, ids: &[i64]) {
    let Some(open) = untrack(|| ctx.selected_msg()) else {
        return;
    };
    if !ids.contains(&open) {
        return;
    }
    if ids.len() == 1 {
        ctx.select_next_after(open);
    } else {
        let mb = untrack(|| ctx.mailbox_id()).unwrap_or_default();
        navigate(&format!("#/mail/{mb}"));
    }
}

fn after_bulk(ctx: Ctx, ids: &[i64]) {
    ctx.checked.update(|c| {
        for id in ids {
            c.remove(id);
        }
    });
    ctx.reload_mailboxes();
}

/// Move messages to the folder `target`.
pub fn move_msgs(ctx: Ctx, ids: Vec<i64>, target: i64) {
    let Some(s) = session() else { return };
    if ids.is_empty() {
        return;
    }
    leave_reader_if_open(ctx, &ids);
    spawn_local(async move {
        let req = UpdateMessageRequest {
            mailbox_id: Some(target),
            ..Default::default()
        };
        for &id in &ids {
            match s.update_message(id, &req).await {
                Ok(m) => ctx.update_row(m),
                Err(e) => {
                    ctx.api_error(e);
                    break;
                }
            }
        }
        after_bulk(ctx, &ids);
    });
}

/// Copy messages into the folder `target`.
pub fn copy_msgs(ctx: Ctx, ids: Vec<i64>, target: i64) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        let mut n = 0;
        for &id in &ids {
            match s.copy_message(id, target).await {
                Ok(_) => n += 1,
                Err(e) => {
                    ctx.api_error(e);
                    break;
                }
            }
        }
        if n > 0 {
            let name = ctx
                .mailbox_by_id(target)
                .map(|m| mailbox_label(&m))
                .unwrap_or_default();
            ctx.info(tf(
                "actions.copied",
                &[("n", &n.to_string()), ("folder", &name)],
            ));
        }
        ctx.reload_mailboxes();
    });
}

/// Move messages to the folder with a system role (archive, trash, ...).
pub fn move_to_role(ctx: Ctx, ids: Vec<i64>, r: &'static str) {
    if let Some(m) = ctx.mailbox_by_role(r) {
        move_msgs(ctx, ids, m.id);
    }
}

/// Move to Trash, or delete for good when already in Trash or Spam.
pub fn delete_msgs(ctx: Ctx, ids: Vec<i64>) {
    let r = untrack(|| ctx.current_role());
    if matches!(r.as_deref(), Some(role::TRASH) | Some(role::SPAM)) {
        delete_forever(ctx, ids);
    } else {
        move_to_role(ctx, ids, role::TRASH);
    }
}

/// Delete messages for good, after asking.
pub fn delete_forever(ctx: Ctx, ids: Vec<i64>) {
    if ids.is_empty() {
        return;
    }
    let msg = if ids.len() == 1 {
        t("reader.delete_confirm").to_string()
    } else {
        tf("actions.delete_n_confirm", &[("n", &ids.len().to_string())])
    };
    if !util::confirm(&msg) {
        return;
    }
    let Some(s) = session() else { return };
    leave_reader_if_open(ctx, &ids);
    spawn_local(async move {
        for &id in &ids {
            match s.delete_message(id).await {
                Ok(()) => ctx.remove_row(id),
                Err(e) => {
                    ctx.api_error(e);
                    break;
                }
            }
        }
        after_bulk(ctx, &ids);
    });
}

/// Add or remove a flag (seen, flagged) on messages.
pub fn set_flag(ctx: Ctx, ids: Vec<i64>, f: &'static str, on: bool) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        let mut req = UpdateMessageRequest::default();
        if on {
            req.add_flags.push(f.into());
        } else {
            req.remove_flags.push(f.into());
        }
        for &id in &ids {
            match s.update_message(id, &req).await {
                Ok(m) => ctx.update_row(m),
                Err(e) => {
                    ctx.api_error(e);
                    break;
                }
            }
        }
        if f == flag::SEEN {
            ctx.reload_mailboxes();
        }
    });
}

/// Fetch, decrypt and parse a message.
pub async fn load_parsed(
    s: &Session,
    id: i64,
    received_at: i64,
) -> Result<Parsed, onyx_client::Error> {
    let raw = s.fetch_raw(id).await?;
    let decrypt = |ct: &[u8]| onyx_crypto::message::decrypt(s.private_key(), ct).ok();
    Ok(parse(raw, received_at, &decrypt))
}

/// The draft for replying to (`reply`, `all`), forwarding (`forward`) or
/// editing (`edit`) the message `p`.
pub fn reply_draft(ctx: Ctx, id: i64, p: &Parsed, kind: &str) -> Draft {
    let mut me: Vec<String> = ctx
        .account
        .get_untracked()
        .map(|a| a.addresses.iter().map(|x| x.to_lowercase()).collect())
        .unwrap_or_default();
    me.extend(crate::masked::sendable(ctx));
    let primary_addr = ctx
        .account
        .get_untracked()
        .map(|a| a.username.to_lowercase())
        .unwrap_or_default();
    // Answer from the address the message was sent to (an alias or a
    // masked address), or for a draft, the one it was written from.
    let from = if kind == "edit" {
        Some(crate::pure::bare_addr(&p.from).to_lowercase())
    } else {
        p.to.iter()
            .chain(p.cc.iter())
            .map(|a| crate::pure::bare_addr(a).to_lowercase())
            .find(|a| me.contains(a))
    }
    .filter(|a| me.contains(a) && *a != primary_addr);
    let outgoing =
        untrack(|| ctx.current_role()).is_some_and(|r| r == role::SENT || r == role::DRAFTS);
    // The original as HTML, for a rich-text reply or forward.
    let original_html = || match &p.html {
        Some(h) => onyx_client::html::sanitize_quoted(h),
        None => text_to_html(&p.text),
    };
    let attachments = || {
        p.attachments
            .iter()
            .map(|a| (a.name.clone(), a.ctype.clone(), a.data.clone()))
            .collect()
    };
    match kind {
        "edit" => Draft {
            from,
            ..crate::compose::draft_from_parts(
                p.to.clone(),
                p.cc.clone(),
                p.subject.clone(),
                p.text.clone(),
                p.html.clone(),
                attachments(),
                id,
            )
        },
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
                attachments: attachments(),
                from,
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
                from,
                ..Default::default()
            }
        }
    }
}

/// Open the composer with a reply/forward of a message that is not open.
pub fn compose_from_id(ctx: Ctx, id: i64, kind: &'static str) {
    let Some(s) = session() else { return };
    let received_at = ctx
        .rows
        .with_untracked(|r| r.iter().find(|r| r.meta.id == id).map(|r| r.sum.date))
        .unwrap_or(0);
    spawn_local(async move {
        match load_parsed(&s, id, received_at).await {
            Ok(p) => ctx.compose.set(Some(reply_draft(ctx, id, &p, kind))),
            Err(e) => ctx.api_error(e),
        }
    });
}

/// The ids an action on the row `id` applies to: all checked rows when `id`
/// is one of them, otherwise just `id`.
pub fn targets(ctx: Ctx, id: i64) -> Vec<i64> {
    ctx.checked.with_untracked(|c| {
        if c.contains(&id) {
            let mut v: Vec<i64> = c.iter().copied().collect();
            v.sort_unstable();
            v
        } else {
            vec![id]
        }
    })
}

/// "Move to" submenu entries: every folder but the current one and Drafts.
fn folder_entries(ctx: Ctx, ids: &[i64], copy: bool) -> Vec<Entry> {
    let cur = untrack(|| ctx.mailbox_id());
    sorted_mailboxes(ctx.mailboxes.get_untracked())
        .into_iter()
        .filter(|m| Some(m.id) != cur && m.role.as_deref() != Some(role::DRAFTS))
        .map(|m| {
            let ids = ids.to_vec();
            let target = m.id;
            Entry::Item(MenuItem::new(
                mailbox_label(&m),
                crate::icons::role_icon(m.role.as_deref()),
                move || {
                    if copy {
                        copy_msgs(ctx, ids.clone(), target)
                    } else {
                        move_msgs(ctx, ids.clone(), target)
                    }
                },
            ))
        })
        .collect()
}

/// Context menu for a message row (or for all checked rows).
pub fn message_menu(ctx: Ctx, id: i64, x: i32, y: i32) {
    let ids = targets(ctx, id);
    let single = ids.len() == 1;
    let rows: Vec<_> = ctx.rows.with_untracked(|r| {
        r.iter()
            .filter(|r| ids.contains(&r.meta.id))
            .cloned()
            .collect()
    });
    let any_unread = rows.iter().any(|r| !r.seen());
    let any_unflagged = rows.iter().any(|r| !r.flagged());
    let r = untrack(|| ctx.current_role());
    let in_trash = r.as_deref() == Some(role::TRASH);
    let in_spam = r.as_deref() == Some(role::SPAM);
    let in_archive = r.as_deref() == Some(role::ARCHIVE);
    let mb = untrack(|| ctx.mailbox_id()).unwrap_or_default();
    let sender = rows.first().map(|r| r.sum.from.clone()).unwrap_or_default();

    let mut e = Vec::new();
    if single {
        e.push(Entry::Item(MenuItem::new(
            t("menu.open"),
            "read",
            move || navigate(&format!("#/mail/{mb}/{id}")),
        )));
        e.push(Entry::Item(MenuItem::new(
            t("reader.reply"),
            "reply",
            move || compose_from_id(ctx, id, "reply"),
        )));
        e.push(Entry::Item(MenuItem::new(
            t("reader.reply_all"),
            "reply-all",
            move || compose_from_id(ctx, id, "all"),
        )));
        e.push(Entry::Item(MenuItem::new(
            t("reader.forward"),
            "forward",
            move || compose_from_id(ctx, id, "forward"),
        )));
        e.push(Entry::Sep);
    }
    {
        let ids = ids.clone();
        e.push(Entry::Item(if any_unread {
            MenuItem::new(t("menu.mark_read"), "read", move || {
                set_flag(ctx, ids.clone(), flag::SEEN, true)
            })
        } else {
            MenuItem::new(t("reader.mark_unread"), "unread", move || {
                set_flag(ctx, ids.clone(), flag::SEEN, false)
            })
        }));
    }
    {
        let ids = ids.clone();
        e.push(Entry::Item(MenuItem::new(
            if any_unflagged {
                t("menu.star")
            } else {
                t("menu.unstar")
            },
            "star",
            move || set_flag(ctx, ids.clone(), flag::FLAGGED, any_unflagged),
        )));
    }
    e.push(Entry::Sep);
    e.push(Entry::Item(
        MenuItem::new(t("reader.move"), "move", || {}).with_sub(folder_entries(ctx, &ids, false)),
    ));
    e.push(Entry::Item(
        MenuItem::new(t("menu.copy_to"), "copy", || {}).with_sub(folder_entries(ctx, &ids, true)),
    ));
    if !in_archive && !in_trash {
        let ids = ids.clone();
        e.push(Entry::Item(MenuItem::new(
            t("reader.archive"),
            "archive",
            move || move_to_role(ctx, ids.clone(), role::ARCHIVE),
        )));
    }
    if in_spam {
        let ids = ids.clone();
        e.push(Entry::Item(MenuItem::new(
            t("reader.not_spam"),
            "not-spam",
            move || move_to_role(ctx, ids.clone(), role::INBOX),
        )));
    } else if !in_trash {
        let ids = ids.clone();
        e.push(Entry::Item(MenuItem::new(
            t("reader.spam"),
            "spam",
            move || move_to_role(ctx, ids.clone(), role::SPAM),
        )));
    }
    {
        let ids = ids.clone();
        let label = if in_trash || in_spam {
            t("reader.delete_forever")
        } else {
            t("reader.delete")
        };
        e.push(Entry::Item(
            MenuItem::new(label, "trash", move || delete_msgs(ctx, ids.clone())).danger(),
        ));
    }
    if single {
        e.push(Entry::Sep);
        if !sender.is_empty() && !outgoing_folder(&r) {
            crate::contacts::sender_menu_entries(ctx, &sender, &mut e);
        }
        e.push(Entry::Item(MenuItem::new(
            t("menu.view_source"),
            "source",
            move || ctx.modal.set(Some(Modal::Source(id))),
        )));
        e.push(Entry::Item(MenuItem::new(
            t("menu.details"),
            "info",
            move || ctx.modal.set(Some(Modal::Details(id))),
        )));
    }
    open_menu(ctx, x, y, e);
}

fn outgoing_folder(r: &Option<String>) -> bool {
    matches!(r.as_deref(), Some(role::SENT) | Some(role::DRAFTS))
}

/// Ask for a name and create a folder.
pub fn new_folder(ctx: Ctx) {
    let Some(name) = util::prompt(t("app.new_folder_prompt"), "") else {
        return;
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        return;
    }
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.create_mailbox(&name).await {
            Ok(m) => ctx.mailboxes.set(m),
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Ask for a new name and rename a custom folder.
pub fn rename_folder(ctx: Ctx, id: i64, name: &str) {
    let Some(new) = util::prompt(t("settings.rename_folder"), name) else {
        return;
    };
    let new = new.trim().to_string();
    if new.is_empty() || new == name {
        return;
    }
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.rename_mailbox(id, &new).await {
            Ok(m) => ctx.mailboxes.set(m),
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Delete a custom folder, after asking.
pub fn delete_folder(ctx: Ctx, id: i64, name: &str) {
    if !util::confirm(&tf("settings.delete_folder", &[("name", name)])) {
        return;
    }
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.delete_mailbox(id).await {
            Ok(m) => {
                ctx.mailboxes.set(m);
                if untrack(|| ctx.mailbox_id()) == Some(id) {
                    navigate("#/mail");
                }
            }
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Every message id in a folder, with its flags (walks all pages).
async fn all_in_folder(s: &Session, mb: i64) -> Result<Vec<(i64, bool)>, onyx_client::Error> {
    let mut out = Vec::new();
    let mut before = None;
    loop {
        let page = s.list_messages(mb, before, 500).await?;
        out.extend(
            page.messages
                .iter()
                .map(|m| (m.id, m.flags.iter().any(|f| f == flag::SEEN))),
        );
        match page.next_before_uid {
            Some(b) if !page.messages.is_empty() => before = Some(b),
            _ => break,
        }
    }
    Ok(out)
}

/// Mark every message in a folder as read.
pub fn mark_folder_read(ctx: Ctx, mb: i64) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        let ids = match all_in_folder(&s, mb).await {
            Ok(v) => v,
            Err(e) => return ctx.api_error(e),
        };
        let req = UpdateMessageRequest {
            add_flags: vec![flag::SEEN.into()],
            ..Default::default()
        };
        for (id, seen) in ids {
            if seen {
                continue;
            }
            match s.update_message(id, &req).await {
                Ok(m) => ctx.update_row(m),
                Err(e) => return ctx.api_error(e),
            }
        }
        ctx.reload_mailboxes();
    });
}

/// Delete every message in a folder for good, after asking.
pub fn empty_folder(ctx: Ctx, mb: i64) {
    if !util::confirm(t("mail.empty_confirm")) {
        return;
    }
    let Some(s) = session() else { return };
    spawn_local(async move {
        let ids = match all_in_folder(&s, mb).await {
            Ok(v) => v,
            Err(e) => return ctx.api_error(e),
        };
        for (id, _) in ids {
            if let Err(e) = s.delete_message(id).await {
                ctx.api_error(e);
                break;
            }
            ctx.remove_row(id);
        }
        if untrack(|| ctx.mailbox_id()) == Some(mb) {
            ctx.load_list(mb, false);
        }
        ctx.reload_mailboxes();
    });
}

/// Context menu for a folder in the sidebar.
pub fn folder_menu(ctx: Ctx, m: Mailbox, x: i32, y: i32) {
    let id = m.id;
    let mut e = vec![Entry::Item(MenuItem::new(
        t("menu.open"),
        "folder",
        move || navigate(&format!("#/mail/{id}")),
    ))];
    if m.unread > 0 {
        e.push(Entry::Item(MenuItem::new(
            t("menu.mark_all_read"),
            "read",
            move || mark_folder_read(ctx, id),
        )));
    }
    if matches!(m.role.as_deref(), Some(role::TRASH) | Some(role::SPAM)) && m.total > 0 {
        e.push(Entry::Item(
            MenuItem::new(t("mail.empty"), "empty", move || empty_folder(ctx, id)).danger(),
        ));
    }
    if m.role.is_none() {
        let (n1, n2) = (m.name.clone(), m.name.clone());
        e.push(Entry::Sep);
        e.push(Entry::Item(MenuItem::new(
            t("settings.rename"),
            "rename",
            move || rename_folder(ctx, id, &n1),
        )));
        e.push(Entry::Item(
            MenuItem::new(t("settings.delete"), "trash", move || {
                delete_folder(ctx, id, &n2)
            })
            .danger(),
        ));
    }
    e.push(Entry::Sep);
    e.push(Entry::Item(MenuItem::new(
        t("app.new_folder"),
        "folder-plus",
        move || new_folder(ctx),
    )));
    open_menu(ctx, x, y, e);
}

/// MIME type used to drag messages onto folders.
pub const DRAG_TYPE: &str = "application/x-onyx-messages";

/// Start dragging the row `id` (and the other checked rows, if it is one).
pub fn drag_start(ctx: Ctx, id: i64, ev: &web_sys::DragEvent) {
    let Some(dt) = ev.data_transfer() else { return };
    let ids = targets(ctx, id);
    let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    let _ = dt.set_data(DRAG_TYPE, &list);
    let _ = dt.set_data("text/plain", &list);
    dt.set_effect_allowed("copyMove");
    if ids.len() > 1 {
        // A small badge instead of the row as drag image.
        if let Some(doc) = util::window().document()
            && let Ok(el) = doc.create_element("div")
        {
            el.set_class_name("drag-badge");
            el.set_text_content(Some(&tf(
                "actions.n_messages",
                &[("n", &ids.len().to_string())],
            )));
            if let Some(body) = doc.body() {
                let _ = body.append_child(&el);
                dt.set_drag_image(&el, 10, 10);
                let el2 = el.clone();
                spawn_local(async move {
                    util::sleep(0).await;
                    el2.remove();
                });
            }
        }
    }
}

/// Handle messages dropped on the folder `target`: move, or copy with Ctrl/Alt.
pub fn drop_on_folder(ctx: Ctx, target: i64, ev: &web_sys::DragEvent) {
    let Some(dt) = ev.data_transfer() else { return };
    let Ok(list) = dt.get_data(DRAG_TYPE) else {
        return;
    };
    let ids: Vec<i64> = list.split(',').filter_map(|s| s.parse().ok()).collect();
    if ids.is_empty() {
        return;
    }
    if ev.ctrl_key() || ev.alt_key() || ev.meta_key() {
        copy_msgs(ctx, ids, target);
    } else if untrack(|| ctx.mailbox_id()) != Some(target) {
        move_msgs(ctx, ids, target);
    }
}
