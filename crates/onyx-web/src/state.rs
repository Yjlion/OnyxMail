use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Session;
use onyx_crypto::message::Summary;
use onyx_proto::{Account, Mailbox, MessageMeta, Prefs, flag, role};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

use crate::i18n::{Lang, t};
use crate::util::{self, navigate};

thread_local! {
    /// The logged-in session, including the unlocked private key. Memory only.
    static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) };
    static EVENTS: RefCell<Option<web_sys::EventSource>> = const { RefCell::new(None) };
    static REFRESH_PENDING: Cell<bool> = const { Cell::new(false) };
    static LIST_GEN: Cell<u64> = const { Cell::new(0) };
}

pub fn session() -> Option<Session> {
    SESSION.with(|s| s.borrow().clone())
}

pub fn with_session_mut<R>(f: impl FnOnce(&mut Session) -> R) -> Option<R> {
    SESSION.with(|s| s.borrow_mut().as_mut().map(f))
}

pub const PAGE: u32 = 50;

pub use crate::pure::Route;

/// Coarse page selector, so that changing the selected message does not
/// re-mount the whole UI.
#[derive(Clone, Debug, PartialEq)]
pub enum Page {
    Login,
    Signup(String),
    Mail,
    Settings,
    Admin,
    Contacts,
    Calendar,
    Scheduled,
    Secure(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub meta: MessageMeta,
    pub sum: Summary,
}

impl Row {
    pub fn seen(&self) -> bool {
        self.meta.flags.iter().any(|f| f == flag::SEEN)
    }
    pub fn flagged(&self) -> bool {
        self.meta.flags.iter().any(|f| f == flag::FLAGGED)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Draft {
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    /// Plain-text body.
    pub body: String,
    /// Rich-text body (sanitized HTML), when the draft has one. Replies and
    /// forwards fill in both; the composer uses whichever mode is active.
    pub html: Option<String>,
    pub in_reply_to: Option<String>,
    pub attachments: Vec<(String, String, Arc<Vec<u8>>)>,
    /// The stored draft this was opened from (replaced on save, removed on send).
    pub draft_id: Option<i64>,
    /// Send from this address (an alias or masked address) instead of the
    /// account's own.
    pub from: Option<String>,
}

/// A dialog shown over the app.
#[derive(Clone, Debug, PartialEq)]
pub enum Modal {
    /// The raw source of a message.
    Source(i64),
    /// All headers and the authentication results of a message.
    Details(i64),
}

#[derive(Clone, Copy)]
pub struct Ctx {
    pub account: RwSignal<Option<Account>>,
    pub route: RwSignal<Route>,
    pub mailboxes: RwSignal<Vec<Mailbox>>,
    pub rows: RwSignal<Vec<Row>>,
    pub next_before: RwSignal<Option<u32>>,
    pub list_loading: RwSignal<bool>,
    pub compose: RwSignal<Option<Draft>>,
    pub toast: RwSignal<Option<(bool, String)>>,
    /// A sent message held for the undo delay.
    pub undo: RwSignal<Option<crate::scheduled::Undo>>,
    pub search: RwSignal<String>,
    /// Bumped after a background refresh so open views can reload.
    pub tick: RwSignal<u64>,
    /// UI language; the whole app re-renders when it changes.
    pub lang: RwSignal<Lang>,
    pub prefs: RwSignal<Prefs>,
    /// Rows ticked in the message list (bulk actions, dragging).
    pub checked: RwSignal<HashSet<i64>>,
    /// The open context menu.
    pub menu: RwSignal<Option<crate::menu::Menu>, LocalStorage>,
    pub modal: RwSignal<Option<Modal>>,
    /// The decrypted address book.
    pub contacts: RwSignal<Vec<onyx_client::ContactEntry>>,
    /// Senders always accepted (`name@example.com`, `@example.com`).
    pub allow_list: RwSignal<Vec<String>>,
    /// Masked email addresses, labels decrypted.
    pub masked: RwSignal<Vec<onyx_client::MaskedEntry>>,
    /// Content search index on this device.
    pub search_state: RwSignal<crate::search::IndexState>,
    /// Bumped whenever the search index changes.
    pub search_rev: RwSignal<u64>,
    pub cal: crate::calendar::CalState,
}

impl Ctx {
    pub fn new() -> Self {
        Self {
            account: RwSignal::new(None),
            route: RwSignal::new(Route::parse(&util::hash())),
            mailboxes: RwSignal::new(Vec::new()),
            rows: RwSignal::new(Vec::new()),
            next_before: RwSignal::new(None),
            list_loading: RwSignal::new(false),
            compose: RwSignal::new(None),
            toast: RwSignal::new(None),
            undo: RwSignal::new(None),
            search: RwSignal::new(String::new()),
            tick: RwSignal::new(0),
            lang: RwSignal::new(Lang::default()),
            prefs: RwSignal::new(Prefs::default()),
            checked: RwSignal::new(HashSet::new()),
            menu: RwSignal::new_local(None),
            modal: RwSignal::new(None),
            contacts: RwSignal::new(Vec::new()),
            allow_list: RwSignal::new(Vec::new()),
            masked: RwSignal::new(Vec::new()),
            search_state: RwSignal::new(crate::search::IndexState::Off),
            search_rev: RwSignal::new(0),
            cal: crate::calendar::CalState::new(),
        }
    }

    pub fn page(&self) -> Page {
        match self.route.get() {
            Route::Signup(t) => Page::Signup(t),
            // Opened by people without an account; works signed in too.
            Route::Secure(t) => Page::Secure(t),
            _ if self.account.with(Option::is_none) => Page::Login,
            Route::Login => Page::Mail,
            Route::Settings => Page::Settings,
            Route::Admin => Page::Admin,
            Route::Contacts => Page::Contacts,
            Route::Calendar => Page::Calendar,
            Route::Scheduled => Page::Scheduled,
            Route::Mail { .. } => Page::Mail,
        }
    }

    pub fn info(&self, msg: impl Into<String>) {
        self.show_toast(false, msg.into());
    }

    pub fn error(&self, e: impl std::fmt::Display) {
        self.show_toast(true, e.to_string());
    }

    fn show_toast(&self, is_err: bool, msg: String) {
        let toast = self.toast;
        toast.set(Some((is_err, msg.clone())));
        spawn_local(async move {
            util::sleep(if is_err { 8000 } else { 4000 }).await;
            if toast.with_untracked(|t| t.as_ref().map(|t| &t.1) == Some(&msg)) {
                toast.set(None);
            }
        });
    }

    /// Report an API error; logs out locally if the session expired.
    pub fn api_error(&self, e: onyx_client::Error) {
        if e.is_unauthorized() {
            self.drop_session();
            self.error(t("app.session_expired"));
        } else {
            self.error(e);
        }
    }

    pub fn mailbox_id(&self) -> Option<i64> {
        match self.route.get() {
            Route::Mail {
                mailbox: Some(m), ..
            } => Some(m),
            _ => self.mailbox_by_role(role::INBOX).map(|m| m.id),
        }
    }

    pub fn selected_msg(&self) -> Option<i64> {
        match self.route.get() {
            Route::Mail { msg, .. } => msg,
            _ => None,
        }
    }

    /// The role of the mailbox being shown (`None` for custom folders).
    pub fn current_role(&self) -> Option<String> {
        self.mailbox_id()
            .and_then(|m| self.mailbox_by_id(m))
            .and_then(|m| m.role)
    }

    pub fn mailbox_by_role(&self, r: &str) -> Option<Mailbox> {
        self.mailboxes
            .with(|m| m.iter().find(|m| m.role.as_deref() == Some(r)).cloned())
    }

    pub fn mailbox_by_id(&self, id: i64) -> Option<Mailbox> {
        self.mailboxes
            .with(|m| m.iter().find(|m| m.id == id).cloned())
    }

    pub fn start_session(&self, s: Session) {
        let account = s.account.clone();
        SESSION.with(|cell| *cell.borrow_mut() = Some(s));
        crate::prefs::adopt_account(self, &account.prefs);
        self.account.set(Some(account));
        self.reload_mailboxes();
        crate::contacts::reload(*self);
        crate::masked::reload(*self);
        crate::search::start(*self);
        crate::filters::run_soon(*self);
        crate::push::renew();
        crate::calendar::watch_reminders(*self);
        self.open_events();
        if matches!(self.route.get_untracked(), Route::Signup(_) | Route::Login) {
            navigate("#/mail");
        }
    }

    pub fn drop_session(&self) {
        EVENTS.with(|e| {
            if let Some(es) = e.borrow_mut().take() {
                es.close();
            }
        });
        crate::search::stop(*self);
        SESSION.with(|cell| *cell.borrow_mut() = None);
        self.account.set(None);
        self.mailboxes.set(Vec::new());
        self.rows.set(Vec::new());
        self.compose.set(None);
        self.checked.set(HashSet::new());
        self.menu.set(None);
        self.modal.set(None);
        self.contacts.set(Vec::new());
        self.allow_list.set(Vec::new());
        self.masked.set(Vec::new());
        self.cal.clear();
    }

    pub fn logout(&self) {
        let ctx = *self;
        let s = session();
        ctx.drop_session();
        navigate("#/login");
        if let Some(s) = s {
            spawn_local(async move {
                crate::push::sign_out(&s).await;
                let _ = s.logout().await;
            });
        }
    }

    pub fn reload_mailboxes(&self) {
        let ctx = *self;
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.mailboxes().await {
                Ok(m) => ctx.mailboxes.set(m),
                Err(e) => ctx.api_error(e),
            }
        });
    }

    /// Load the first page of `mailbox` (or reload as many rows as are
    /// currently shown, when `keep` is set).
    pub fn load_list(&self, mailbox: i64, keep: bool) {
        let ctx = *self;
        let Some(s) = session() else { return };
        let gen_ = LIST_GEN.with(|g| {
            g.set(g.get() + 1);
            g.get()
        });
        let limit = if keep {
            (self.rows.with_untracked(Vec::len) as u32).clamp(PAGE, 500)
        } else {
            ctx.rows.set(Vec::new());
            PAGE
        };
        ctx.list_loading.set(true);
        spawn_local(async move {
            let res = s.list_messages(mailbox, None, limit).await;
            if LIST_GEN.with(Cell::get) != gen_ {
                return; // superseded
            }
            ctx.list_loading.set(false);
            match res {
                Ok(list) => {
                    ctx.rows.set(decrypt_rows(&s, list.messages));
                    ctx.next_before.set(list.next_before_uid);
                }
                Err(e) => ctx.api_error(e),
            }
        });
    }

    pub fn load_more(&self, mailbox: i64) {
        let ctx = *self;
        let Some(s) = session() else { return };
        let Some(before) = self.next_before.get_untracked() else {
            return;
        };
        let gen_ = LIST_GEN.with(Cell::get);
        ctx.list_loading.set(true);
        spawn_local(async move {
            let res = s.list_messages(mailbox, Some(before), PAGE).await;
            if LIST_GEN.with(Cell::get) != gen_ {
                return;
            }
            ctx.list_loading.set(false);
            match res {
                Ok(list) => {
                    let more = decrypt_rows(&s, list.messages);
                    ctx.rows.update(|r| r.extend(more));
                    ctx.next_before.set(list.next_before_uid);
                }
                Err(e) => ctx.api_error(e),
            }
        });
    }

    /// Re-fetch mailboxes and the visible list after a server event.
    pub fn refresh_soon(&self) {
        if REFRESH_PENDING.with(|p| p.replace(true)) {
            return;
        }
        let ctx = *self;
        spawn_local(async move {
            util::sleep(300).await;
            REFRESH_PENDING.with(|p| p.set(false));
            if ctx.account.get_untracked().is_none() {
                return;
            }
            ctx.reload_mailboxes();
            crate::search::sync_soon(ctx);
            crate::filters::run_soon(ctx);
            if matches!(ctx.route.get_untracked(), Route::Contacts) {
                crate::contacts::reload(ctx);
            } else if let Some(mb) = ctx.mailbox_id_untracked() {
                ctx.load_list(mb, true);
            }
            ctx.tick.update(|t| *t += 1);
        });
    }

    fn mailbox_id_untracked(&self) -> Option<i64> {
        untrack(|| self.mailbox_id())
    }

    fn open_events(&self) {
        let Some(s) = session() else { return };
        let Ok(es) = web_sys::EventSource::new(&s.events_url()) else {
            return;
        };
        let ctx = *self;
        let on_msg = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |_| {
            ctx.refresh_soon();
        });
        // The server sends named `change` events; `onmessage` only sees unnamed ones.
        let _ = es.add_event_listener_with_callback("change", on_msg.as_ref().unchecked_ref());
        es.set_onmessage(Some(on_msg.as_ref().unchecked_ref()));
        on_msg.forget();
        EVENTS.with(|e| {
            if let Some(old) = e.borrow_mut().replace(es) {
                old.close();
            }
        });
    }

    /// Replace a row in the list after the server returned updated metadata.
    pub fn update_row(&self, meta: MessageMeta) {
        let current = untrack(|| self.mailbox_id());
        self.rows.update(|rows| {
            if Some(meta.mailbox_id) != current {
                rows.retain(|r| r.meta.id != meta.id);
                self.checked.update(|c| {
                    c.remove(&meta.id);
                });
            } else if let Some(r) = rows.iter_mut().find(|r| r.meta.id == meta.id) {
                r.meta = meta;
            }
        });
    }

    pub fn remove_row(&self, id: i64) {
        self.rows.update(|rows| rows.retain(|r| r.meta.id != id));
        self.checked.update(|c| {
            c.remove(&id);
        });
    }

    /// Route to the message after `id` in the list (or close the reader).
    pub fn select_next_after(&self, id: i64) {
        let next = self.rows.with_untracked(|rows| {
            let pos = rows.iter().position(|r| r.meta.id == id)?;
            rows.get(pos + 1)
                .or_else(|| pos.checked_sub(1).and_then(|p| rows.get(p)))
                .map(|r| r.meta.id)
        });
        let mb = untrack(|| self.mailbox_id()).unwrap_or_default();
        match next {
            Some(n) => navigate(&format!("#/mail/{mb}/{n}")),
            None => navigate(&format!("#/mail/{mb}")),
        }
    }
}

fn decrypt_rows(s: &Session, metas: Vec<MessageMeta>) -> Vec<Row> {
    metas
        .into_iter()
        .map(|meta| {
            let sum = s.decrypt_summary(&meta).unwrap_or_else(|_| Summary {
                subject: t("app.could_not_decrypt").into(),
                date: meta.received_at,
                ..Default::default()
            });
            Row { meta, sum }
        })
        .collect()
}

/// Display order for mailboxes: system folders first, then custom ones.
pub fn sorted_mailboxes(mut m: Vec<Mailbox>) -> Vec<Mailbox> {
    let rank = |b: &Mailbox| match b.role.as_deref() {
        Some(role::INBOX) => 0,
        Some(role::DRAFTS) => 1,
        Some(role::SENT) => 2,
        Some(role::ARCHIVE) => 3,
        Some(role::SPAM) => 4,
        Some(role::TRASH) => 5,
        _ => 10,
    };
    m.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    m
}

/// Name shown for a mailbox: system folders in the UI language.
pub fn mailbox_label(m: &Mailbox) -> String {
    let key = match m.role.as_deref() {
        Some(role::INBOX) => "mbox.inbox",
        Some(role::SENT) => "mbox.sent",
        Some(role::DRAFTS) => "mbox.drafts",
        Some(role::TRASH) => "mbox.trash",
        Some(role::SPAM) => "mbox.spam",
        Some(role::ARCHIVE) => "mbox.archive",
        _ => return m.name.clone(),
    };
    t(key).into()
}
