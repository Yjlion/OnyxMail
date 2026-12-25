use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

use crate::actions;
use crate::admin::AdminPage;
use crate::auth::{Login, Signup};
use crate::compose::Composer;
use crate::contacts::ContactsPage;
use crate::i18n::t;
use crate::icons::Icon;
use crate::mail::MailPage;
use crate::menu::{ContextMenu, anchor_of};
use crate::modal::ModalHost;
use crate::settings::SettingsPage;
use crate::state::{Ctx, Page, Route, mailbox_label, sorted_mailboxes};
use crate::util::{self, navigate};

#[component]
pub fn App() -> impl IntoView {
    let ctx = Ctx::new();
    provide_context(ctx);
    crate::prefs::init(&ctx);

    let on_hash = Closure::<dyn Fn()>::new(move || ctx.route.set(Route::parse(&util::hash())));
    let _ = util::window()
        .add_event_listener_with_callback("hashchange", on_hash.as_ref().unchecked_ref());
    crate::push::listen();
    on_hash.forget();
    crate::menu::install_closers(ctx);

    let page = Memo::new(move |_| ctx.page());

    // Everything below re-renders when the language changes, so views can
    // use plain `t("key")` lookups.
    move || {
        ctx.lang.track();
        view! {
            <Toast />
            <crate::scheduled::UndoToast />
            {move || match page.get() {
                Page::Signup(token) => view! { <Signup token /> }.into_any(),
                Page::Secure(token) => view! { <crate::secure::SecurePage token /> }.into_any(),
                Page::Login => view! { <Login /> }.into_any(),
                Page::Mail => view! { <Shell><MailPage /></Shell> }.into_any(),
                Page::Settings => view! { <Shell><SettingsPage /></Shell> }.into_any(),
                Page::Admin => view! { <Shell><AdminPage /></Shell> }.into_any(),
                Page::Contacts => view! { <Shell><ContactsPage /></Shell> }.into_any(),
                Page::Calendar => view! { <Shell><crate::calendar::CalendarPage /></Shell> }.into_any(),
                Page::Scheduled => view! { <Shell><crate::scheduled::ScheduledPage /></Shell> }.into_any(),
            }}
            <Show when=move || ctx.compose.with(Option::is_some)>
                <Composer />
            </Show>
            <ModalHost />
            <ContextMenu />
        }
    }
}

#[component]
fn Toast() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        ctx.toast.get().map(|(is_err, msg)| {
            view! {
                <div class="toast" class:error=is_err role="status" on:click=move |_| ctx.toast.set(None)>
                    {msg}
                </div>
            }
        })
    }
}

/// Sidebar + content area.
#[component]
fn Shell(children: Children) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let menu_open = RwSignal::new(false);
    let current = Memo::new(move |_| match ctx.route.get() {
        Route::Settings
        | Route::Admin
        | Route::Contacts
        | Route::Calendar
        | Route::Scheduled
        | Route::Secure(_) => None,
        _ => ctx.mailbox_id(),
    });
    let reading = Memo::new(move |_| ctx.selected_msg().is_some());

    let new_folder = move |_| actions::new_folder(ctx);
    // The folder messages are being dragged over.
    let drop_target = RwSignal::new(None::<i64>);

    view! {
        <div class="app" class:reading=reading class:menu-open=menu_open>
            <aside class="sidebar" on:click=move |_| menu_open.set(false)>
                <div class="brand">
                    <span class="logo" aria-hidden="true"></span>
                    "OnyxMail"
                </div>
                <button class="primary compose-btn" on:click=move |_| ctx.compose.set(Some(Default::default()))>
                    <Icon name="edit" />
                    {t("app.new_message")}
                </button>
                <nav class="mailboxes">
                    <For
                        each=move || sorted_mailboxes(ctx.mailboxes.get())
                        key=|m| (m.id, m.name.clone(), m.unread, m.total)
                        children=move |m| {
                            let id = m.id;
                            let label = mailbox_label(&m);
                            let unread = m.unread;
                            let role = m.role.clone().unwrap_or_else(|| "folder".into());
                            let icon = crate::icons::role_icon(m.role.as_deref());
                            // Drafts only hold drafts; nothing can be dropped there.
                            let droppable = m.role.as_deref() != Some(onyx_proto::role::DRAFTS);
                            let m2 = m.clone();
                            view! {
                                <a
                                    href=format!("#/mail/{id}")
                                    class=format!("mbox role-{role}")
                                    class:active=move || current.get() == Some(id)
                                    class:drop-target=move || drop_target.get() == Some(id)
                                    on:contextmenu=move |ev| {
                                        ev.prevent_default();
                                        ev.stop_propagation();
                                        let (x, y) = if ev.client_x() == 0 && ev.client_y() == 0 {
                                            anchor_of(&ev)
                                        } else {
                                            (ev.client_x(), ev.client_y())
                                        };
                                        actions::folder_menu(ctx, m2.clone(), x, y);
                                    }
                                    on:dragover=move |ev| {
                                        if !droppable { return; }
                                        ev.prevent_default();
                                        if let Some(dt) = ev.data_transfer() {
                                            let copy = ev.ctrl_key() || ev.alt_key() || ev.meta_key();
                                            dt.set_drop_effect(if copy { "copy" } else { "move" });
                                        }
                                        drop_target.set(Some(id));
                                    }
                                    on:dragleave=move |_| if drop_target.get_untracked() == Some(id) { drop_target.set(None) }
                                    on:drop=move |ev| {
                                        ev.prevent_default();
                                        drop_target.set(None);
                                        actions::drop_on_folder(ctx, id, &ev);
                                    }
                                >
                                    <Icon name=icon />
                                    <span class="name">{label}</span>
                                    {(unread > 0).then(|| view! { <span class="count">{unread}</span> })}
                                </a>
                            }
                        }
                    />
                    <a href="#/scheduled" class="mbox role-scheduled" class:active=move || matches!(ctx.route.get(), Route::Scheduled)>
                        <Icon name="clock" />
                        <span class="name">{t("scheduled.title")}</span>
                    </a>
                    <button class="link small" on:click=new_folder><Icon name="folder-plus" />{t("app.new_folder")}</button>
                </nav>
                <div class="account">
                    <div class="who" title=move || ctx.account.get().map(|a| a.fingerprint).unwrap_or_default()>
                        {move || ctx.account.get().map(|a| a.username).unwrap_or_default()}
                    </div>
                    <a href="#/calendar" class:active=move || matches!(ctx.route.get(), Route::Calendar)><Icon name="calendar" />{t("cal.calendar")}</a>
                    <a href="#/contacts" class:active=move || matches!(ctx.route.get(), Route::Contacts)><Icon name="contacts" />{t("contacts.title")}</a>
                    <a href="#/settings" class:active=move || matches!(ctx.route.get(), Route::Settings)><Icon name="settings" />{t("app.settings")}</a>
                    <Show when=move || ctx.account.with(|a| a.as_ref().is_some_and(|a| a.is_admin))>
                        <a href="#/admin" class:active=move || matches!(ctx.route.get(), Route::Admin)>{t("app.admin")}</a>
                    </Show>
                    <button class="link" on:click=move |_| ctx.logout()>{t("app.sign_out")}</button>
                </div>
            </aside>
            <div class="content">
                <button
                    class="menu-btn"
                    aria-label=t("app.folders")
                    on:click=move |ev| {
                        ev.stop_propagation();
                        menu_open.update(|v| *v = !*v)
                    }
                >
                    <Icon name="menu" />
                </button>
                {children()}
            </div>
        </div>
    }
}

/// Small helper used by views that need to go back to the current list.
pub fn back_to_list(ctx: &Ctx) {
    let mb = untrack(|| ctx.mailbox_id()).unwrap_or_default();
    navigate(&format!("#/mail/{mb}"));
}
