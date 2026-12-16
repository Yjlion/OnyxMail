use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

use crate::admin::AdminPage;
use crate::auth::{Login, Signup};
use crate::compose::Composer;
use crate::i18n::t;
use crate::mail::MailPage;
use crate::settings::SettingsPage;
use crate::state::{Ctx, Page, Route, mailbox_label, session, sorted_mailboxes};
use crate::util::{self, navigate};

#[component]
pub fn App() -> impl IntoView {
    let ctx = Ctx::new();
    provide_context(ctx);
    crate::prefs::init(&ctx);

    let on_hash = Closure::<dyn Fn()>::new(move || ctx.route.set(Route::parse(&util::hash())));
    let _ = util::window()
        .add_event_listener_with_callback("hashchange", on_hash.as_ref().unchecked_ref());
    on_hash.forget();

    let page = Memo::new(move |_| ctx.page());

    // Everything below re-renders when the language changes, so views can
    // use plain `t("key")` lookups.
    move || {
        ctx.lang.track();
        view! {
            <Toast />
            {move || match page.get() {
                Page::Signup(token) => view! { <Signup token /> }.into_any(),
                Page::Login => view! { <Login /> }.into_any(),
                Page::Mail => view! { <Shell><MailPage /></Shell> }.into_any(),
                Page::Settings => view! { <Shell><SettingsPage /></Shell> }.into_any(),
                Page::Admin => view! { <Shell><AdminPage /></Shell> }.into_any(),
            }}
            <Show when=move || ctx.compose.with(Option::is_some)>
                <Composer />
            </Show>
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
        Route::Settings | Route::Admin => None,
        _ => ctx.mailbox_id(),
    });
    let reading = Memo::new(move |_| ctx.selected_msg().is_some());

    let new_folder = move |_| {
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
    };

    view! {
        <div class="app" class:reading=reading class:menu-open=menu_open>
            <aside class="sidebar" on:click=move |_| menu_open.set(false)>
                <div class="brand">
                    <span class="logo" aria-hidden="true"></span>
                    "OnyxMail"
                </div>
                <button class="primary compose-btn" on:click=move |_| ctx.compose.set(Some(Default::default()))>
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
                            view! {
                                <a
                                    href=format!("#/mail/{id}")
                                    class=format!("mbox role-{role}")
                                    class:active=move || current.get() == Some(id)
                                >
                                    <span class="name">{label}</span>
                                    {(unread > 0).then(|| view! { <span class="count">{unread}</span> })}
                                </a>
                            }
                        }
                    />
                    <button class="link small" on:click=new_folder>{t("app.new_folder")}</button>
                </nav>
                <div class="account">
                    <div class="who" title=move || ctx.account.get().map(|a| a.fingerprint).unwrap_or_default()>
                        {move || ctx.account.get().map(|a| a.username).unwrap_or_default()}
                    </div>
                    <a href="#/settings" class:active=move || matches!(ctx.route.get(), Route::Settings)>{t("app.settings")}</a>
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
                    "☰"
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
