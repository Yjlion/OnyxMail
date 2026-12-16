use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::state::{Ctx, session, sorted_mailboxes, with_session_mut};
use crate::util;

#[component]
pub fn SettingsPage() -> impl IntoView {
    view! {
        <section class="settings">
            <h2>"Settings"</h2>
            <AccountCard />
            <PasswordCard />
            <AliasCard />
            <FolderCard />
            <KeyCard />
        </section>
    }
}

#[component]
fn AccountCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        ctx.account.get().map(|a| {
            view! {
                <div class="card">
                    <h3>"Account"</h3>
                    <dl class="details">
                        <dt>"Address"</dt><dd>{a.username.clone()}</dd>
                        <dt>"Name"</dt><dd>{a.display_name.clone().unwrap_or_else(|| "—".into())}</dd>
                        <dt>"All addresses"</dt><dd>{a.addresses.join(", ")}</dd>
                        <dt>"Key fingerprint"</dt><dd class="mono">{a.fingerprint.clone()}</dd>
                        {a.is_admin.then(|| view! { <dt>"Role"</dt><dd>"Administrator"</dd> })}
                    </dl>
                    <p class="muted small">
                        "Give your fingerprint to correspondents so they can verify your key. Others can fetch your public key through Web Key Directory (WKD)."
                    </p>
                </div>
            }
        })
    }
}

#[component]
fn PasswordCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let current = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let new2 = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);

    let submit = move |_| {
        let (c, n) = (current.get_untracked(), new.get_untracked());
        if n.chars().count() < 10 {
            err.set(Some("Use at least 10 characters.".into()));
            return;
        }
        if n != new2.get_untracked() {
            err.set(Some("The new passwords do not match.".into()));
            return;
        }
        let Some(mut s) = session() else { return };
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            util::sleep(50).await;
            match s.change_password(&c, &n).await {
                Ok(()) => {
                    with_session_mut(|cur| *cur = s);
                    current.set(String::new());
                    new.set(String::new());
                    new2.set(String::new());
                    ctx.info("Password changed. Your other sessions were signed out.");
                }
                Err(e) if e.is_unauthorized() => {
                    err.set(Some("The current password is wrong.".into()))
                }
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <form class="card" on:submit=|ev| ev.prevent_default()>
            <h3>"Change password"</h3>
            <p class="muted small">
                "Your private key is re-encrypted with the new password on this device. The server never sees either password."
            </p>
            <label>"Current password" <input type="password" autocomplete="current-password" bind:value=current /></label>
            <label>"New password" <input type="password" autocomplete="new-password" bind:value=new /></label>
            <label>"Repeat new password" <input type="password" autocomplete="new-password" bind:value=new2 /></label>
            {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
            <button type="submit" class="primary" disabled=busy on:click=submit>
                {move || if busy.get() { "Re-encrypting key…" } else { "Change password" }}
            </button>
        </form>
    }
}

#[component]
fn AliasCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let aliases = RwSignal::new(Vec::<String>::new());
    let input = RwSignal::new(String::new());

    let refresh_account = move || {
        let Some(mut s) = session() else { return };
        spawn_local(async move {
            if let Ok(a) = s.refresh_account().await {
                let a = a.clone();
                with_session_mut(|cur| cur.account = a.clone());
                ctx.account.set(Some(a));
            }
        });
    };

    if let Some(s) = session() {
        spawn_local(async move {
            match s.aliases().await {
                Ok(a) => aliases.set(a),
                Err(e) => ctx.api_error(e),
            }
        });
    }

    let add = move |_| {
        let addr = input.get_untracked().trim().to_lowercase();
        if addr.is_empty() {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.add_alias(&addr).await {
                Ok(a) => {
                    aliases.set(a);
                    input.set(String::new());
                    refresh_account();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };

    view! {
        <form class="card" on:submit=|ev| ev.prevent_default()>
            <h3>"Aliases"</h3>
            <p class="muted small">"Extra addresses that deliver to this mailbox. The domain must be one this server handles."</p>
            <ul class="plain-list">
                {move || aliases.get().into_iter().map(|a| {
                    let a2 = a.clone();
                    view! {
                        <li>
                            <span>{a}</span>
                            <button type="button" class="link small danger" on:click=move |_| {
                                let a = a2.clone();
                                if !util::confirm(&format!("Remove the alias {a}?")) { return; }
                                let Some(s) = session() else { return };
                                spawn_local(async move {
                                    match s.delete_alias(&a).await {
                                        Ok(list) => { aliases.set(list); refresh_account(); }
                                        Err(e) => ctx.api_error(e),
                                    }
                                });
                            }>"Remove"</button>
                        </li>
                    }
                }).collect_view()}
            </ul>
            <div class="inline">
                <input type="text" placeholder="alias@example.com" autocapitalize="off" spellcheck="false" bind:value=input />
                <button type="submit" on:click=add>"Add alias"</button>
            </div>
        </form>
    }
}

#[component]
fn FolderCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let custom = move || {
        sorted_mailboxes(ctx.mailboxes.get())
            .into_iter()
            .filter(|m| m.role.is_none())
            .collect::<Vec<_>>()
    };
    view! {
        <div class="card">
            <h3>"Folders"</h3>
            <ul class="plain-list">
                {move || {
                    let list = custom();
                    if list.is_empty() {
                        return view! { <li class="muted">"No custom folders yet. Use “+ New folder” in the sidebar."</li> }.into_any();
                    }
                    list.into_iter().map(|m| {
                        let (id, name) = (m.id, m.name.clone());
                        let name2 = name.clone();
                        view! {
                            <li>
                                <span>{name.clone()} <span class="muted small">{format!(" · {} messages", m.total)}</span></span>
                                <span>
                                    <button class="link small" on:click=move |_| {
                                        let Some(new) = util::prompt("Rename folder", &name) else { return };
                                        let new = new.trim().to_string();
                                        if new.is_empty() { return; }
                                        let Some(s) = session() else { return };
                                        spawn_local(async move {
                                            match s.rename_mailbox(id, &new).await {
                                                Ok(m) => ctx.mailboxes.set(m),
                                                Err(e) => ctx.api_error(e),
                                            }
                                        });
                                    }>"Rename"</button>
                                    " "
                                    <button class="link small danger" on:click=move |_| {
                                        if !util::confirm(&format!("Delete the folder “{name2}” and all messages in it?")) { return; }
                                        let Some(s) = session() else { return };
                                        spawn_local(async move {
                                            match s.delete_mailbox(id).await {
                                                Ok(m) => ctx.mailboxes.set(m),
                                                Err(e) => ctx.api_error(e),
                                            }
                                        });
                                    }>"Delete"</button>
                                </span>
                            </li>
                        }
                    }).collect_view().into_any()
                }}
            </ul>
        </div>
    }
}

#[component]
fn KeyCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let export_public = move |_| {
        let Some(s) = session() else { return };
        match s.public_key().to_armored() {
            Ok(k) => util::download(
                &format!("{}.pub.asc", s.account.username),
                "application/pgp-keys",
                k.as_bytes(),
            ),
            Err(e) => ctx.error(e),
        }
    };
    let export_private = move |_| {
        if !util::confirm(
            "The exported private key file is NOT password-protected. Anyone who gets this file can read all of your mail. Continue?",
        ) {
            return;
        }
        let Some(s) = session() else { return };
        match s.private_key().to_armored() {
            Ok(k) => util::download(
                &format!("{}.secret.asc", s.account.username),
                "application/pgp-keys",
                k.as_bytes(),
            ),
            Err(e) => ctx.error(e),
        }
    };
    view! {
        <div class="card">
            <h3>"Encryption keys"</h3>
            <p class="muted small">
                "Your OpenPGP key pair was generated on your device. The server stores only a copy of the private key encrypted with your password."
            </p>
            <div class="inline">
                <button on:click=export_public>"Export public key"</button>
                <button class="danger" on:click=export_private>"Export private key…"</button>
            </div>
        </div>
    }
}
