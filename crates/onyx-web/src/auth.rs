use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Client;

use crate::state::Ctx;
use crate::util;

const MIN_PASSWORD: usize = 10;

#[component]
fn AuthCard(title: &'static str, children: Children) -> impl IntoView {
    view! {
        <div class="auth">
            <form class="card" on:submit=|ev| ev.prevent_default()>
                <div class="brand big">
                    <span class="logo" aria-hidden="true"></span>
                    "OnyxMail"
                </div>
                <h1>{title}</h1>
                {children()}
            </form>
        </div>
    }
}

#[component]
pub fn Login() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let user = RwSignal::new(String::new());
    let pass = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let domain = RwSignal::new(String::new());

    spawn_local(async move {
        if let Ok(info) = Client::new(&util::origin()).info().await {
            domain.set(info.domains.first().cloned().unwrap_or_default());
        }
    });

    let submit = move |_| {
        if busy.get_untracked() {
            return;
        }
        let mut u = user.get_untracked().trim().to_lowercase();
        let d = domain.get_untracked();
        if !u.contains('@') && !d.is_empty() {
            u = format!("{u}@{d}");
        }
        let p = pass.get_untracked();
        if u.is_empty() || p.is_empty() {
            return;
        }
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            // Let the spinner paint before the (blocking) key derivation.
            util::sleep(50).await;
            match Client::new(&util::origin()).login(&u, &p, "web").await {
                Ok(s) => {
                    pass.set(String::new());
                    ctx.start_session(s);
                }
                Err(e) if e.is_unauthorized() => {
                    err.set(Some("Wrong username or password.".into()))
                }
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <AuthCard title="Sign in">
            <label>
                "Email address"
                <input
                    type="text"
                    autocomplete="username"
                    autocapitalize="off"
                    spellcheck="false"
                    required
                    placeholder=move || {
                        let d = domain.get();
                        if d.is_empty() { "you@example.com".to_string() } else { format!("you@{d}") }
                    }
                    bind:value=user
                />
            </label>
            <label>
                "Password"
                <input type="password" autocomplete="current-password" required bind:value=pass />
            </label>
            {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
            <button type="submit" class="primary wide" disabled=busy on:click=submit>
                {move || if busy.get() { "Unlocking your mailbox…" } else { "Sign in" }}
            </button>
            <p class="hint">
                "Your password never leaves this device. It unlocks your private key here, in the browser."
            </p>
        </AuthCard>
    }
}

#[component]
pub fn Signup(token: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let username = RwSignal::new(None::<String>);
    let invalid = RwSignal::new(None::<String>);
    let name = RwSignal::new(String::new());
    let pass = RwSignal::new(String::new());
    let pass2 = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);

    {
        let token = token.clone();
        spawn_local(async move {
            match Client::new(&util::origin()).invite_info(&token).await {
                Ok(i) => username.set(Some(i.username)),
                Err(e) => invalid.set(Some(e.to_string())),
            }
        });
    }

    let submit = move |_| {
        if busy.get_untracked() {
            return;
        }
        let p = pass.get_untracked();
        if p.chars().count() < MIN_PASSWORD {
            err.set(Some(format!(
                "Use at least {MIN_PASSWORD} characters. A few random words work well."
            )));
            return;
        }
        if p != pass2.get_untracked() {
            err.set(Some("The passwords do not match.".into()));
            return;
        }
        let n = name.get_untracked();
        let token = token.clone();
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            util::sleep(50).await;
            let display = Some(n.trim()).filter(|n| !n.is_empty());
            match Client::new(&util::origin())
                .signup(&token, &p, display)
                .await
            {
                Ok(s) => {
                    pass.set(String::new());
                    pass2.set(String::new());
                    ctx.start_session(s);
                    ctx.info("Welcome! Your encryption keys were created on this device.");
                }
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <AuthCard title="Create your mailbox">
            {move || invalid.get().map(|e| view! {
                <p class="error">"This invite link can’t be used: " {e}</p>
                <a href="#/login">"Go to sign in"</a>
            })}
            <Show when=move || username.with(Option::is_some)>
                <label>
                    "Address"
                    <input type="text" readonly autocomplete="username" prop:value=move || username.get().unwrap_or_default() />
                </label>
                <label>
                    "Your name " <span class="muted">"(optional, shown to recipients)"</span>
                    <input type="text" autocomplete="name" bind:value=name />
                </label>
                <label>
                    "Password"
                    <input type="password" autocomplete="new-password" required bind:value=pass />
                </label>
                <label>
                    "Repeat password"
                    <input type="password" autocomplete="new-password" required bind:value=pass2 />
                </label>
                <p class="warn">
                    "There is no password recovery. Your mail is encrypted with a key only this password can unlock: if you forget it, your mail cannot be read by anyone, including the server admin."
                </p>
                {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                <button type="submit" class="primary wide" disabled=busy on:click=submit.clone()>
                    {move || if busy.get() { "Generating keys…" } else { "Create mailbox" }}
                </button>
            </Show>
        </AuthCard>
    }
}
