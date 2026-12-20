use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::{Client, PendingLogin, SecondFactor};
use onyx_proto::{PasskeyAssertion, SecondFactorOptions};

use crate::i18n::{Lang, t, tf};
use crate::state::Ctx;
use crate::util;

const MIN_PASSWORD: usize = 10;

/// The second factor typed or given at sign-in.
enum Second {
    Totp(String),
    Recovery(String),
    Passkey(PasskeyAssertion),
}

/// Language selector (sign-in screen and settings).
#[component]
pub fn LangPicker() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let current = ctx.lang.get_untracked();
    view! {
        <select
            class="lang-picker"
            aria-label=t("app.language")
            on:change=move |ev| {
                let code = util::input_value(&ev);
                if Lang::from_code(&code).is_some() {
                    crate::prefs::update(&ctx, |p| p.lang = Some(code));
                }
            }
        >
            {Lang::ALL.into_iter().map(|l| view! {
                <option value=l.code() selected=l == current lang=l.code()>{l.native_name()}</option>
            }).collect_view()}
        </select>
    }
}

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
            <div class="auth-lang"><LangPicker /></div>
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
    // Second step: keys are derived, the server wants a TOTP or recovery code.
    let pending = RwSignal::new_local(None::<PendingLogin>);
    let use_recovery = RwSignal::new(false);
    let code = RwSignal::new(String::new());
    // The factors the account takes, with a passkey challenge if it has any.
    let options = RwSignal::new_local(None::<SecondFactorOptions>);
    let use_passkey = RwSignal::new(false);
    let passkey_ok = move || {
        options.with(|o| o.as_ref().is_some_and(|o| o.passkey.is_some()))
            && crate::passkey::supported()
    };
    let has_totp = move || options.with(|o| o.as_ref().is_none_or(|o| o.totp));

    // Fetch the second-factor choices; the first time, pick the default.
    let load_options = move |p: PendingLogin, initial: bool| {
        spawn_local(async move {
            if let Ok(o) = p.second_factor_options().await {
                if initial {
                    let pk = o.passkey.is_some() && crate::passkey::supported();
                    use_passkey.set(pk);
                    use_recovery.set(!pk && !o.totp);
                }
                options.set(Some(o));
            }
        });
    };

    spawn_local(async move {
        if let Ok(info) = Client::new(&util::origin()).info().await {
            domain.set(info.domains.first().cloned().unwrap_or_default());
        }
    });

    let finish = move |p: PendingLogin, second: Option<Second>| {
        spawn_local(async move {
            let factor = second.as_ref().map(|s| match s {
                Second::Totp(c) => SecondFactor::Totp(c),
                Second::Recovery(c) => SecondFactor::RecoveryCode(c),
                Second::Passkey(a) => SecondFactor::Passkey(a),
            });
            match p.finish("web", factor).await {
                Ok(s) => {
                    pass.set(String::new());
                    code.set(String::new());
                    pending.set(None);
                    options.set(None);
                    ctx.start_session(s);
                }
                Err(e) if e.needs_totp() => {
                    load_options(p.clone(), true);
                    pending.set(Some(p));
                    pass.set(String::new());
                }
                Err(e) if e.bad_totp() => {
                    if matches!(second, Some(Second::Passkey(_))) {
                        err.set(Some(t("passkey.failed").into()));
                        load_options(p, false);
                    } else {
                        err.set(Some(t("auth.totp_wrong").into()));
                    }
                }
                Err(e) if e.is_unauthorized() => {
                    pending.set(None);
                    err.set(Some(t("auth.wrong").into()))
                }
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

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
            match Client::new(&util::origin()).prepare_login(&u, &p).await {
                Ok(pl) => finish(pl, None),
                Err(e) => {
                    err.set(Some(e.to_string()));
                    busy.set(false);
                }
            }
        });
    };

    let submit_code = move |_| {
        if busy.get_untracked() {
            return;
        }
        let c = code.get_untracked();
        let Some(p) = pending.get_untracked() else {
            return;
        };
        if c.trim().is_empty() {
            return;
        }
        busy.set(true);
        err.set(None);
        let c = if use_recovery.get_untracked() {
            Second::Recovery(c)
        } else {
            Second::Totp(c)
        };
        finish(p, Some(c));
    };

    // Ask the browser for the passkey, then finish signing in. The challenge
    // was fetched beforehand, so the browser call stays in the click.
    let submit_passkey = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(p) = pending.get_untracked() else {
            return;
        };
        let Some(req) = options.get_untracked().and_then(|o| o.passkey) else {
            return;
        };
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            match crate::passkey::get(&req).await {
                Ok(a) => finish(p, Some(Second::Passkey(a))),
                Err(e) => {
                    err.set(Some(e));
                    busy.set(false);
                    // A challenge is single use: fetch a fresh one.
                    load_options(p, false);
                }
            }
        });
    };

    let back = move |_| {
        pending.set(None);
        options.set(None);
        code.set(String::new());
        err.set(None);
        use_recovery.set(false);
        use_passkey.set(false);
    };

    move || {
        if pending.with(Option::is_some) && use_passkey.get() {
            view! {
                <AuthCard title=t("auth.totp_title")>
                    <p class="muted center-text">{t("auth.passkey_prompt")}</p>
                    {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                    <button type="submit" class="primary wide" disabled=busy on:click=submit_passkey>
                        {move || if busy.get() { t("auth.verifying") } else { t("auth.use_passkey") }}
                    </button>
                    <div class="hrow spread">
                        <button type="button" class="link small" on:click=move |_| {
                            use_passkey.set(false);
                            use_recovery.set(!has_totp());
                            err.set(None);
                        }>
                            {move || if has_totp() { t("auth.use_code") } else { t("auth.use_recovery") }}
                        </button>
                        <button type="button" class="link small" on:click=back>{t("auth.back")}</button>
                    </div>
                </AuthCard>
            }
            .into_any()
        } else if pending.with(Option::is_some) {
            view! {
                <AuthCard title=t("auth.totp_title")>
                    <p class="muted center-text">
                        {move || if use_recovery.get() { t("auth.recovery_prompt") } else { t("auth.totp_prompt") }}
                    </p>
                    <label>
                        {move || if use_recovery.get() { t("auth.recovery_code") } else { t("auth.totp_code") }}
                        <input
                            type="text"
                            class="code-input"
                            autocomplete="one-time-code"
                            inputmode=move || if use_recovery.get() { "text" } else { "numeric" }
                            autocapitalize="off"
                            spellcheck="false"
                            dir="ltr"
                            required
                            autofocus
                            bind:value=code
                        />
                    </label>
                    {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                    <button type="submit" class="primary wide" disabled=busy on:click=submit_code>
                        {move || if busy.get() { t("auth.verifying") } else { t("auth.verify") }}
                    </button>
                    <div class="hrow spread wrap">
                        <Show when=move || has_totp() || !use_recovery.get()>
                            <button type="button" class="link small" on:click=move |_| {
                                use_recovery.update(|v| *v = !*v);
                                code.set(String::new());
                                err.set(None);
                            }>
                                {move || if use_recovery.get() { t("auth.use_totp") } else { t("auth.use_recovery") }}
                            </button>
                        </Show>
                        <Show when=passkey_ok>
                            <button type="button" class="link small" on:click=move |_| {
                                use_passkey.set(true);
                                code.set(String::new());
                                err.set(None);
                            }>{t("auth.use_passkey")}</button>
                        </Show>
                        <button type="button" class="link small" on:click=back>{t("auth.back")}</button>
                    </div>
                </AuthCard>
            }
            .into_any()
        } else {
            view! {
                <AuthCard title=t("auth.sign_in")>
                    <label>
                        {t("auth.email")}
                        <input
                            type="text"
                            autocomplete="username"
                            autocapitalize="off"
                            spellcheck="false"
                            dir="ltr"
                            required
                            placeholder=move || {
                                let d = domain.get();
                                if d.is_empty() { "you@example.com".to_string() } else { format!("you@{d}") }
                            }
                            bind:value=user
                        />
                    </label>
                    <label>
                        {t("auth.password")}
                        <input type="password" autocomplete="current-password" required bind:value=pass />
                    </label>
                    {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                    <button type="submit" class="primary wide" disabled=busy on:click=submit>
                        {move || if busy.get() { t("auth.unlocking") } else { t("auth.sign_in") }}
                    </button>
                    <p class="hint">{t("auth.hint")}</p>
                </AuthCard>
            }
            .into_any()
        }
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
            err.set(Some(tf(
                "auth.min_length",
                &[("n", &MIN_PASSWORD.to_string())],
            )));
            return;
        }
        if p != pass2.get_untracked() {
            err.set(Some(t("auth.mismatch").into()));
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
                    // Keep the language chosen during signup for the account.
                    let lang = ctx.lang.get_untracked().code().to_string();
                    crate::prefs::update(&ctx, |p| p.lang = Some(lang));
                    ctx.info(t("auth.welcome"));
                }
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <AuthCard title=t("auth.create_title")>
            {move || invalid.get().map(|e| view! {
                <p class="error">{t("auth.invite_invalid")} {e}</p>
                <a href="#/login">{t("auth.go_sign_in")}</a>
            })}
            <Show when=move || username.with(Option::is_some)>
                <label>
                    {t("auth.address")}
                    <input type="text" readonly autocomplete="username" dir="ltr" prop:value=move || username.get().unwrap_or_default() />
                </label>
                <label>
                    {t("auth.your_name")} <span class="muted">{t("auth.optional_name")}</span>
                    <input type="text" autocomplete="name" dir="auto" bind:value=name />
                </label>
                <label>
                    {t("auth.password")}
                    <input type="password" autocomplete="new-password" required bind:value=pass />
                </label>
                <label>
                    {t("auth.repeat_password")}
                    <input type="password" autocomplete="new-password" required bind:value=pass2 />
                </label>
                <p class="warn">{t("auth.no_recovery")}</p>
                {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                <button type="submit" class="primary wide" disabled=busy on:click=submit.clone()>
                    {move || if busy.get() { t("auth.generating") } else { t("auth.create") }}
                </button>
            </Show>
        </AuthCard>
    }
}
