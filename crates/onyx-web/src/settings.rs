use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{TotpSetupResponse, prefs::ACCENTS};

use crate::auth::LangPicker;
use crate::i18n::{t, tf};
use crate::state::{Ctx, session, sorted_mailboxes, with_session_mut};
use crate::util;

#[component]
pub fn SettingsPage() -> impl IntoView {
    view! {
        <section class="settings">
            <h2>{t("settings.title")}</h2>
            <AccountCard />
            <StorageCard />
            <AppearanceCard />
            <SearchCard />
            <crate::push::PushCard />
            <PasswordCard />
            <TwoFactorCard />
            <PasskeysCard />
            <VacationCard />
            <crate::filters::FiltersCard />
            <AliasCard />
            <crate::masked::MaskedCard />
            <FolderCard />
            <crate::archive::ArchiveCard />
            <KeyCard />
        </section>
    }
}

/// Message content search: the encrypted index on this device.
#[component]
fn SearchCard() -> impl IntoView {
    use crate::search::{self, IndexState};
    let ctx = expect_context::<Ctx>();
    let delete = move |_| {
        if crate::util::confirm(t("search.delete_confirm")) {
            search::delete(ctx);
        }
    };
    view! {
        <div class="card">
            <h3>{t("search.title")}</h3>
            <p class="muted small">{t("search.hint")}</p>
            {move || match ctx.search_state.get() {
                IndexState::Off => view! {
                    <div><button class="primary" on:click=move |_| search::enable(ctx)>{t("search.enable")}</button></div>
                }.into_any(),
                IndexState::Loading => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                IndexState::Building { done, total, paused } => {
                    let pct = if total == 0 { 0.0 } else { f64::from(done) * 100.0 / f64::from(total) };
                    let (n, all) = (done.to_string(), total.to_string());
                    let label = tf(if paused { "search.paused" } else { "search.indexing" }, &[("done", &n), ("total", &all)]);
                    view! {
                        <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax=total aria-valuenow=done aria-label=label.clone()>
                            <span style=format!("width: {pct:.1}%")></span>
                        </div>
                        <p class="small">{label}</p>
                        <div class="hrow">
                            {if paused {
                                view! { <button on:click=move |_| search::resume(ctx)>{t("search.resume")}</button> }.into_any()
                            } else {
                                view! { <button on:click=move |_| search::pause(ctx)>{t("search.pause")}</button> }.into_any()
                            }}
                            <button class="danger" on:click=delete>{t("search.delete")}</button>
                        </div>
                    }.into_any()
                }
                IndexState::Ready { count } => view! {
                    <p class="small">{tf("search.ready", &[("n", &count.to_string())])}</p>
                    <div><button class="danger" on:click=delete>{t("search.delete")}</button></div>
                }.into_any(),
                IndexState::Failed(e) => view! {
                    <p class="error-text small">{e}</p>
                    <div class="hrow">
                        <button on:click=move |_| search::start(ctx)>{t("search.retry")}</button>
                        <button class="danger" on:click=delete>{t("search.delete")}</button>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

#[component]
fn AccountCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        ctx.account.get().map(|a| {
            view! {
                <div class="card">
                    <h3>{t("settings.account")}</h3>
                    <dl class="details">
                        <dt>{t("settings.address")}</dt><dd dir="ltr">{a.username.clone()}</dd>
                        <dt>{t("settings.name")}</dt><dd dir="auto">{a.display_name.clone().unwrap_or_else(|| "—".into())}</dd>
                        <dt>{t("settings.all_addresses")}</dt><dd dir="ltr">{a.addresses.join(", ")}</dd>
                        <dt>{t("settings.fingerprint")}</dt><dd class="mono" dir="ltr">{a.fingerprint.clone()}</dd>
                        {a.is_admin.then(|| view! { <dt>{t("settings.role")}</dt><dd>{t("settings.administrator")}</dd> })}
                    </dl>
                    <p class="muted small">{t("settings.fingerprint_hint")}</p>
                </div>
            }
        })
    }
}

/// Storage used and the quota.
#[component]
fn StorageCard() -> impl IntoView {
    let usage = RwSignal::new(None::<onyx_proto::Usage>);
    if let Some(s) = session() {
        spawn_local(async move {
            if let Ok(u) = s.usage().await {
                usage.set(Some(u));
            }
        });
    }
    move || {
        usage.get().map(|u| {
            let used = util::human_size(u.used as usize);
            let body = match u.quota {
                Some(q) => {
                    let pct = (u.used as f64 * 100.0 / q as f64).min(100.0);
                    let label = tf(
                        "storage.used_of",
                        &[
                            ("used", &used),
                            ("quota", &util::human_size(q as usize)),
                            ("pct", &format!("{pct:.0}")),
                        ],
                    );
                    let warn = pct >= 90.0;
                    view! {
                        <div class="progress" class:warn=warn role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow=format!("{pct:.0}") aria-label=label.clone()>
                            <span style=format!("width: {pct:.1}%")></span>
                        </div>
                        <p class="small">{label}</p>
                        {(u.used >= q).then(|| view! { <p class="error-text small">{t("storage.full")}</p> })}
                    }
                    .into_any()
                }
                None => view! { <p class="small">{tf("storage.used_unlimited", &[("used", &used)])}</p> }.into_any(),
            };
            view! {
                <div class="card">
                    <h3>{t("storage.title")}</h3>
                    {body}
                    <p class="muted small">{t("storage.hint")}</p>
                </div>
            }
        })
    }
}

/// Language, colour theme, accent and compose format.
#[component]
fn AppearanceCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let theme = move || {
        ctx.prefs
            .with(|p| p.theme.clone().unwrap_or_else(|| "system".into()))
    };
    let accent = move || {
        ctx.prefs
            .with(|p| p.accent.clone().unwrap_or_else(|| ACCENTS[0].into()))
    };
    let theme_btn = move |value: &'static str, label: &'static str| {
        view! {
            <button
                type="button"
                class="seg"
                class:active=move || theme() == value
                aria-pressed=move || (theme() == value).to_string()
                on:click=move |_| crate::prefs::update(&ctx, |p| p.theme = Some(value.into()))
            >
                {label}
            </button>
        }
    };
    let accent_label = |a: &str| -> &'static str {
        match a {
            "blue" => t("settings.accent.blue"),
            "teal" => t("settings.accent.teal"),
            "green" => t("settings.accent.green"),
            "amber" => t("settings.accent.amber"),
            "orange" => t("settings.accent.orange"),
            "rose" => t("settings.accent.rose"),
            "purple" => t("settings.accent.purple"),
            _ => t("settings.accent.onyx"),
        }
    };
    view! {
        <div class="card">
            <h3>{t("settings.appearance")}</h3>
            <label class="row-label">
                {t("app.language")}
                <LangPicker />
                <span class="muted small">{t("settings.language_hint")}</span>
            </label>
            <div class="row-label">
                <span class="label">{t("settings.theme")}</span>
                <div class="segmented" role="group" aria-label=t("settings.theme")>
                    {theme_btn("system", t("settings.theme_system"))}
                    {theme_btn("light", t("settings.theme_light"))}
                    {theme_btn("dark", t("settings.theme_dark"))}
                </div>
            </div>
            <div class="row-label">
                <span class="label">{t("settings.accent")}</span>
                <div class="swatches" role="radiogroup" aria-label=t("settings.accent")>
                    {ACCENTS.into_iter().map(|a| {
                        let label = accent_label(a);
                        view! {
                            <button
                                type="button"
                                class=format!("swatch accent-{a}")
                                role="radio"
                                title=label
                                aria-label=label
                                aria-checked=move || (accent() == a).to_string()
                                class:active=move || accent() == a
                                on:click=move |_| crate::prefs::update(&ctx, |p| p.accent = Some(a.into()))
                            ></button>
                        }
                    }).collect_view()}
                </div>
            </div>
            <label class="check">
                <input
                    type="checkbox"
                    prop:checked=move || ctx.prefs.with(|p| p.compose_html.unwrap_or(true))
                    on:change=move |ev| {
                        let on = event_target_checked(&ev);
                        crate::prefs::update(&ctx, |p| p.compose_html = Some(on));
                    }
                />
                {t("settings.compose_html")}
            </label>
            <label class="check">
                <input
                    type="checkbox"
                    prop:checked=move || ctx.prefs.with(|p| p.attach_key.unwrap_or(false))
                    on:change=move |ev| {
                        let on = event_target_checked(&ev);
                        crate::prefs::update(&ctx, |p| p.attach_key = Some(on));
                    }
                />
                {t("settings.attach_key")}
            </label>
            <label class="hrow">
                {t("settings.undo_send")}
                <select on:change=move |ev| {
                    if let Ok(n) = event_target_value(&ev).parse::<u32>() {
                        crate::prefs::update(&ctx, |p| p.undo_send = Some(n));
                    }
                }>
                    {move || {
                        let cur = ctx.prefs.with(|p| p.undo_send.unwrap_or(onyx_proto::prefs::UNDO_SEND[0]));
                        let mut opts = onyx_proto::prefs::UNDO_SEND.to_vec();
                        opts.sort_unstable();
                        opts.into_iter().map(|n| {
                            let label = if n == 0 { t("settings.undo_off").to_string() } else { tf("settings.undo_seconds", &[("n", &n.to_string())]) };
                            view! { <option value=n.to_string() selected=n == cur>{label}</option> }
                        }).collect_view()
                    }}
                </select>
            </label>
        </div>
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
            err.set(Some(t("settings.min_10").into()));
            return;
        }
        if n != new2.get_untracked() {
            err.set(Some(t("settings.new_mismatch").into()));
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
                    crate::push::renew();
                    ctx.info(t("settings.password_changed"));
                }
                Err(e) if e.is_unauthorized() => err.set(Some(t("settings.current_wrong").into())),
                Err(e) => err.set(Some(e.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <form class="card" on:submit=|ev| ev.prevent_default()>
            <h3>{t("settings.change_password")}</h3>
            <p class="muted small">{t("settings.password_hint")}</p>
            <label>{t("settings.current_password")} <input type="password" autocomplete="current-password" bind:value=current /></label>
            <label>{t("settings.new_password")} <input type="password" autocomplete="new-password" bind:value=new /></label>
            <label>{t("settings.repeat_new")} <input type="password" autocomplete="new-password" bind:value=new2 /></label>
            {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
            <button type="submit" class="primary" disabled=busy on:click=submit>
                {move || if busy.get() { t("settings.reencrypting") } else { t("settings.change_password") }}
            </button>
        </form>
    }
}

#[derive(Clone)]
enum TfaStep {
    Idle,
    /// Enrolment started: show the QR code and ask for a first code.
    Setup(TotpSetupResponse),
    /// Show freshly generated recovery codes once.
    Codes(Vec<String>),
    /// Ask for a code to turn 2FA off.
    Disable,
    /// Ask for a code to replace the recovery codes.
    Regenerate,
}

fn qr_svg(data: &str) -> String {
    qrcode::QrCode::new(data.as_bytes())
        .map(|q| {
            q.render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(qrcode::render::svg::Color("#000000"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build()
        })
        .unwrap_or_default()
}

#[component]
fn TwoFactorCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let step = RwSignal::new(TfaStep::Idle);
    let code = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let enabled = move || {
        ctx.account
            .with(|a| a.as_ref().is_some_and(|a| a.totp_enabled))
    };

    let sync_account = move |s: &onyx_client::Session| {
        let a = s.account.clone();
        with_session_mut(|cur| cur.account = a.clone());
        ctx.account.set(Some(a));
    };
    let fail = move |e: onyx_client::Error| {
        if e.bad_totp() {
            err.set(Some(t("auth.totp_wrong").into()));
        } else if e.is_unauthorized() {
            ctx.api_error(e);
        } else {
            err.set(Some(e.to_string()));
        }
    };

    let start = move |_| {
        let Some(s) = session() else { return };
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            match s.totp_setup().await {
                Ok(r) => step.set(TfaStep::Setup(r)),
                Err(e) => fail(e),
            }
            busy.set(false);
        });
    };

    let submit = move |_| {
        let c = code.get_untracked();
        if c.trim().is_empty() || busy.get_untracked() {
            return;
        }
        let Some(mut s) = session() else { return };
        let current = step.get_untracked();
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            match current {
                TfaStep::Setup(_) => match s.totp_enable(&c).await {
                    Ok(codes) => {
                        sync_account(&s);
                        // With passkeys, the existing recovery codes stay.
                        step.set(if codes.is_empty() {
                            TfaStep::Idle
                        } else {
                            TfaStep::Codes(codes)
                        });
                        ctx.info(t("tfa.enabled"));
                    }
                    Err(e) => fail(e),
                },
                TfaStep::Disable => match s.totp_disable(&c).await {
                    Ok(()) => {
                        sync_account(&s);
                        step.set(TfaStep::Idle);
                        ctx.info(t("tfa.disabled"));
                    }
                    Err(e) => fail(e),
                },
                TfaStep::Regenerate => match s.regenerate_recovery_codes(&c).await {
                    Ok(codes) => step.set(TfaStep::Codes(codes)),
                    Err(e) => fail(e),
                },
                _ => {}
            }
            code.set(String::new());
            busy.set(false);
        });
    };

    // Confirm the pending step with a passkey instead of a code.
    let with_passkey = move |_| {
        let Some(mut s) = session() else { return };
        let current = step.get_untracked();
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let assertion = match s.passkey_challenge().await {
                Ok(req) => crate::passkey::get(&req).await,
                Err(e) => Err(e.to_string()),
            };
            match assertion {
                Ok(a) => match current {
                    TfaStep::Disable => match s.totp_disable(a).await {
                        Ok(()) => {
                            sync_account(&s);
                            step.set(TfaStep::Idle);
                            ctx.info(t("tfa.disabled"));
                        }
                        Err(e) => fail(e),
                    },
                    TfaStep::Regenerate => match s.regenerate_recovery_codes(a).await {
                        Ok(codes) => step.set(TfaStep::Codes(codes)),
                        Err(e) => fail(e),
                    },
                    _ => {}
                },
                Err(e) => err.set(Some(e)),
            }
            busy.set(false);
        });
    };
    let can_passkey = move || {
        ctx.account
            .with(|a| a.as_ref().is_some_and(|a| a.passkeys > 0))
            && crate::passkey::supported()
    };

    let code_form = move |prompt: &'static str, button: &'static str, danger: bool| {
        view! {
            <p class="small">{prompt}</p>
            <div class="inline">
                <input
                    type="text"
                    class="code-input"
                    autocomplete="one-time-code"
                    inputmode="numeric"
                    dir="ltr"
                    placeholder=t("tfa.code_placeholder")
                    bind:value=code
                />
                <button type="submit" class:primary=!danger class:danger=danger disabled=busy on:click=submit>{button}</button>
                <Show when=move || can_passkey() && !matches!(step.get(), TfaStep::Setup(_))>
                    <button type="button" disabled=busy on:click=with_passkey>{t("auth.use_passkey")}</button>
                </Show>
                <button type="button" class="link" on:click=move |_| { step.set(TfaStep::Idle); err.set(None); code.set(String::new()); }>
                    {t("app.cancel")}
                </button>
            </div>
        }
    };

    view! {
        <form class="card" on:submit=|ev| ev.prevent_default()>
            <h3>{t("tfa.title")}</h3>
            {move || match step.get() {
                TfaStep::Idle if enabled() => view! {
                    <p class="small"><span class="badge ok">"✓"</span> " " {t("tfa.on")}</p>
                    <p class="muted small">{t("tfa.bridge_note")}</p>
                    <div class="inline">
                        <button type="button" on:click=move |_| step.set(TfaStep::Regenerate)>{t("tfa.new_codes")}</button>
                        <button type="button" class="danger" on:click=move |_| step.set(TfaStep::Disable)>{t("tfa.disable")}</button>
                    </div>
                }.into_any(),
                TfaStep::Idle => view! {
                    <p class="muted small">{t("tfa.off_hint")}</p>
                    <button type="button" class="primary" disabled=busy on:click=start>{t("tfa.enable")}</button>
                }.into_any(),
                TfaStep::Setup(r) => {
                    let svg = qr_svg(&r.uri);
                    let grouped = r.secret.as_bytes().chunks(4)
                        .map(|c| String::from_utf8_lossy(c).into_owned())
                        .collect::<Vec<_>>()
                        .join(" ");
                    view! {
                        <p class="small">{t("tfa.scan")}</p>
                        <div class="qr" inner_html=svg></div>
                        <p class="muted small">{t("tfa.manual")}</p>
                        <p class="mono secret" dir="ltr">{grouped}</p>
                        {code_form(t("auth.totp_prompt"), t("tfa.confirm"), false)}
                    }.into_any()
                }
                TfaStep::Codes(codes) => view! {
                    <RecoveryCodesView codes on_done=Callback::new(move |_| step.set(TfaStep::Idle)) />
                }.into_any(),
                TfaStep::Disable => code_form(t("tfa.disable_prompt"), t("tfa.disable"), true).into_any(),
                TfaStep::Regenerate => code_form(t("tfa.new_codes_prompt"), t("tfa.new_codes"), false).into_any(),
            }}
            {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
        </form>
    }
}

/// Freshly generated recovery codes, shown once.
#[component]
fn RecoveryCodesView(codes: Vec<String>, on_done: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let text = codes.join("\n");
    let text2 = text.clone();
    let user = ctx
        .account
        .get_untracked()
        .map(|a| a.username)
        .unwrap_or_default();
    view! {
        <h4>{t("tfa.codes_title")}</h4>
        <p class="warn">{t("tfa.codes_hint")}</p>
        <ul class="codes mono" dir="ltr">
            {codes.into_iter().map(|c| view! { <li>{c}</li> }).collect_view()}
        </ul>
        <div class="inline">
            <button type="button" on:click=move |_| {
                let _ = util::window().navigator().clipboard().write_text(&text);
                ctx.info(t("app.copied"));
            }>{t("app.copy")}</button>
            <button type="button" on:click=move |_| util::download(
                &format!("onyxmail-recovery-codes-{user}.txt"),
                "text/plain",
                text2.as_bytes(),
            )>{t("tfa.download")}</button>
            <button type="button" class="primary" on:click=move |_| on_done.run(())>{t("tfa.done")}</button>
        </div>
    }
}

/// Passkeys as a second factor: add, rename, remove.
#[component]
fn PasskeysCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<onyx_proto::Passkey>::new());
    let name = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let codes = RwSignal::new(None::<Vec<String>>);
    // A passkey being removed: confirm with a passkey or a code first.
    let removing = RwSignal::new(None::<i64>);
    let code = RwSignal::new(String::new());
    let supported = crate::passkey::supported();
    let totp_on = move || {
        ctx.account
            .with(|a| a.as_ref().is_some_and(|a| a.totp_enabled))
    };

    if let Some(s) = session() {
        spawn_local(async move {
            match s.passkeys().await {
                Ok(l) => list.set(l),
                Err(e) => ctx.api_error(e),
            }
        });
    }
    let sync_account = move |s: &onyx_client::Session| {
        let a = s.account.clone();
        with_session_mut(|cur| cur.account = a.clone());
        ctx.account.set(Some(a));
    };
    let fail = move |e: onyx_client::Error| {
        if e.bad_totp() {
            err.set(Some(t("auth.totp_wrong").into()));
        } else if e.is_unauthorized() {
            ctx.api_error(e);
        } else {
            err.set(Some(e.to_string()));
        }
    };

    let add = move |_| {
        let Some(mut s) = session() else { return };
        let n = name.get_untracked().trim().to_string();
        let n = if n.is_empty() {
            t("passkey.default_name").to_string()
        } else {
            n
        };
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let reg = match s.passkey_register_start().await {
                Ok(opts) => crate::passkey::create(&opts, &n).await,
                Err(e) => {
                    fail(e);
                    busy.set(false);
                    return;
                }
            };
            match reg {
                Ok(reg) => match s.passkey_register_finish(&reg).await {
                    Ok(r) => {
                        sync_account(&s);
                        list.update(|l| l.push(r.passkey));
                        name.set(String::new());
                        codes.set(r.recovery_codes);
                        ctx.info(t("passkey.added"));
                    }
                    Err(e) => fail(e),
                },
                Err(e) => err.set(Some(e)),
            }
            busy.set(false);
        });
    };

    let rename = move |p: onyx_proto::Passkey| {
        let Some(new) = util::prompt(t("passkey.rename_prompt"), &p.name) else {
            return;
        };
        let new = new.trim().to_string();
        if new.is_empty() || new == p.name {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.rename_passkey(p.id, &new).await {
                Ok(l) => list.set(l),
                Err(e) => fail(e),
            }
        });
    };

    // Remove `id`, confirmed by a code or (code = None) a passkey.
    let remove = move |id: i64, typed: Option<String>| {
        let Some(mut s) = session() else { return };
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let confirm = match typed {
                Some(c) => Ok(onyx_proto::TotpCodeRequest::from(c.as_str())),
                None => match s.passkey_challenge().await {
                    Ok(req) => crate::passkey::get(&req).await.map(Into::into),
                    Err(e) => Err(e.to_string()),
                },
            };
            match confirm {
                Ok(c) => match s.remove_passkey(id, c).await {
                    Ok(l) => {
                        sync_account(&s);
                        list.set(l);
                        removing.set(None);
                        code.set(String::new());
                        ctx.info(t("passkey.removed"));
                    }
                    Err(e) => fail(e),
                },
                Err(e) => err.set(Some(e)),
            }
            busy.set(false);
        });
    };

    // Passkey-only accounts replace their recovery codes here.
    let new_codes = move |_| {
        let Some(s) = session() else { return };
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let a = match s.passkey_challenge().await {
                Ok(req) => crate::passkey::get(&req).await,
                Err(e) => Err(e.to_string()),
            };
            match a {
                Ok(a) => match s.regenerate_recovery_codes(a).await {
                    Ok(c) => codes.set(Some(c)),
                    Err(e) => fail(e),
                },
                Err(e) => err.set(Some(e)),
            }
            busy.set(false);
        });
    };

    view! {
        <form class="card passkeys" on:submit=|ev| ev.prevent_default()>
            <h3>{t("passkey.title")}</h3>
            {move || match codes.get() {
                Some(c) => view! {
                    <RecoveryCodesView codes=c on_done=Callback::new(move |_| codes.set(None)) />
                }.into_any(),
                None => view! {
                    <p class="muted small">{t("passkey.hint")}</p>
                    <ul class="passkey-list">
                        {move || list.get().into_iter().map(|p| {
                            let id = p.id;
                            let p2 = p.clone();
                            let used = match p.last_used {
                                Some(ts) => tf("passkey.last_used", &[("date", &util::short_date(ts))]),
                                None => t("passkey.never_used").to_string(),
                            };
                            view! {
                                <li>
                                    <span class="icon-key" aria-hidden="true">"🔑"</span>
                                    <span class="grow">
                                        <strong dir="auto">{p.name.clone()}</strong>
                                        <span class="muted small">
                                            {tf("passkey.added_on", &[("date", &util::short_date(p.created_at))])}
                                            " · " {used}
                                        </span>
                                    </span>
                                    <button type="button" class="link small" on:click=move |_| rename(p2.clone())>{t("passkey.rename")}</button>
                                    <button type="button" class="link small danger-text" on:click=move |_| {
                                        removing.set(Some(id));
                                        code.set(String::new());
                                        err.set(None);
                                    }>{t("passkey.remove")}</button>
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                    <Show when=move || list.with(Vec::is_empty)>
                        <p class="muted small">{t("passkey.none")}</p>
                    </Show>
                    {move || removing.get().map(|id| view! {
                        <div class="confirm-box">
                            <p class="small">{t("passkey.remove_prompt")}</p>
                            <div class="inline">
                                {supported.then(|| view! {
                                    <button type="button" disabled=busy on:click=move |_| remove(id, None)>{t("auth.use_passkey")}</button>
                                })}
                                <input
                                    type="text"
                                    class="code-input"
                                    autocomplete="one-time-code"
                                    dir="ltr"
                                    placeholder=t("passkey.code_placeholder")
                                    bind:value=code
                                />
                                <button type="submit" class="danger" disabled=busy on:click=move |_| {
                                    let c = code.get_untracked();
                                    if !c.trim().is_empty() {
                                        remove(id, Some(c));
                                    }
                                }>{t("passkey.remove")}</button>
                                <button type="button" class="link" on:click=move |_| { removing.set(None); err.set(None); }>
                                    {t("app.cancel")}
                                </button>
                            </div>
                        </div>
                    })}
                    {if supported {
                        view! {
                            <div class="inline">
                                <input
                                    type="text"
                                    maxlength="64"
                                    dir="auto"
                                    aria-label=t("passkey.name")
                                    placeholder=t("passkey.name")
                                    bind:value=name
                                />
                                <button type="button" class="primary" disabled=busy on:click=add>
                                    {move || if busy.get() { t("passkey.waiting") } else { t("passkey.add") }}
                                </button>
                                <Show when=move || !totp_on() && !list.with(Vec::is_empty)>
                                    <button type="button" disabled=busy on:click=new_codes>{t("tfa.new_codes")}</button>
                                </Show>
                            </div>
                        }.into_any()
                    } else {
                        view! { <p class="warn small">{t("passkey.unsupported")}</p> }.into_any()
                    }}
                    <Show when=move || !list.with(Vec::is_empty)>
                        <p class="muted small">{t("passkey.bridge_note")}</p>
                    </Show>
                }.into_any(),
            }}
            {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
        </form>
    }
}

/// Vacation auto-reply.
#[component]
fn VacationCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let loaded = RwSignal::new(false);
    let enabled = RwSignal::new(false);
    let from_day = RwSignal::new(String::new());
    let until_day = RwSignal::new(String::new());
    let subject = RwSignal::new(String::new());
    let body = RwSignal::new(String::new());
    let interval = RwSignal::new(4u32);
    let busy = RwSignal::new(false);
    if let Some(s) = session() {
        spawn_local(async move {
            match s.autoreply().await {
                Ok(a) => {
                    enabled.set(a.enabled);
                    from_day.set(a.start_at.map(util::local_day).unwrap_or_default());
                    // The end is stored as the start of the day after the last.
                    until_day.set(a.end_at.map(|e| util::local_day(e - 1)).unwrap_or_default());
                    subject.set(a.subject);
                    body.set(a.body);
                    interval.set(a.interval_days);
                    loaded.set(true);
                }
                Err(e) => ctx.api_error(e),
            }
        });
    }
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let a = onyx_proto::AutoReply {
            enabled: enabled.get_untracked(),
            start_at: util::local_day_start(&from_day.get_untracked(), 0),
            end_at: util::local_day_start(&until_day.get_untracked(), 1),
            subject: subject.get_untracked().trim().to_string(),
            body: body.get_untracked(),
            interval_days: interval.get_untracked(),
        };
        let Some(s) = session() else { return };
        busy.set(true);
        spawn_local(async move {
            match s.set_autoreply(&a).await {
                Ok(_) => ctx.info(if a.enabled {
                    t("vacation.saved_on")
                } else {
                    t("vacation.saved_off")
                }),
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };
    view! {
        <form class="card vacation" on:submit=save>
            <h3>{t("vacation.title")}</h3>
            <p class="muted small">{t("vacation.hint")}</p>
            <Show when=move || loaded.get() fallback=|| view! { <p class="muted">{t("app.loading_short")}</p> }>
                <label class="check"><input type="checkbox" bind:checked=enabled /> {t("vacation.enable")}</label>
                <div class="hrow wrap">
                    <label class="field">{t("vacation.from")}<input type="date" bind:value=from_day /></label>
                    <label class="field">{t("vacation.until")}<input type="date" bind:value=until_day /></label>
                    <label class="field">{t("vacation.interval")}
                        <select on:change=move |ev| if let Ok(n) = event_target_value(&ev).parse() { interval.set(n) }>
                            {move || [1u32, 2, 4, 7, 14].into_iter().map(|n| view! {
                                <option value=n.to_string() selected=n == interval.get()>{tf("vacation.days", &[("n", &n.to_string())])}</option>
                            }).collect_view()}
                        </select>
                    </label>
                </div>
                <label class="field">{t("vacation.subject")}
                    <input type="text" maxlength="200" dir="auto" placeholder=t("vacation.subject_hint") bind:value=subject />
                </label>
                <label class="field">{t("vacation.message")}
                    <textarea rows="5" dir="auto" maxlength="10000" bind:value=body></textarea>
                </label>
                <p class="muted small">{t("vacation.plaintext")}</p>
                <div><button type="submit" class="primary" disabled=busy>{t("vacation.save")}</button></div>
            </Show>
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
            <h3>{t("settings.aliases")}</h3>
            <p class="muted small">{t("settings.aliases_hint")}</p>
            <ul class="plain-list">
                {move || aliases.get().into_iter().map(|a| {
                    let a2 = a.clone();
                    view! {
                        <li>
                            <span dir="ltr">{a}</span>
                            <button type="button" class="link small danger" on:click=move |_| {
                                let a = a2.clone();
                                if !util::confirm(&tf("settings.remove_alias", &[("alias", &a)])) { return; }
                                let Some(s) = session() else { return };
                                spawn_local(async move {
                                    match s.delete_alias(&a).await {
                                        Ok(list) => { aliases.set(list); refresh_account(); }
                                        Err(e) => ctx.api_error(e),
                                    }
                                });
                            }>{t("settings.remove")}</button>
                        </li>
                    }
                }).collect_view()}
            </ul>
            <div class="inline">
                <input type="text" placeholder="alias@example.com" autocapitalize="off" spellcheck="false" dir="ltr" bind:value=input />
                <button type="submit" on:click=add>{t("settings.add_alias")}</button>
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
            <h3>{t("settings.folders")}</h3>
            <ul class="plain-list">
                {move || {
                    let list = custom();
                    if list.is_empty() {
                        return view! { <li class="muted">{t("settings.no_folders")}</li> }.into_any();
                    }
                    list.into_iter().map(|m| {
                        let (id, name) = (m.id, m.name.clone());
                        let name2 = name.clone();
                        view! {
                            <li>
                                <span><bdi>{name.clone()}</bdi> <span class="muted small">{tf("settings.n_messages", &[("n", &m.total.to_string())])}</span></span>
                                <span>
                                    <button class="link small" on:click=move |_| crate::actions::rename_folder(ctx, id, &name)>{t("settings.rename")}</button>
                                    " "
                                    <button class="link small danger" on:click=move |_| crate::actions::delete_folder(ctx, id, &name2)>{t("settings.delete")}</button>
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
        if !util::confirm(t("settings.export_private_confirm")) {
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
            <h3>{t("settings.keys")}</h3>
            <p class="muted small">{t("settings.keys_hint")}</p>
            <div class="inline">
                <button on:click=export_public>{t("settings.export_public")}</button>
                <button class="danger" on:click=export_private>{t("settings.export_private")}</button>
            </div>
        </div>
    }
}
