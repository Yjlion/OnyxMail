//! Password-protected mail: the page outside recipients open
//! (`#/secure/<token>`), and the sender's banner on the Sent copy.

use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Client;
use onyx_proto::{ExternalInfo, ExternalOpen};

use crate::i18n::{t, tf};
use crate::message::{Parsed, parse};
use crate::reader::MessageBody;
use crate::state::{Ctx, session};
use crate::util;

#[derive(Clone)]
enum Stage {
    Loading,
    /// Expired, revoked or never existed.
    Gone,
    Failed(String),
    Locked(Arc<ExternalOpen>),
    Open(Arc<Parsed>),
}

/// The recipient's page: ask for the password, decrypt in the browser.
#[component]
pub fn SecurePage(token: String) -> impl IntoView {
    let stage = RwSignal::new(Stage::Loading);
    let password = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<&'static str>);

    spawn_local(async move {
        match Client::new(&util::origin()).secure_open(&token).await {
            Ok(o) => stage.set(Stage::Locked(Arc::new(o))),
            Err(onyx_client::Error::Api { status: 404, .. }) => stage.set(Stage::Gone),
            Err(onyx_client::Error::Api { status: 429, .. }) => {
                stage.set(Stage::Failed(t("secure.busy").into()))
            }
            Err(e) => stage.set(Stage::Failed(e.to_string())),
        }
    });

    let unlock = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Stage::Locked(o) = stage.get_untracked() else {
            return;
        };
        let pw = password.get_untracked();
        if pw.is_empty() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        spawn_local(async move {
            // Let the spinner paint before the (blocking) key derivation.
            util::sleep(50).await;
            match onyx_crypto::message::decrypt_with_password(&pw, &o.ciphertext.0) {
                Ok(raw) => {
                    password.set(String::new());
                    stage.set(Stage::Open(Arc::new(parse(raw, 0, Default::default()))));
                }
                Err(_) => err.set(Some(t("secure.wrong"))),
            }
            busy.set(false);
        });
    };

    view! {
        <div class="secure-page">
            {move || match stage.get() {
                Stage::Open(p) => view! {
                    <div class="secure-open">
                        <p class="notice small">{t("secure.opened_note")}</p>
                        <MessageBody p auth=None />
                    </div>
                }.into_any(),
                other => view! {
                    <div class="auth">
                        <form class="card" on:submit=unlock>
                            <div class="brand big">
                                <span class="logo" aria-hidden="true"></span>
                                "OnyxMail"
                            </div>
                            {match other {
                                Stage::Loading => view! { <p class="muted center-text">{t("app.loading_short")}</p> }.into_any(),
                                Stage::Gone => view! {
                                    <h1>{t("secure.gone_title")}</h1>
                                    <p class="muted center-text">{t("secure.gone")}</p>
                                }.into_any(),
                                Stage::Failed(e) => view! { <p class="error">{e}</p> }.into_any(),
                                Stage::Locked(o) => view! {
                                    <h1>{t("secure.title")}</h1>
                                    <p class="center-text">
                                        {tf("secure.from", &[("sender", &o.sender)])}
                                    </p>
                                    {o.hint.clone().map(|h| view! {
                                        <p class="muted center-text">{t("secure.hint")} " " <span dir="auto">{h}</span></p>
                                    })}
                                    <label>
                                        {t("secure.password")}
                                        <input
                                            type="password"
                                            autocomplete="off"
                                            required
                                            autofocus
                                            bind:value=password
                                        />
                                    </label>
                                    {move || err.get().map(|e| view! { <p class="error">{e}</p> })}
                                    <button type="submit" class="primary wide" disabled=busy>
                                        {move || if busy.get() { t("secure.opening") } else { t("secure.open") }}
                                    </button>
                                    <p class="muted small center-text">
                                        {tf("secure.until", &[("date", &util::long_date(o.expires_at))])}
                                    </p>
                                    <p class="muted small center-text">{t("secure.explain")}</p>
                                }.into_any(),
                                Stage::Open(_) => ().into_any(),
                            }}
                        </form>
                        <div class="auth-lang"><crate::auth::LangPicker /></div>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

/// On a sent message whose outside recipients got a password-protected
/// link: its state, and a button to revoke it.
#[component]
pub fn ExternalBanner(id: i64) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    // None: loading; Some(None): expired or revoked.
    let info = RwSignal::new(None::<Option<ExternalInfo>>);
    if let Some(s) = session() {
        spawn_local(async move {
            match s.external_messages().await {
                Ok(l) => info.set(Some(l.into_iter().find(|e| e.id == id))),
                Err(e) => ctx.api_error(e),
            }
        });
    }
    let revoke = move |_| {
        if !util::confirm(t("secure.revoke_confirm")) {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.revoke_external(id).await {
                Ok(()) => {
                    info.set(Some(None));
                    ctx.info(t("secure.revoked"));
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    move || {
        info.get().map(|i| match i {
            Some(e) => view! {
                <div class="notice external-banner">
                    <span>
                        "🔒 " {tf("secure.banner", &[("date", &util::long_date(e.expires_at))])}
                        " · "
                        {match e.opened_at {
                            Some(ts) => tf("secure.opened_at", &[("date", &util::long_date(ts))]),
                            None => t("secure.not_opened").to_string(),
                        }}
                    </span>
                    <button type="button" class="small danger" on:click=revoke>{t("secure.revoke")}</button>
                </div>
            }.into_any(),
            None => view! {
                <div class="notice external-banner muted">"🔒 " {t("secure.banner_gone")}</div>
            }.into_any(),
        })
    }
}
