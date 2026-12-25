//! Notifications of new mail while the page is closed (Web Push).
//!
//! Switched on per browser. The browser gives us an address at its push
//! service; the server sends short encrypted notes there, which `sw.js`
//! shows. Nothing secret is kept: only which account the browser is signed
//! up for, and the notification texts in the user's language.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Session;
use onyx_proto::{PushDevice, PushSubscribeRequest};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::i18n::{t, tf};
use crate::state::{Ctx, session};
use crate::util;

/// localStorage: the account, a space, "1" if senders are shown.
const KEY: &str = "onyx.push";

fn storage() -> Option<web_sys::Storage> {
    util::window().local_storage().ok().flatten()
}

/// The account this browser is signed up for, and whether to show senders.
fn saved() -> Option<(String, bool)> {
    let v = storage()?.get_item(KEY).ok()??;
    let (account, sender) = v.split_once(' ')?;
    Some((account.to_string(), sender == "1"))
}

fn save(account: &str, sender: bool) {
    if let Some(s) = storage() {
        let _ = s.set_item(KEY, &format!("{account} {}", u8::from(sender)));
    }
}

fn forget() {
    if let Some(s) = storage() {
        let _ = s.remove_item(KEY);
    }
}

fn has(object: &JsValue, name: &str) -> bool {
    js_sys::Reflect::has(object, &name.into()).unwrap_or(false)
}

#[derive(Clone, Copy, PartialEq)]
enum Support {
    Yes,
    /// Safari on iPhone and iPad: only for an installed web app.
    InstallFirst,
    No,
}

fn support() -> Support {
    let w = util::window();
    let nav = w.navigator();
    if has(&nav, "serviceWorker") && has(&w, "PushManager") && has(&w, "Notification") {
        return Support::Yes;
    }
    let ua = nav.user_agent().unwrap_or_default();
    if w.is_secure_context() && (ua.contains("iPhone") || ua.contains("iPad")) {
        return Support::InstallFirst;
    }
    Support::No
}

/// "Firefox, Linux": enough to recognise a device in the list.
fn device_label() -> String {
    let ua = util::window().navigator().user_agent().unwrap_or_default();
    crate::pure::browser_label(&ua)
}

async fn registration() -> Result<web_sys::ServiceWorkerRegistration, JsValue> {
    let sw = util::window().navigator().service_worker();
    JsFuture::from(sw.register("/sw.js")).await?;
    Ok(JsFuture::from(sw.ready()?).await?.unchecked_into())
}

async fn existing() -> Result<Option<web_sys::PushSubscription>, JsValue> {
    let push = registration().await?.push_manager()?;
    Ok(JsFuture::from(push.get_subscription()?)
        .await?
        .dyn_into()
        .ok())
}

/// Leave the texts where the service worker finds them.
async fn save_texts() -> Result<(), JsValue> {
    let json = serde_json::json!({
        "one": t("push.one"),
        "from": t("push.from"),
        "many": t("push.many"),
        "reminder": t("push.reminder"),
        "lang": crate::i18n::current().code(),
    });
    let cache: web_sys::Cache = JsFuture::from(util::window().caches()?.open("onyx-push"))
        .await?
        .unchecked_into();
    let body = web_sys::Response::new_with_opt_str(Some(&json.to_string()))?;
    JsFuture::from(cache.put_with_str("/push-texts", &body)).await?;
    Ok(())
}

fn js_text(e: JsValue) -> String {
    e.dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.message()))
        .unwrap_or_else(|| t("push.failed").to_string())
}

/// Subscribe this browser and tell the server; also used to renew.
async fn subscribe(s: &Session, sender: bool) -> Result<PushDevice, String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    let key = s
        .push_key()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| t("push.server_off").to_string())?;
    let key = B64URL.decode(key).map_err(|e| e.to_string())?;
    let sub = subscription(&key).await.map_err(js_text)?;
    let field = |name| -> Result<String, String> {
        let buf = sub.get_key(name).map_err(js_text)?;
        let buf = buf.ok_or_else(|| t("push.failed").to_string())?;
        Ok(B64URL.encode(js_sys::Uint8Array::new(&buf).to_vec()))
    };
    let req = PushSubscribeRequest {
        endpoint: sub.endpoint(),
        p256dh: field(web_sys::PushEncryptionKeyName::P256dh)?,
        auth: field(web_sys::PushEncryptionKeyName::Auth)?,
        show_sender: sender,
        label: device_label(),
    };
    let d = s.push_subscribe(&req).await.map_err(|e| e.to_string())?;
    save(&s.account.username, sender);
    let _ = save_texts().await;
    Ok(d)
}

async fn subscription(key: &[u8]) -> Result<web_sys::PushSubscription, JsValue> {
    let push = registration().await?.push_manager()?;
    let opts = web_sys::PushSubscriptionOptionsInit::new();
    opts.set_user_visible_only(true);
    opts.set_application_server_key(&js_sys::Uint8Array::from(key));
    match JsFuture::from(push.subscribe_with_options(&opts)?).await {
        Ok(s) => Ok(s.unchecked_into()),
        Err(e) => {
            // Subscribed with another key, from before the server secret
            // changed: start again.
            let old = JsFuture::from(push.get_subscription()?).await?;
            let Ok(old) = old.dyn_into::<web_sys::PushSubscription>() else {
                return Err(e);
            };
            JsFuture::from(old.unsubscribe()?).await?;
            let s = JsFuture::from(push.subscribe_with_options(&opts)?).await?;
            Ok(s.unchecked_into())
        }
    }
}

/// End notifications in this browser, whoever they were for.
async fn unsubscribe_browser() {
    forget();
    if let Ok(Some(s)) = existing().await
        && let Ok(p) = s.unsubscribe()
    {
        let _ = JsFuture::from(p).await;
    }
}

/// This browser's entry in the server's list.
async fn own_id() -> Option<String> {
    let sub = existing().await.ok()??;
    Some(crate::pure::push_id(&sub.endpoint()))
}

/// After signing in: renew this browser's registration, which also brings
/// it back after a password change ended all of them.
pub fn renew() {
    let Some(s) = session() else { return };
    if support() != Support::Yes {
        return;
    }
    let Some((account, sender)) = saved() else {
        return;
    };
    if account != s.account.username
        || web_sys::Notification::permission() != web_sys::NotificationPermission::Granted
    {
        return;
    }
    spawn_local(async move {
        if let Err(e) = subscribe(&s, sender).await {
            web_sys::console::warn_1(&format!("notifications: {e}").into());
        }
    });
}

/// Before signing out: this browser gets no more notifications for the
/// account.
pub async fn sign_out(s: &Session) {
    if saved().is_none_or(|(a, _)| a != s.account.username) || support() != Support::Yes {
        return;
    }
    if let Some(id) = own_id().await {
        let _ = s.push_unsubscribe(&id).await;
    }
    unsubscribe_browser().await;
}

/// Follow the service worker when a notification is clicked.
pub fn listen() {
    if support() != Support::Yes {
        return;
    }
    let go = Closure::<dyn Fn(web_sys::MessageEvent)>::new(|ev: web_sys::MessageEvent| {
        let to = js_sys::Reflect::get(&ev.data(), &"go".into())
            .ok()
            .and_then(|v| v.as_string());
        // Only the service worker of this site can send this.
        if let Some(to) = to.filter(|t| t.starts_with("#/")) {
            util::navigate(&to);
        }
    });
    let sw = util::window().navigator().service_worker();
    sw.set_onmessage(Some(go.as_ref().unchecked_ref()));
    go.forget();
}

#[component]
pub fn PushCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let can = support();
    let on = RwSignal::new(false);
    let sender = RwSignal::new(saved().is_none_or(|(_, s)| s));
    let busy = RwSignal::new(false);
    let own = RwSignal::new(None::<String>);
    let devices = RwSignal::new(Vec::<PushDevice>::new());

    let reload = move || {
        let Some(s) = session() else { return };
        spawn_local(async move {
            if can == Support::Yes && saved().is_some_and(|(a, _)| a == s.account.username) {
                let id = own_id().await;
                own.try_set(id);
            } else {
                own.try_set(None);
            }
            if let Ok(d) = s.push_devices().await {
                let mine = own.try_get_untracked().flatten();
                let listed = d.iter().find(|d| Some(&d.id) == mine.as_ref());
                on.try_set(listed.is_some());
                devices.try_set(d);
            }
        });
    };
    reload();

    let set = move |want: bool| {
        let Some(s) = session() else { return };
        busy.set(true);
        // Asking has to follow the click directly, or browsers refuse.
        let asked = if want {
            web_sys::Notification::request_permission().ok()
        } else {
            None
        };
        spawn_local(async move {
            if want {
                let granted = match asked {
                    Some(p) => JsFuture::from(p).await.ok().and_then(|v| v.as_string()),
                    None => None,
                };
                if granted.as_deref() != Some("granted") {
                    ctx.error(t("push.denied"));
                } else {
                    if saved().is_some_and(|(a, _)| a != s.account.username) {
                        unsubscribe_browser().await;
                    }
                    if let Err(e) = subscribe(&s, sender.get_untracked()).await {
                        ctx.error(e);
                    }
                }
            } else {
                sign_out(&s).await;
            }
            busy.try_set(false);
            reload();
        });
    };
    let set_sender = move |show: bool| {
        sender.set(show);
        if on.get_untracked() {
            set(true);
        }
    };
    let remove = move |id: String| {
        if own.get_untracked().as_ref() == Some(&id) {
            return set(false);
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            if let Err(e) = s.push_unsubscribe(&id).await {
                ctx.api_error(e);
            }
            reload();
        });
    };

    view! {
        <div class="card">
            <h3>{t("push.title")}</h3>
            <p class="muted small">{t("push.hint")}</p>
            {match can {
                Support::No => view! { <p class="muted">{t("push.unsupported")}</p> }.into_any(),
                Support::InstallFirst => view! { <p class="muted">{t("push.install_first")}</p> }.into_any(),
                Support::Yes => view! {
                    <label class="check">
                        <input type="checkbox" prop:checked=move || on.get() disabled=busy
                            on:change=move |ev| set(event_target_checked(&ev)) />
                        {t("push.enable")}
                    </label>
                    <label class="check">
                        <input type="checkbox" prop:checked=move || sender.get() disabled=busy
                            on:change=move |ev| set_sender(event_target_checked(&ev)) />
                        {t("push.show_sender")}
                    </label>
                }.into_any(),
            }}
            <Show when=move || !devices.with(Vec::is_empty)>
                <h4>{t("push.devices")}</h4>
                <ul class="plain-list">
                    {move || devices.get().into_iter().map(|d| {
                        let id = d.id.clone();
                        let this = own.get().as_ref() == Some(&d.id);
                        view! {
                            <li>
                                <span>
                                    <span dir="auto">{d.label.clone()}</span>
                                    {this.then(|| view! { " " <span class="badge">{t("push.this_device")}</span> })}
                                    " "<span class="muted small">{tf("push.since", &[("date", &util::short_date(d.created_at))])}</span>
                                </span>
                                <button class="link small danger" on:click=move |_| remove(id.clone())>{t("push.remove")}</button>
                            </li>
                        }
                    }).collect_view()}
                </ul>
            </Show>
        </div>
    }
}
