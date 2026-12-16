//! Admin portal (`#/admin`): server status, users, outbound queue, DNS.
//! Only shown to administrators; the server enforces it as well.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{AdminOverview, AdminUser, DnsRecord, InviteResponse, QueueItem};

use crate::state::{Ctx, session};
use crate::util;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Users,
    Queue,
    Dns,
}

fn copy(text: &str) {
    let _ = util::window().navigator().clipboard().write_text(text);
}

fn uptime(secs: i64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

#[component]
pub fn AdminPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let tab = RwSignal::new(Tab::Overview);
    let is_admin = move || ctx.account.with(|a| a.as_ref().is_some_and(|a| a.is_admin));
    let tab_btn = move |t: Tab, label: &'static str| {
        view! {
            <button class="tab" class:active=move || tab.get() == t on:click=move |_| tab.set(t)>
                {label}
            </button>
        }
    };
    view! {
        <section class="settings admin">
            <h2>"Administration"</h2>
            <Show
                when=is_admin
                fallback=|| view! { <p class="muted">"Only administrators can open this page."</p> }
            >
                <nav class="tabs" role="tablist">
                    {tab_btn(Tab::Overview, "Overview")}
                    {tab_btn(Tab::Users, "Users")}
                    {tab_btn(Tab::Queue, "Outbound queue")}
                    {tab_btn(Tab::Dns, "DNS records")}
                </nav>
                {move || match tab.get() {
                    Tab::Overview => view! { <Overview /> }.into_any(),
                    Tab::Users => view! { <Users /> }.into_any(),
                    Tab::Queue => view! { <Queue /> }.into_any(),
                    Tab::Dns => view! { <Dns /> }.into_any(),
                }}
            </Show>
        </section>
    }
}

#[component]
fn Overview() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let data = RwSignal::new(None::<AdminOverview>);
    if let Some(s) = session() {
        spawn_local(async move {
            match s.admin_overview().await {
                Ok(o) => data.set(Some(o)),
                Err(e) => ctx.api_error(e),
            }
        });
    }
    move || {
        let Some(o) = data.get() else {
            return view! { <p class="muted">"Loading…"</p> }.into_any();
        };
        let tls = match &o.tls {
            None => "Not configured (behind a reverse proxy?)".to_string(),
            Some(t) if t.pending => "Let's Encrypt: waiting for the first certificate".to_string(),
            Some(t) => {
                let src = if t.source == "acme" {
                    "Let's Encrypt"
                } else {
                    "Certificate files"
                };
                match t.expires_at {
                    Some(e) => {
                        let days = (e - js_sys::Date::now() as i64 / 1000) / 86400;
                        format!("{src} · {} · expires in {days} days", t.names.join(", "))
                    }
                    None => src.to_string(),
                }
            }
        };
        let tls_warn = o.tls.as_ref().is_some_and(|t| {
            t.pending
                || t.expires_at
                    .is_some_and(|e| e - (js_sys::Date::now() as i64 / 1000) < 14 * 86400)
        });
        view! {
            <div class="stats">
                <div class="stat"><span class="num">{o.active_users}</span><span class="lbl">{format!("active users ({} total)", o.users)}</span></div>
                <div class="stat"><span class="num">{o.messages}</span><span class="lbl">"stored messages"</span></div>
                <div class="stat"><span class="num">{util::human_size(o.storage_bytes.max(0) as usize)}</span><span class="lbl">"encrypted mail"</span></div>
                <div class="stat" class:alert={o.queue_len > 0}><span class="num">{o.queue_len}</span><span class="lbl">"queued outbound"</span></div>
            </div>
            <div class="card">
                <h3>"Server"</h3>
                <dl class="details">
                    <dt>"Host name"</dt><dd>{o.hostname.clone()}</dd>
                    <dt>"Mail domains"</dt><dd>{o.domains.join(", ")}</dd>
                    <dt>"Version"</dt><dd>{format!("OnyxMail {}", o.version)}</dd>
                    <dt>"Uptime"</dt><dd>{uptime(o.uptime_secs)}</dd>
                    <dt>"TLS"</dt><dd class:warn-text=tls_warn>{tls}</dd>
                    <dt>"Inbound SMTP"</dt><dd>{o.smtp_listen.clone().unwrap_or_else(|| "disabled".into())}</dd>
                    <dt>"LMTP"</dt><dd>{o.lmtp.clone().unwrap_or_else(|| "disabled".into())}</dd>
                    <dt>"Outbound"</dt><dd>{o.relay.clone().map(|r| format!("via relay {r}")).unwrap_or_else(|| "direct to MX".into())}</dd>
                    <dt>"DKIM selector"</dt><dd>{o.dkim_selector.clone().unwrap_or_else(|| "disabled".into())}</dd>
                </dl>
                <p class="muted small">
                    "Message contents, subjects and senders are encrypted with each user's key. Administrators cannot read them."
                </p>
            </div>
        }
        .into_any()
    }
}

#[component]
fn InviteBox(inv: InviteResponse) -> impl IntoView {
    let url = inv.url.clone();
    let url2 = url.clone();
    view! {
        <div class="invite">
            <p>
                "Send this one-time signup link to " <strong>{inv.address.clone()}</strong>
                {format!(" (valid until {}):", util::long_date(inv.expires_at))}
            </p>
            <div class="hrow">
                <input type="text" class="mono" readonly value=url on:focus=|ev| {
                    use wasm_bindgen::JsCast;
                    if let Some(i) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                        i.select();
                    }
                } />
                <button on:click=move |_| copy(&url2)>"Copy"</button>
            </div>
            <p class="muted small">"They choose their password in the browser; their keys are created on their device."</p>
        </div>
    }
}

#[component]
fn Users() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let users = RwSignal::new(None::<Vec<AdminUser>>);
    let invite = RwSignal::new(None::<InviteResponse>);
    let address = RwSignal::new(String::new());
    let make_admin = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let my_id = move || ctx.account.with(|a| a.as_ref().map(|a| a.id));

    let reload = move || {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_users().await {
                Ok(u) => users.set(Some(u)),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    reload();

    let domain = ctx
        .account
        .get_untracked()
        .and_then(|a| a.username.split_once('@').map(|(_, d)| d.to_string()))
        .unwrap_or_default();
    let placeholder = format!("name@{domain}");

    let add = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let mut addr = address.get_untracked().trim().to_string();
        if addr.is_empty() {
            return;
        }
        if !addr.contains('@') {
            addr = format!("{addr}@{domain}");
        }
        let Some(s) = session() else { return };
        busy.set(true);
        spawn_local(async move {
            match s.admin_add_user(&addr, make_admin.get_untracked()).await {
                Ok(inv) => {
                    invite.set(Some(inv));
                    address.set(String::new());
                    make_admin.set(false);
                    reload();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let act = move |u: AdminUser, action: &'static str| {
        let question = match action {
            "disable" => format!(
                "Disable {}? They are signed out everywhere and their mail is refused until re-enabled.",
                u.address
            ),
            "reset" => format!(
                "Reset {}?\n\nTheir encryption keys and ALL their mail are permanently deleted — nobody can decrypt it without their old password. They get a new signup link.",
                u.address
            ),
            "delete" => format!("Permanently delete {} and all their mail?", u.address),
            _ => String::new(),
        };
        if !question.is_empty() && !util::confirm(&question) {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            let res = if action == "delete" {
                s.admin_delete_user(u.id).await.map(|()| None)
            } else {
                s.admin_user_action(u.id, action).await
            };
            match res {
                Ok(inv) => {
                    if inv.is_some() {
                        invite.set(inv);
                    }
                    reload();
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };

    view! {
        <form class="card" on:submit=add>
            <h3>"Add a user"</h3>
            <div class="hrow">
                <input type="text" placeholder=placeholder bind:value=address aria-label="Address" />
                <label class="check"><input type="checkbox" bind:checked=make_admin /> "Administrator"</label>
                <button type="submit" class="primary" disabled=busy>"Create signup link"</button>
            </div>
            {move || invite.get().map(|inv| view! { <InviteBox inv /> })}
        </form>
        <div class="card">
            <h3>"Users"</h3>
            {move || match users.get() {
                None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                Some(list) => view! {
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>"Address"</th><th>"State"</th><th class="num">"Messages"</th><th class="num">"Storage"</th><th></th></tr></thead>
                        <tbody>
                            {list.into_iter().map(|u| {
                                let me = my_id() == Some(u.id);
                                let state = u.state.clone();
                                let (u1, u2, u3, u4, u5) = (u.clone(), u.clone(), u.clone(), u.clone(), u.clone());
                                view! {
                                    <tr>
                                        <td>
                                            <div>{u.address.clone()} {u.is_admin.then(|| view! { <span class="badge">"admin"</span> })} {me.then(|| view! { <span class="muted small">" (you)"</span> })}</div>
                                            {(!u.aliases.is_empty()).then(|| view! { <div class="muted small">{format!("aliases: {}", u.aliases.join(", "))}</div> })}
                                        </td>
                                        <td><span class=format!("pill state-{state}")>{state.clone()}</span></td>
                                        <td class="num">{u.messages}</td>
                                        <td class="num">{util::human_size(u.storage_bytes.max(0) as usize)}</td>
                                        <td class="actions">
                                            {(state == "invited").then(|| view! { <button class="small" on:click=move |_| act(u1.clone(), "invite")>"New link"</button> })}
                                            {(!me && state == "disabled").then(|| view! { <button class="small" on:click=move |_| act(u2.clone(), "enable")>"Enable"</button> })}
                                            {(!me && state != "disabled").then(|| view! { <button class="small" on:click=move |_| act(u5.clone(), "disable")>"Disable"</button> })}
                                            {(!me && state == "active").then(|| view! { <button class="small danger" on:click=move |_| act(u3.clone(), "reset")>"Reset"</button> })}
                                            {(!me).then(|| view! { <button class="small danger" on:click=move |_| act(u4.clone(), "delete")>"Delete"</button> })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any(),
            }}
            <p class="muted small">
                "Forgotten passwords cannot be recovered: mail is encrypted with a key only the user's password unlocks. Reset gives the user a fresh, empty account."
            </p>
        </div>
    }
}

#[component]
fn Queue() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let items = RwSignal::new(None::<Vec<QueueItem>>);
    let reload = move || {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_queue().await {
                Ok(q) => items.set(Some(q)),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    reload();
    let retry = move |_| {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_queue_retry().await {
                Ok(n) => ctx.info(format!("Retrying {n} message(s) now.")),
                Err(e) => ctx.api_error(e),
            }
            util::sleep(1500).await;
            reload();
        });
    };
    let drop_item = move |id: i64| {
        if !util::confirm("Drop this message from the queue? The sender is not notified.") {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            if let Err(e) = s.admin_queue_delete(id).await {
                ctx.api_error(e);
            }
            reload();
        });
    };
    view! {
        <div class="card">
            <div class="hrow spread">
                <h3>"Outbound queue"</h3>
                <div class="hrow">
                    <button class="small" on:click=move |_| reload()>"Refresh"</button>
                    <button class="small primary" on:click=retry>"Retry all now"</button>
                </div>
            </div>
            <p class="muted small">"Messages to other servers that could not be delivered yet. They are retried with back-off and bounced to the sender after the retry period."</p>
            {move || match items.get() {
                None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                Some(q) if q.is_empty() => view! { <p class="empty-note">"The queue is empty: all outbound mail has been delivered."</p> }.into_any(),
                Some(q) => view! {
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>"From"</th><th>"To"</th><th class="num">"Attempts"</th><th>"Next try"</th><th>"Last error"</th><th></th></tr></thead>
                        <tbody>
                            {q.into_iter().map(|i| {
                                let id = i.id;
                                view! {
                                    <tr>
                                        <td>{i.from}</td>
                                        <td>{i.rcpts.join(", ")}</td>
                                        <td class="num">{i.attempts}</td>
                                        <td>{util::short_date(i.next_attempt)}</td>
                                        <td class="small mono err-cell">{i.last_error.unwrap_or_default()}</td>
                                        <td class="actions"><button class="small danger" on:click=move |_| drop_item(id)>"Drop"</button></td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

#[component]
fn Dns() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let recs = RwSignal::new(None::<Vec<DnsRecord>>);
    if let Some(s) = session() {
        spawn_local(async move {
            match s.admin_dns().await {
                Ok(r) => recs.set(Some(r)),
                Err(e) => ctx.api_error(e),
            }
        });
    }
    view! {
        <div class="card">
            <h3>"DNS records"</h3>
            <p class="muted small">"Publish these at your DNS provider so other servers deliver to you and trust your mail (SPF, DKIM, DMARC)."</p>
            {move || match recs.get() {
                None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                Some(r) => view! {
                    <div class="table-wrap">
                    <table class="table dns">
                        <thead><tr><th>"Name"</th><th>"Type"</th><th>"Value"</th><th></th></tr></thead>
                        <tbody>
                            {r.into_iter().map(|r| {
                                let v = r.value.clone();
                                view! {
                                    <tr>
                                        <td class="mono">{r.name}</td>
                                        <td>{r.rtype}</td>
                                        <td>
                                            <div class="mono value">{r.value}</div>
                                            {r.note.map(|n| view! { <div class="muted small">{n}</div> })}
                                        </td>
                                        <td class="actions"><button class="small" on:click=move |_| copy(&v)>"Copy"</button></td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}
