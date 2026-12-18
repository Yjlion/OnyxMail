//! Admin portal (`#/admin`): server status, users, outbound queue, DNS,
//! DMARC reports.
//! Only shown to administrators; the server enforces it as well.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{AdminOverview, AdminUser, CatchAll, DnsRecord, InviteResponse, QueueItem};

use crate::i18n::{t, tf};
use crate::state::{Ctx, session};
use crate::util;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Users,
    Queue,
    Dns,
    Dmarc,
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
            <h2>{t("admin.title")}</h2>
            <Show
                when=is_admin
                fallback=|| view! { <p class="muted">{t("admin.only")}</p> }
            >
                <nav class="tabs" role="tablist">
                    {tab_btn(Tab::Overview, t("admin.tab.overview"))}
                    {tab_btn(Tab::Users, t("admin.tab.users"))}
                    {tab_btn(Tab::Queue, t("admin.tab.queue"))}
                    {tab_btn(Tab::Dns, t("admin.tab.dns"))}
                    {tab_btn(Tab::Dmarc, t("admin.tab.dmarc"))}
                </nav>
                {move || match tab.get() {
                    Tab::Overview => view! { <Overview /> }.into_any(),
                    Tab::Users => view! { <Users /> }.into_any(),
                    Tab::Queue => view! { <Queue /> }.into_any(),
                    Tab::Dns => view! { <Dns /> }.into_any(),
                    Tab::Dmarc => view! { <crate::dmarc::DmarcTab /> }.into_any(),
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
            return view! { <p class="muted">{t("app.loading_short")}</p> }.into_any();
        };
        let tls = match &o.tls {
            None => t("admin.tls_none").to_string(),
            Some(ts) if ts.pending => t("admin.tls_pending").to_string(),
            Some(ts) => {
                let src = if ts.source == "acme" {
                    t("admin.tls_acme")
                } else {
                    t("admin.tls_files")
                };
                match ts.expires_at {
                    Some(e) => {
                        let days = (e - js_sys::Date::now() as i64 / 1000) / 86400;
                        tf(
                            "admin.tls_expires",
                            &[
                                ("source", src),
                                ("names", &ts.names.join(", ")),
                                ("days", &days.to_string()),
                            ],
                        )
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
                <div class="stat"><span class="num">{o.active_users}</span><span class="lbl">{tf("admin.active_users", &[("total", &o.users.to_string())])}</span></div>
                <div class="stat"><span class="num">{o.messages}</span><span class="lbl">{t("admin.stored_messages")}</span></div>
                <div class="stat"><span class="num">{util::human_size(o.storage_bytes.max(0) as usize)}</span><span class="lbl">{t("admin.encrypted_mail")}</span></div>
                <div class="stat" class:alert={o.queue_len > 0}><span class="num">{o.queue_len}</span><span class="lbl">{t("admin.queued")}</span></div>
            </div>
            <div class="card">
                <h3>{t("admin.server")}</h3>
                <dl class="details">
                    <dt>{t("admin.hostname")}</dt><dd>{o.hostname.clone()}</dd>
                    <dt>{t("admin.domains")}</dt><dd>{o.domains.join(", ")}</dd>
                    <dt>{t("admin.version")}</dt><dd>{format!("OnyxMail {}", o.version)}</dd>
                    <dt>{t("admin.uptime")}</dt><dd>{uptime(o.uptime_secs)}</dd>
                    <dt>{t("admin.tls")}</dt><dd class:warn-text=tls_warn>{tls}</dd>
                    <dt>{t("admin.smtp_in")}</dt><dd>{o.smtp_listen.clone().unwrap_or_else(|| t("admin.disabled").into())}</dd>
                    <dt>{t("admin.lmtp")}</dt><dd>{o.lmtp.clone().unwrap_or_else(|| t("admin.disabled").into())}</dd>
                    <dt>{t("admin.outbound")}</dt><dd>{o.relay.clone().map(|r| tf("admin.via_relay", &[("relay", &r)])).unwrap_or_else(|| t("admin.direct").into())}</dd>
                    <dt>{t("admin.dkim")}</dt><dd>{o.dkim_selector.clone().unwrap_or_else(|| t("admin.disabled").into())}</dd>
                </dl>
                <p class="muted small">{t("admin.cannot_read")}</p>
            </div>
            {o.replication.clone().map(|r| {
                let changes = |n: i64| tf("admin.repl.changes", &[("n", &n.to_string())]);
                view! {
                    <div class="card">
                        <h3>{t("admin.replication")}</h3>
                        <dl class="details">
                            <dt>{t("admin.repl.peer")}</dt>
                            <dd><span class="mono" dir="ltr">{r.peer_url.clone()}</span> {format!(" ({} → {})", r.node_id, if r.node_id == "a" { "b" } else { "a" })}</dd>
                            <dt>{t("admin.repl.status")}</dt>
                            <dd class:warn-text=!r.connected>
                                {if r.connected { t("admin.repl.connected") } else { t("admin.repl.unreachable") }}
                                {r.last_error.clone().map(|e| view! { <span class="muted small">{format!(" — {e}")}</span> })}
                            </dd>
                            <dt>{t("admin.repl.last_contact")}</dt>
                            <dd>{r.last_contact.map(util::long_date).unwrap_or_else(|| t("admin.repl.never").into())}</dd>
                            <dt>{t("admin.repl.behind")}</dt><dd>{changes(r.behind)}</dd>
                            <dt>{t("admin.repl.unsent")}</dt><dd>{changes(r.unsent)}</dd>
                            <dt>{t("admin.repl.conflicts")}</dt><dd>{r.conflicts}</dd>
                        </dl>
                        <p class="muted small">{t("admin.repl.hint")}</p>
                    </div>
                }
            })}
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
                {t("admin.invite_send")} <strong dir="ltr">{inv.address.clone()}</strong>
                {tf("admin.invite_valid", &[("date", &util::long_date(inv.expires_at))])}
            </p>
            <div class="hrow">
                <input type="text" class="mono" readonly value=url on:focus=|ev| {
                    use wasm_bindgen::JsCast;
                    if let Some(i) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                        i.select();
                    }
                } />
                <button on:click=move |_| copy(&url2)>{t("app.copy")}</button>
            </div>
            <p class="muted small">{t("admin.invite_hint")}</p>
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
            "disable" => tf("admin.confirm_disable", &[("user", &u.address)]),
            "reset" => tf("admin.confirm_reset", &[("user", &u.address)]),
            "reset-2fa" => tf("admin.confirm_reset_2fa", &[("user", &u.address)]),
            "delete" => tf("admin.confirm_delete", &[("user", &u.address)]),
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

    let set_quota = move |u: AdminUser| {
        let current = if u.quota_custom {
            u.quota.map_or("0".to_string(), |q| {
                util::human_size(q as usize).replace(' ', "")
            })
        } else {
            String::new()
        };
        let Some(answer) =
            util::prompt(&tf("admin.quota_prompt", &[("user", &u.address)]), &current)
        else {
            return;
        };
        let answer = answer.trim().to_string();
        let quota = if answer.is_empty() {
            None
        } else {
            match onyx_proto::parse_size(&answer) {
                Some(q) => Some(q),
                None => {
                    ctx.error(tf("admin.quota_invalid", &[("value", &answer)]));
                    return;
                }
            }
        };
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_set_quota(u.id, quota).await {
                Ok(list) => users.set(Some(list)),
                Err(e) => ctx.api_error(e),
            }
        });
    };

    view! {
        <form class="card" on:submit=add>
            <h3>{t("admin.add_user")}</h3>
            <div class="hrow">
                <input type="text" placeholder=placeholder bind:value=address aria-label=t("admin.col.address") dir="ltr" />
                <label class="check"><input type="checkbox" bind:checked=make_admin /> {t("admin.make_admin")}</label>
                <button type="submit" class="primary" disabled=busy>{t("admin.create_link")}</button>
            </div>
            {move || invite.get().map(|inv| view! { <InviteBox inv /> })}
        </form>
        <div class="card">
            <h3>{t("admin.users")}</h3>
            {move || match users.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(list) => view! {
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>{t("admin.col.address")}</th><th>{t("admin.col.state")}</th><th class="num">{t("admin.col.messages")}</th><th class="num">{t("admin.col.storage")}</th><th></th></tr></thead>
                        <tbody>
                            {list.into_iter().map(|u| {
                                let me = my_id() == Some(u.id);
                                let state = u.state.clone();
                                let (u1, u2, u3, u4, u5, u6, u7) = (u.clone(), u.clone(), u.clone(), u.clone(), u.clone(), u.clone(), u.clone());
                                let quota = match u.quota {
                                    Some(q) => util::human_size(q as usize),
                                    None => t("admin.unlimited").to_string(),
                                };
                                let quota = if u.quota_custom { quota } else { format!("{quota} {}", t("admin.default_suffix")) };
                                let state_label = match state.as_str() { "active" => t("admin.state.active"), "invited" => t("admin.state.invited"), _ => t("admin.state.disabled") };
                                view! {
                                    <tr>
                                        <td>
                                            <div><span dir="ltr">{u.address.clone()}</span> {u.is_admin.then(|| view! { <span class="badge">{t("admin.badge_admin")}</span> })} {u.totp.then(|| view! { <span class="badge">"2FA"</span> })} {(u.passkeys > 0).then(|| view! { <span class="badge" title=t("passkey.title")>{format!("🔑 {}", u.passkeys)}</span> })} {me.then(|| view! { <span class="muted small">{t("admin.you")}</span> })}</div>
                                            {(!u.aliases.is_empty()).then(|| view! { <div class="muted small" dir="auto">{tf("admin.aliases", &[("list", &u.aliases.join(", "))])}</div> })}
                                        </td>
                                        <td><span class=format!("pill state-{state}")>{state_label}</span></td>
                                        <td class="num">{u.messages}</td>
                                        <td class="num">
                                            <div>{util::human_size(u.storage_bytes.max(0) as usize)}</div>
                                            <button class="link small muted" title=t("admin.quota") on:click=move |_| set_quota(u7.clone())>{quota}</button>
                                        </td>
                                        <td class="actions">
                                            {(state == "invited").then(|| view! { <button class="small" on:click=move |_| act(u1.clone(), "invite")>{t("admin.new_link")}</button> })}
                                            {(!me && state == "disabled").then(|| view! { <button class="small" on:click=move |_| act(u2.clone(), "enable")>{t("admin.enable")}</button> })}
                                            {(!me && state != "disabled").then(|| view! { <button class="small" on:click=move |_| act(u5.clone(), "disable")>{t("admin.disable")}</button> })}
                                            {(!me && state == "active").then(|| view! { <button class="small danger" on:click=move |_| act(u3.clone(), "reset")>{t("admin.reset")}</button> })}
                                            {(!me && (u.totp || u.passkeys > 0)).then(|| view! { <button class="small" on:click=move |_| act(u6.clone(), "reset-2fa")>{t("admin.reset_2fa")}</button> })}
                                            {(!me).then(|| view! { <button class="small danger" on:click=move |_| act(u4.clone(), "delete")>{t("admin.delete")}</button> })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any(),
            }}
            <p class="muted small">{t("admin.users_hint")}</p>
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
                Ok(n) => ctx.info(tf("admin.retrying", &[("n", &n.to_string())])),
                Err(e) => ctx.api_error(e),
            }
            util::sleep(1500).await;
            reload();
        });
    };
    let drop_item = move |id: i64| {
        if !util::confirm(t("admin.drop_confirm")) {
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
                <h3>{t("admin.tab.queue")}</h3>
                <div class="hrow">
                    <button class="small" on:click=move |_| reload()>{t("admin.refresh")}</button>
                    <button class="small primary" on:click=retry>{t("admin.retry_all")}</button>
                </div>
            </div>
            <p class="muted small">{t("admin.queue_hint")}</p>
            {move || match items.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(q) if q.is_empty() => view! { <p class="empty-note">{t("admin.queue_empty")}</p> }.into_any(),
                Some(q) => view! {
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>{t("admin.col.from")}</th><th>{t("admin.col.to")}</th><th class="num">{t("admin.col.attempts")}</th><th>{t("admin.col.next")}</th><th>{t("admin.col.error")}</th><th></th></tr></thead>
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
                                        <td class="actions"><button class="small danger" on:click=move |_| drop_item(id)>{t("admin.drop")}</button></td>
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
    // The configured domains are the names of the MX records.
    let domains = Signal::derive(move || {
        recs.with(|r| {
            r.iter()
                .flatten()
                .filter(|r| r.rtype == "MX")
                .map(|r| r.name.clone())
                .collect::<Vec<_>>()
        })
    });
    view! {
        <CatchAllCard domains />
        <div class="card">
            <h3>{t("admin.tab.dns")}</h3>
            <p class="muted small">{t("admin.dns_hint")}</p>
            {move || match recs.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(r) => view! {
                    <div class="table-wrap">
                    <table class="table dns">
                        <thead><tr><th>{t("admin.col.name")}</th><th>{t("admin.col.type")}</th><th>{t("admin.col.value")}</th><th></th></tr></thead>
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
                                        <td class="actions"><button class="small" on:click=move |_| copy(&v)>{t("app.copy")}</button></td>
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
fn CatchAllCard(domains: Signal<Vec<String>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(None::<Vec<CatchAll>>);
    let users = RwSignal::new(Vec::<String>::new());
    let domain = RwSignal::new(String::new());
    let user = RwSignal::new(String::new());
    let reload = move || {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_catchall().await {
                Ok(c) => list.set(Some(c)),
                Err(e) => ctx.api_error(e),
            }
            if let Ok(u) = s.admin_users().await {
                users.set(
                    u.into_iter()
                        .filter(|u| u.state == "active")
                        .map(|u| u.address)
                        .collect(),
                );
            }
        });
    };
    reload();
    let set = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let d = domain.get_untracked();
        let d = if d.is_empty() {
            domains.get_untracked().first().cloned().unwrap_or_default()
        } else {
            d
        };
        let u = user.get_untracked();
        let u = if u.is_empty() {
            users.get_untracked().first().cloned().unwrap_or_default()
        } else {
            u
        };
        if d.is_empty() || u.is_empty() {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            if let Err(e) = s.admin_set_catchall(&d, &u).await {
                ctx.api_error(e);
            }
            reload();
        });
    };
    let remove = move |d: String| {
        if !util::confirm(&tf("admin.catchall_confirm", &[("domain", &d)])) {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            if let Err(e) = s.admin_clear_catchall(&d).await {
                ctx.api_error(e);
            }
            reload();
        });
    };
    view! {
        <div class="card">
            <h3>{t("admin.catchall")}</h3>
            <p class="muted small">{t("admin.catchall_hint")}</p>
            {move || match list.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(l) if l.is_empty() => view! { <p class="empty-note">{t("admin.catchall_none")}</p> }.into_any(),
                Some(l) => view! {
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr><th>{t("admin.col.domain")}</th><th>{t("admin.col.delivers_to")}</th><th></th></tr></thead>
                        <tbody>
                            {l.into_iter().map(|c| {
                                let d = c.domain.clone();
                                view! {
                                    <tr>
                                        <td class="mono" dir="ltr">{format!("*@{}", c.domain)}</td>
                                        <td dir="ltr">{c.user}</td>
                                        <td class="actions"><button class="small danger" on:click=move |_| remove(d.clone())>{t("admin.catchall_remove")}</button></td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any(),
            }}
            <form class="hrow" on:submit=set>
                <select aria-label=t("admin.col.domain") on:change=move |ev| domain.set(event_target_value(&ev))>
                    {move || domains.get().into_iter().map(|d| view! { <option value=d.clone()>{format!("*@{d}")}</option> }).collect_view()}
                </select>
                <select aria-label=t("admin.col.delivers_to") on:change=move |ev| user.set(event_target_value(&ev))>
                    {move || users.get().into_iter().map(|u| view! { <option value=u.clone()>{u.clone()}</option> }).collect_view()}
                </select>
                <button type="submit" class="primary small">{t("admin.catchall_set")}</button>
            </form>
        </div>
    }
}
