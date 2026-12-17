//! Masked email in the settings: one address per website, each of which can
//! be turned off or deleted on its own.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::MaskedEntry;
use onyx_proto::{MaskedLabel, masked_state as ms};

use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::state::{Ctx, session};
use crate::util::{self, short_date};

/// Reload the masked addresses into `ctx.masked`.
pub fn reload(ctx: Ctx) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.masked().await {
            Ok(l) => ctx.masked.set(l),
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Masked addresses that can be used as From (all but deleted ones).
pub fn sendable(ctx: Ctx) -> Vec<String> {
    ctx.masked.with_untracked(|l| {
        l.iter()
            .filter(|m| m.address.state != ms::DELETED)
            .map(|m| m.address.address.clone())
            .collect()
    })
}

fn replace(ctx: Ctx, e: MaskedEntry) {
    ctx.masked.update(
        |l| match l.iter_mut().find(|x| x.address.id == e.address.id) {
            Some(x) => *x = e,
            None => l.insert(0, e),
        },
    );
}

fn set_state(ctx: Ctx, id: i64, state: &'static str) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.update_masked(id, Some(state), None).await {
            Ok(e) => replace(ctx, e),
            Err(e) => ctx.api_error(e),
        }
    });
}

fn copy(ctx: Ctx, text: String) {
    let clip = util::window().navigator().clipboard();
    spawn_local(async move {
        match wasm_bindgen_futures::JsFuture::from(clip.write_text(&text)).await {
            Ok(_) => ctx.info(tf("masked.copied", &[("addr", &text)])),
            Err(_) => ctx.error(t("modal.copy_failed")),
        }
    });
}

fn state_label(s: &str) -> &'static str {
    match s {
        ms::PENDING => t("masked.state_pending"),
        ms::ENABLED => t("masked.state_enabled"),
        ms::DISABLED => t("masked.state_disabled"),
        _ => t("masked.state_deleted"),
    }
}

#[component]
pub fn MaskedCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    reload(ctx);
    let filter = RwSignal::new("active");
    let query = RwSignal::new(String::new());
    let for_domain = RwSignal::new(String::new());
    let description = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let editing = RwSignal::new(None::<i64>);

    let create = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(s) = session() else { return };
        let label = MaskedLabel {
            for_domain: for_domain.get_untracked().trim().to_string(),
            description: description.get_untracked().trim().to_string(),
        };
        busy.set(true);
        spawn_local(async move {
            // Made on purpose from the settings: on straight away.
            match s.create_masked(&label, true).await {
                Ok(e) => {
                    let addr = e.address.address.clone();
                    replace(ctx, e);
                    for_domain.set(String::new());
                    description.set(String::new());
                    copy(ctx, addr);
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let shown = move || {
        let f = filter.get();
        let q = query.get().trim().to_lowercase();
        ctx.masked.with(|l| {
            l.iter()
                .filter(|m| match f {
                    "active" => m.address.state != ms::DELETED,
                    "all" => true,
                    s => m.address.state == s,
                })
                .filter(|m| {
                    q.is_empty()
                        || m.address.address.contains(&q)
                        || m.label.for_domain.to_lowercase().contains(&q)
                        || m.label.description.to_lowercase().contains(&q)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    };

    view! {
        <div class="card masked-card">
            <h3><Icon name="mask" />{t("masked.title")}</h3>
            <p class="muted small">{t("masked.help")}</p>
            <form class="masked-new" on:submit=create>
                <input type="text" placeholder=t("masked.for_domain_hint") aria-label=t("masked.for_domain") bind:value=for_domain />
                <input type="text" placeholder=t("masked.description") aria-label=t("masked.description") bind:value=description />
                <button type="submit" class="primary" disabled=busy><Icon name="plus" />{t("masked.new")}</button>
            </form>
            <div class="hrow">
                <div class="segmented" role="group" aria-label=t("masked.filter")>
                    {[("active", t("masked.filter_active")), (ms::ENABLED, t("masked.state_enabled")), (ms::DISABLED, t("masked.state_disabled")), (ms::DELETED, t("masked.state_deleted")), ("all", t("masked.filter_all"))]
                        .into_iter()
                        .map(|(k, label)| view! {
                            <button type="button" class="seg" class:active=move || filter.get() == k on:click=move |_| filter.set(k)>{label}</button>
                        })
                        .collect_view()}
                </div>
                <input type="search" placeholder=t("masked.search") aria-label=t("masked.search") prop:value=move || query.get() on:input=move |ev| query.set(util::input_value(&ev)) />
            </div>
            <div class="table-wrap">
                <table class="table masked-table">
                    <thead>
                        <tr>
                            <th>{t("masked.address")}</th>
                            <th>{t("masked.for_domain")}</th>
                            <th>{t("masked.state")}</th>
                            <th>{t("masked.last_mail")}</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || {
                            let rows = shown();
                            if rows.is_empty() {
                                return view! { <tr><td colspan="5" class="empty-note">{t("masked.none")}</td></tr> }.into_any();
                            }
                            rows.into_iter().map(|m| {
                                let id = m.address.id;
                                let addr = m.address.address.clone();
                                let addr2 = addr.clone();
                                let state = m.address.state.clone();
                                let label = m.label.clone();
                                let fd = RwSignal::new(label.for_domain.clone());
                                let desc = RwSignal::new(label.description.clone());
                                let save_label = move |_| {
                                    let Some(s) = session() else { return };
                                    let l = MaskedLabel {
                                        for_domain: fd.get_untracked().trim().to_string(),
                                        description: desc.get_untracked().trim().to_string(),
                                    };
                                    spawn_local(async move {
                                        match s.update_masked(id, None, Some(&l)).await {
                                            Ok(e) => {
                                                replace(ctx, e);
                                                editing.set(None);
                                            }
                                            Err(e) => ctx.api_error(e),
                                        }
                                    });
                                };
                                let st2 = state.clone();
                                view! {
                                    <tr class=format!("state-{state}")>
                                        <td>
                                            <span class="mono">{addr.clone()}</span>
                                            <IconButton name="clipboard" class="small" label=t("modal.copy") on_click=move |_| copy(ctx, addr2.clone()) />
                                        </td>
                                        <td>
                                            {move || if editing.get() == Some(id) {
                                                view! {
                                                    <div class="label-edit">
                                                        <input type="text" placeholder=t("masked.for_domain_hint") bind:value=fd />
                                                        <input type="text" placeholder=t("masked.description") bind:value=desc />
                                                        <span class="hrow">
                                                            <button type="button" class="small primary" on:click=save_label>{t("contacts.save")}</button>
                                                            <button type="button" class="link small" on:click=move |_| editing.set(None)>{t("contacts.cancel")}</button>
                                                        </span>
                                                    </div>
                                                }.into_any()
                                            } else {
                                                view! {
                                                    <div>
                                                        <div>{label.for_domain.clone()}</div>
                                                        <div class="muted small">{label.description.clone()}</div>
                                                    </div>
                                                }.into_any()
                                            }}
                                        </td>
                                        <td><span class=format!("pill masked-{state}")>{state_label(&state)}</span></td>
                                        <td class="small">{m.address.last_message_at.map(short_date).unwrap_or_else(|| "—".into())}</td>
                                        <td class="actions">
                                            <IconButton name="edit" class="small" label=t("masked.edit") on_click=move |_| editing.set(Some(id)) />
                                            {match st2.as_str() {
                                                ms::ENABLED | ms::PENDING => view! {
                                                    <button class="small" title=t("masked.disable_title") on:click=move |_| set_state(ctx, id, ms::DISABLED)>{t("masked.disable")}</button>
                                                    <button class="small danger" title=t("masked.delete_title") on:click=move |_| {
                                                        if util::confirm(t("masked.delete_confirm")) { set_state(ctx, id, ms::DELETED) }
                                                    }>{t("settings.delete")}</button>
                                                }.into_any(),
                                                ms::DISABLED => view! {
                                                    <button class="small" on:click=move |_| set_state(ctx, id, ms::ENABLED)>{t("masked.enable")}</button>
                                                    <button class="small danger" title=t("masked.delete_title") on:click=move |_| {
                                                        if util::confirm(t("masked.delete_confirm")) { set_state(ctx, id, ms::DELETED) }
                                                    }>{t("settings.delete")}</button>
                                                }.into_any(),
                                                _ => view! {
                                                    <button class="small" on:click=move |_| set_state(ctx, id, ms::ENABLED)>{t("masked.restore")}</button>
                                                }.into_any(),
                                            }}
                                        </td>
                                    </tr>
                                }
                            }).collect_view().into_any()
                        }}
                    </tbody>
                </table>
            </div>
        </div>
    }
}
