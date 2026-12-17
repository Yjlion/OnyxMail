//! Dialogs over the app: a message's source, and its full details.

use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::actions::load_parsed;
use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::message::{AuthCheck, Parsed, auth_checks, header_fields};
use crate::state::{Ctx, Modal, mailbox_label, session};
use crate::util::{self, human_size, long_date};

#[derive(Clone)]
enum Load {
    Loading,
    Failed(String),
    Ready(Arc<Parsed>),
}

/// The open dialog, if any. Mounted once at the top of the app.
#[component]
pub fn ModalHost() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        ctx.modal.get().map(|m| {
            let (id, source) = match m {
                Modal::Source(id) => (id, true),
                Modal::Details(id) => (id, false),
            };
            view! { <MessageInfo id source /> }
        })
    }
}

#[component]
fn MessageInfo(id: i64, source: bool) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let state = RwSignal::new(Load::Loading);
    let row = ctx
        .rows
        .with_untracked(|r| r.iter().find(|r| r.meta.id == id).cloned());
    let received_at = row.as_ref().map(|r| r.sum.date).unwrap_or(0);
    spawn_local(async move {
        let Some(s) = session() else { return };
        match load_parsed(&s, id, received_at).await {
            Ok(p) => state.set(Load::Ready(Arc::new(p))),
            Err(e) => state.set(Load::Failed(e.to_string())),
        }
    });
    let close = move || ctx.modal.set(None);
    let dialog = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if let Some(d) = dialog.get() {
            let _ = d.focus();
        }
    });

    view! {
        <div class="modal-backdrop center" on:click=move |_| close()>
            <div
                class="dialog"
                class:wide=source
                role="dialog"
                aria-modal="true"
                tabindex="-1"
                node_ref=dialog
                aria-label=if source { t("menu.view_source") } else { t("menu.details") }
                on:click=|ev| ev.stop_propagation()
                on:keydown=move |ev| if ev.key() == "Escape" { close() }
            >
                <header>
                    <h2>
                        <Icon name=if source { "source" } else { "info" } />
                        {if source { t("menu.view_source") } else { t("menu.details") }}
                    </h2>
                    <IconButton name="close" label=t("compose.close") on_click=move |_| close() />
                </header>
                {move || match state.get() {
                    Load::Loading => view! { <p class="placeholder">{t("reader.decrypting")}</p> }.into_any(),
                    Load::Failed(e) => view! { <p class="error pad">{t("reader.open_failed")} {e}</p> }.into_any(),
                    Load::Ready(p) if source => view! { <SourceView id p /> }.into_any(),
                    Load::Ready(p) => {
                        let row = row.clone();
                        view! { <DetailsView p row /> }.into_any()
                    }
                }}
            </div>
        </div>
    }
}

fn copy_text(ctx: Ctx, text: String) {
    let clip = util::window().navigator().clipboard();
    spawn_local(async move {
        match wasm_bindgen_futures::JsFuture::from(clip.write_text(&text)).await {
            Ok(_) => ctx.info(t("modal.copied")),
            Err(_) => ctx.error(t("modal.copy_failed")),
        }
    });
}

#[component]
fn SourceView(id: i64, p: Arc<Parsed>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    // For PGP/MIME, offer the decrypted inner message as well.
    let show_inner = RwSignal::new(p.inner_raw.is_some());
    let has_inner = p.inner_raw.is_some();
    let p2 = p.clone();
    let text = Memo::new(move |_| {
        let bytes = match (&p2.inner_raw, show_inner.get()) {
            (Some(inner), true) => inner.clone(),
            _ => p2.raw.clone(),
        };
        String::from_utf8_lossy(&bytes).into_owned()
    });
    view! {
        <div class="dialog-bar">
            {has_inner.then(|| view! {
                <div class="segmented">
                    <button type="button" class="seg" class:active=move || show_inner.get() on:click=move |_| show_inner.set(true)>{t("modal.decrypted")}</button>
                    <button type="button" class="seg" class:active=move || !show_inner.get() on:click=move |_| show_inner.set(false)>{t("modal.as_received")}</button>
                </div>
            })}
            <span class="muted small">{move || human_size(text.with(String::len))}</span>
            <span class="grow"></span>
            <button type="button" on:click=move |_| copy_text(ctx, text.get_untracked())>
                <Icon name="clipboard" /> {t("modal.copy")}
            </button>
            <button type="button" on:click=move |_| util::download(&format!("message-{id}.eml"), "message/rfc822", text.get_untracked().as_bytes())>
                <Icon name="download" /> {t("reader.download_eml")}
            </button>
        </div>
        <pre class="source" tabindex="0">{move || text.get()}</pre>
    }
}

fn check_row(c: AuthCheck) -> impl IntoView {
    let class = if c.passed() {
        "badge ok"
    } else if c.failed() {
        "badge bad"
    } else {
        "badge warn"
    };
    view! {
        <tr>
            <td class="mono">{c.method.to_uppercase()}</td>
            <td><span class=class>{c.result.clone()}</span></td>
            <td class="mono small">{c.detail.clone()}</td>
            <td class="muted small">{c.server.clone()}</td>
        </tr>
    }
}

#[component]
fn DetailsView(p: Arc<Parsed>, row: Option<crate::state::Row>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    // A PGP/MIME message's real headers are inside the encrypted part.
    let headers = header_fields(&p.raw);
    let inner_headers = p.inner_raw.as_deref().map(|r| header_fields(r));
    let checks = auth_checks(&p.raw);
    let folder = row
        .as_ref()
        .and_then(|r| ctx.mailbox_by_id(r.meta.mailbox_id))
        .map(|m| mailbox_label(&m))
        .unwrap_or_default();
    let received = row.as_ref().map(|r| r.meta.received_at).unwrap_or(0);
    let size = p.raw.len();
    let stored = row.as_ref().map(|r| r.meta.size as usize);
    let flags = row
        .as_ref()
        .map(|r| r.meta.flags.join(" "))
        .unwrap_or_default();

    let header_table = |h: Vec<(String, String)>| {
        view! {
            <table class="table headers">
                <tbody>
                    {h.into_iter().map(|(k, v)| view! {
                        <tr><th scope="row">{k}</th><td class="mono">{v}</td></tr>
                    }).collect_view()}
                </tbody>
            </table>
        }
    };

    view! {
        <div class="dialog-body">
            <dl class="details">
                <dt>{t("reader.from")}</dt><dd>{p.from.clone()}</dd>
                <dt>{t("reader.to")}</dt><dd>{p.to.join(", ")}</dd>
                {(!p.cc.is_empty()).then(|| view! { <dt>{t("reader.cc")}</dt><dd>{p.cc.join(", ")}</dd> })}
                {p.reply_to.clone().map(|r| view! { <dt>{t("reader.reply_to")}</dt><dd>{r}</dd> })}
                <dt>{t("reader.subject")}</dt><dd>{p.subject.clone()}</dd>
                <dt>{t("reader.date")}</dt><dd>{long_date(p.date)}</dd>
                <dt>{t("modal.received")}</dt><dd>{(received > 0).then(|| long_date(received))}</dd>
                <dt>{t("modal.folder")}</dt><dd>{folder}</dd>
                <dt>{t("modal.size")}</dt>
                <dd>
                    {human_size(size)}
                    {stored.map(|n| view! { <span class="muted small">" · " {tf("modal.stored_size", &[("size", &human_size(n))])}</span> })}
                </dd>
                <dt>{t("reader.message_id")}</dt><dd class="mono">{p.message_id.clone().unwrap_or_default()}</dd>
                <dt>{t("modal.flags")}</dt><dd class="mono">{flags}</dd>
                <dt>{t("modal.encryption")}</dt>
                <dd>
                    <span class="badge ok"><Icon name="lock" />{t("modal.stored_encrypted")}</span>
                    " "
                    {if p.pgp_mime {
                        view! { <span class="badge ok">{t("modal.sent_encrypted")}</span> }.into_any()
                    } else {
                        view! { <span class="badge">{t("modal.sent_plain")}</span> }.into_any()
                    }}
                </dd>
                {(!p.attachments.is_empty()).then(|| view! {
                    <dt>{t("modal.attachments")}</dt>
                    <dd>{p.attachments.iter().map(|a| format!("{} ({}, {})", a.name, a.ctype, human_size(a.data.len()))).collect::<Vec<_>>().join(", ")}</dd>
                })}
            </dl>
            <h3>{t("modal.authentication")}</h3>
            {if checks.is_empty() {
                view! { <p class="muted small">{t("modal.no_auth")}</p> }.into_any()
            } else {
                view! {
                    <table class="table checks">
                        <tbody>{checks.into_iter().map(check_row).collect_view()}</tbody>
                    </table>
                }.into_any()
            }}
            {inner_headers.map(|h| view! {
                <h3>{t("modal.inner_headers")}</h3>
                {header_table(h)}
            })}
            <h3>{tf("modal.headers", &[("n", &headers.len().to_string())])}</h3>
            {header_table(headers)}
        </div>
    }
}
