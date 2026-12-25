//! Settings > Import and export: the whole account to files, encrypted with
//! a password, and back.

use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::archive::{
    self, ExportOptions, FileKind, Format, ImportReport, Importer, MboxReader,
};
use std::cell::Cell;

use crate::i18n::{t, tf};
use crate::state::{Ctx, mailbox_label, session, sorted_mailboxes};
use crate::util;

/// Browsers hold each file in memory, so exports are split.
const VOLUME: usize = 200 * 1024 * 1024;
/// Mbox files are read in pieces of this size.
const PIECE: f64 = 4.0 * 1024.0 * 1024.0;
/// Other files are read whole; larger ones are for the bridge.
const MAX_WHOLE: f64 = 700.0 * 1024.0 * 1024.0;

/// A running export or import. Dropped state cannot be asked, so the flag
/// lives outside the signals.
#[derive(Clone)]
struct Job {
    stop: Rc<Cell<bool>>,
    state: RwSignal<Option<(u64, u64)>, LocalStorage>,
}

impl Job {
    fn step(&self, done: u64, total: u64) -> bool {
        let _ = self.state.try_set(Some((done, total)));
        !self.stop.get()
    }
}

/// Progress bar with a cancel button.
fn progress_view(
    state: RwSignal<Option<(u64, u64)>, LocalStorage>,
    cancel: impl Fn() + Copy + Send + 'static,
) -> impl IntoView {
    move || {
        state.get().map(|(done, total)| {
            let pct = if total == 0 { 0.0 } else { done as f64 * 100.0 / total as f64 };
            let label = tf("archive.progress", &[("pct", &format!("{pct:.0}"))]);
            view! {
                <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow=format!("{pct:.0}") aria-label=label.clone()>
                    <span style=format!("width: {pct:.1}%")></span>
                </div>
                <div class="hrow">
                    <span class="small">{label}</span>
                    <button type="button" on:click=move |_| cancel()>{t("app.cancel")}</button>
                </div>
            }
        })
    }
}

#[component]
pub fn ArchiveCard() -> impl IntoView {
    view! {
        <div class="card">
            <h3>{t("archive.title")}</h3>
            <p class="muted small">{t("archive.hint")}</p>
            <Export />
            <Import />
        </div>
    }
}

#[component]
fn Export() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let format = RwSignal::new(Format::Mbox);
    let contacts = RwSignal::new(true);
    let calendars = RwSignal::new(true);
    let skip = RwSignal::new(Vec::<i64>::new());
    let plain = RwSignal::new(false);
    let password = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let state = RwSignal::new_local(None);
    let stop = StoredValue::new_local(Rc::new(Cell::new(false)));
    let busy = move || state.with(Option::is_some);

    let run = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        if state.with_untracked(Option::is_some) {
            return;
        }
        let Some(s) = session() else { return };
        let pw = password.get_untracked();
        if plain.get_untracked() {
            if !util::confirm(t("archive.plain_confirm")) {
                return;
            }
        } else if pw.chars().count() < 8 {
            return ctx.error(t("archive.password_short"));
        } else if pw != again.get_untracked() {
            return ctx.error(t("archive.password_differs"));
        }
        let skipped = skip.get_untracked();
        let opts = ExportOptions {
            format: format.get_untracked(),
            folders: Some(ctx.mailboxes.with_untracked(|m| {
                m.iter()
                    .map(|m| m.id)
                    .filter(|id| !skipped.contains(id))
                    .collect()
            })),
            contacts: contacts.get_untracked(),
            calendars: calendars.get_untracked(),
            password: (!plain.get_untracked()).then_some(pw),
            volume_size: VOLUME,
        };
        let job = Job {
            stop: Rc::new(Cell::new(false)),
            state,
        };
        stop.set_value(job.stop.clone());
        state.set(Some((0, 0)));
        spawn_local(async move {
            let r = s
                .export(&opts, &|a, b| job.step(a, b), |v| {
                    let ctype = match opts.password {
                        Some(_) => "application/octet-stream",
                        None => "application/zip",
                    };
                    util::download(&v.name, ctype, &v.data);
                    Ok(())
                })
                .await;
            let _ = state.try_set(None);
            match r {
                Err(e) => ctx.api_error(e),
                Ok(r) if r.cancelled => ctx.info(t("archive.cancelled")),
                Ok(r) => {
                    password.try_set(String::new());
                    again.try_set(String::new());
                    let n = r.messages.to_string();
                    if r.failed.is_empty() {
                        ctx.info(tf("archive.exported", &[("n", &n)]));
                    } else {
                        let bad = r.failed.len().to_string();
                        ctx.error(tf("archive.exported_partly", &[("n", &n), ("bad", &bad)]));
                    }
                }
            }
        });
    };

    view! {
        <form class="archive-part" on:submit=run>
            <h4>{t("archive.export")}</h4>
            <details>
                <summary>{t("archive.folders")}</summary>
                {move || sorted_mailboxes(ctx.mailboxes.get()).into_iter().map(|m| {
                    let id = m.id;
                    view! {
                        <label class="check">
                            <input type="checkbox" prop:checked=move || !skip.with(|s| s.contains(&id))
                                on:change=move |ev| {
                                    let on = event_target_checked(&ev);
                                    skip.update(|s| { s.retain(|x| *x != id); if !on { s.push(id) } });
                                } />
                            <span dir="auto">{mailbox_label(&m)}</span>
                            <span class="muted">{m.total.to_string()}</span>
                        </label>
                    }
                }).collect_view()}
            </details>
            <label class="check"><input type="checkbox" bind:checked=contacts /> {t("archive.contacts")}</label>
            <label class="check"><input type="checkbox" bind:checked=calendars /> {t("archive.calendars")}</label>
            <label class="field">{t("archive.format")}
                <select on:change=move |ev| format.set(if event_target_value(&ev) == "eml" { Format::Eml } else { Format::Mbox })>
                    <option value="mbox">{t("archive.format_mbox")}</option>
                    <option value="eml">{t("archive.format_eml")}</option>
                </select>
            </label>
            <Show when=move || !plain.get()>
                <div class="hrow wrap">
                    <label class="field">{t("archive.password")}
                        <input type="password" autocomplete="new-password" bind:value=password />
                    </label>
                    <label class="field">{t("archive.password_again")}
                        <input type="password" autocomplete="new-password" bind:value=again />
                    </label>
                </div>
                <p class="muted small">{t("archive.password_hint")}</p>
            </Show>
            <label class="check"><input type="checkbox" bind:checked=plain /> {t("archive.plain")}</label>
            <Show when=move || plain.get()><p class="warn">{t("archive.plain_warning")}</p></Show>
            <div><button type="submit" class="primary" disabled=busy>{t("archive.export_button")}</button></div>
            {progress_view(state, move || stop.with_value(|s| s.set(true)))}
        </form>
    }
}

async fn read_part(f: &web_sys::File, from: f64, to: f64) -> Result<Vec<u8>, String> {
    let unreadable = |_| tf("archive.unreadable", &[("name", &f.name())]);
    let part = f.slice_with_f64_and_f64(from, to).map_err(unreadable)?;
    let buf = wasm_bindgen_futures::JsFuture::from(part.array_buffer())
        .await
        .map_err(unreadable)?;
    Ok(js_sys::Uint8Array::new(&buf).to_vec())
}

enum ImportError {
    Api(onyx_client::Error),
    Text(String),
}

impl From<onyx_client::Error> for ImportError {
    fn from(e: onyx_client::Error) -> Self {
        Self::Api(e)
    }
}

impl From<String> for ImportError {
    fn from(e: String) -> Self {
        Self::Text(e)
    }
}

async fn import_file(
    im: &mut Importer<'_>,
    f: &web_sys::File,
    password: &str,
    job: &Job,
) -> Result<(), ImportError> {
    let size = f.size();
    let start = read_part(f, 0.0, 512.0).await?;
    let kind = archive::detect(&start);
    if kind == FileKind::Mbox {
        let folder = archive::folder_of(&f.name());
        let mut reader = MboxReader::default();
        let mut at = 0.0;
        while at < size {
            let piece = read_part(f, at, at + PIECE).await?;
            at += PIECE;
            for m in reader.push(&piece) {
                im.add(&folder, m).await?;
                if !job.step(at.min(size) as u64, size as u64) {
                    im.report.cancelled = true;
                }
                if im.is_over() {
                    return Ok(());
                }
            }
        }
        if let Some(m) = reader.finish() {
            im.add(&folder, m).await?;
        }
        return Ok(());
    }
    if size > MAX_WHOLE {
        return Err(tf("archive.too_large", &[("name", &f.name())]).into());
    }
    let mut data = read_part(f, 0.0, size).await?;
    match kind {
        FileKind::Unknown => return Err(tf("archive.unknown", &[("name", &f.name())]).into()),
        FileKind::Encrypted => {
            data = archive::open_backup(password, &data)
                .map_err(|_| tf("archive.wrong_password", &[("name", &f.name())]))?;
        }
        _ => {}
    }
    im.add_file(&f.name(), &data, &|a, b| job.step(a, b))
        .await?;
    Ok(())
}

#[component]
fn Import() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let input = NodeRef::<leptos::html::Input>::new();
    let files = RwSignal::new_local(Vec::<web_sys::File>::new());
    let encrypted = RwSignal::new(false);
    let password = RwSignal::new(String::new());
    let target = RwSignal::new(None::<i64>);
    let report = RwSignal::new(None::<ImportReport>);
    let state = RwSignal::new_local(None);
    let stop = StoredValue::new_local(Rc::new(Cell::new(false)));
    let busy = move || state.with(Option::is_some) || files.with(Vec::is_empty);

    let picked = move |_| {
        let Some(list) = input.get_untracked().and_then(|i| i.files()) else {
            return;
        };
        let all: Vec<_> = (0..list.length()).filter_map(|i| list.get(i)).collect();
        files.set(all.clone());
        report.set(None);
        spawn_local(async move {
            let mut any = false;
            for f in &all {
                if let Ok(start) = read_part(f, 0.0, 512.0).await {
                    any |= archive::detect(&start) == FileKind::Encrypted;
                }
            }
            encrypted.try_set(any);
        });
    };

    let run = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        if state.with_untracked(Option::is_some) {
            return;
        }
        let Some(s) = session() else { return };
        let list = files.get_untracked();
        let pw = password.get_untracked();
        let to = target.get_untracked();
        let job = Job {
            stop: Rc::new(Cell::new(false)),
            state,
        };
        stop.set_value(job.stop.clone());
        state.set(Some((0, 0)));
        report.set(None);
        spawn_local(async move {
            let work = async {
                let mut im = Importer::new(&s, to).await?;
                let mut result = Ok(());
                for f in &list {
                    result = import_file(&mut im, f, &pw, &job).await;
                    if result.is_err() || im.is_over() {
                        break;
                    }
                }
                // Also after an error: what was read should not be lost.
                im.flush().await?;
                if result.is_ok() || im.report != ImportReport::default() {
                    report.try_set(Some(im.report));
                }
                result
            };
            let r: Result<(), ImportError> = work.await;
            let _ = state.try_set(None);
            match r {
                Ok(()) => {
                    password.try_set(String::new());
                }
                Err(ImportError::Api(e)) => ctx.api_error(e),
                Err(ImportError::Text(e)) => ctx.error(e),
            }
            ctx.reload_mailboxes();
            crate::contacts::reload(ctx);
        });
    };

    view! {
        <form class="archive-part" on:submit=run>
            <h4>{t("archive.import")}</h4>
            <p class="muted small">{t("archive.import_hint")}</p>
            <input type="file" multiple aria-label=t("archive.import") accept=".pgp,.zip,.mbox,.mbx,.eml,.vcf,.ics" node_ref=input on:change=picked />
            <Show when=move || encrypted.get()>
                <label class="field">{t("archive.password")}
                    <input type="password" autocomplete="off" bind:value=password />
                </label>
            </Show>
            <label class="field">{t("archive.target")}
                <select on:change=move |ev| target.set(event_target_value(&ev).parse().ok())>
                    <option value="">{t("archive.target_auto")}</option>
                    {move || sorted_mailboxes(ctx.mailboxes.get()).into_iter().map(|m| view! {
                        <option value=m.id.to_string() selected=target.get_untracked() == Some(m.id)>{mailbox_label(&m)}</option>
                    }).collect_view()}
                </select>
            </label>
            <div><button type="submit" class="primary" disabled=busy>{t("archive.import_button")}</button></div>
            {progress_view(state, move || stop.with_value(|s| s.set(true)))}
            <div role="status">
                {move || report.get().map(|r| view! {
                    <p>{tf("archive.imported", &[
                        ("n", &r.messages.to_string()),
                        ("contacts", &r.contacts.to_string()),
                        ("events", &r.events.to_string()),
                        ("dup", &r.duplicates.to_string()),
                    ])}</p>
                    {r.stopped.is_some().then(|| view! { <p class="warn">{t("archive.full")}</p> })}
                    {r.cancelled.then(|| view! { <p class="muted small">{t("archive.cancelled")}</p> })}
                    {(!r.failed.is_empty()).then(|| view! {
                        <details>
                            <summary class="warn-text">{tf("archive.failed", &[("n", &r.failed.len().to_string())])}</summary>
                            <ul class="small">{r.failed.iter().take(100).map(|f| view! { <li dir="auto">{f.clone()}</li> }).collect_view()}</ul>
                        </details>
                    })}
                })}
            </div>
        </form>
    }
}
