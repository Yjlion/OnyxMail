use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::html;
use onyx_proto::{flag, role};
use wasm_bindgen::JsCast;

use crate::i18n::{t, tf};
use crate::pure::{link_target, text_to_html};
use crate::state::{Ctx, Draft, session};
use crate::util::{self, human_size, parse_addrs};

#[derive(Clone, Default, PartialEq)]
struct Plan {
    e2e: Vec<String>,
    pgp: Vec<String>,
    plain: Vec<String>,
    error: Option<String>,
}

/// Run a rich-text editing command on the focused `contenteditable`.
fn exec(cmd: &str, value: Option<&str>) {
    let Some(doc) = util::window()
        .document()
        .and_then(|d| d.dyn_into::<web_sys::HtmlDocument>().ok())
    else {
        return;
    };
    let _ = doc.exec_command_with_show_ui_and_value(cmd, false, value.unwrap_or(""));
}

/// Formatting toolbar for the rich-text editor.
#[component]
fn FormatBar() -> impl IntoView {
    let btn = |label: &'static str,
               title: &'static str,
               cmd: &'static str,
               value: Option<&'static str>,
               class: &'static str| {
        view! {
            <button
                type="button"
                class=format!("fmt {class}")
                title=title
                aria-label=title
                on:mousedown=|ev| ev.prevent_default()
                on:click=move |_| exec(cmd, value)
            >
                {label}
            </button>
        }
    };
    let link = move |_| {
        let Some(url) = util::prompt(t("compose.link_prompt"), "https://") else {
            return;
        };
        if let Some(u) = link_target(&url).filter(|u| u != "https://") {
            exec("createLink", Some(&u));
        }
    };
    view! {
        <div class="format-bar" role="toolbar" aria-label=t("compose.formatting")>
            {btn("B", t("compose.bold"), "bold", None, "b")}
            {btn("I", t("compose.italic"), "italic", None, "i")}
            {btn("U", t("compose.underline"), "underline", None, "u")}
            {btn("S", t("compose.strike"), "strikeThrough", None, "s")}
            <span class="sep"></span>
            {btn("•", t("compose.bullets"), "insertUnorderedList", None, "")}
            {btn("1.", t("compose.numbers"), "insertOrderedList", None, "")}
            {btn("❝", t("compose.quote"), "formatBlock", Some("blockquote"), "")}
            <span class="sep"></span>
            <button type="button" class="fmt" title=t("compose.link") aria-label=t("compose.link")
                on:mousedown=|ev| ev.prevent_default() on:click=link>"🔗"</button>
            {btn("⛓̸", t("compose.unlink"), "unlink", None, "")}
            {btn("⌫", t("compose.clear"), "removeFormat", None, "")}
        </div>
    }
}

#[component]
pub fn Composer() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let d = ctx.compose.get_untracked().unwrap_or_default();
    let to = RwSignal::new(d.to);
    let cc = RwSignal::new(d.cc.clone());
    let bcc = RwSignal::new(d.bcc.clone());
    let show_cc = RwSignal::new(!d.cc.is_empty() || !d.bcc.is_empty());
    let subject = RwSignal::new(d.subject);
    // Rich text for new messages (unless turned off in the settings);
    // a stored draft opens the way it was written.
    let rich = if d.draft_id.is_some() {
        d.html.is_some()
    } else {
        ctx.prefs.with_untracked(|p| p.compose_html.unwrap_or(true))
    };
    let html_mode = RwSignal::new(rich);
    let html_content = StoredValue::new(d.html.clone().unwrap_or_else(|| text_to_html(&d.body)));
    let body = RwSignal::new(d.body);
    let attachments = RwSignal::new(d.attachments);
    let in_reply_to = StoredValue::new(d.in_reply_to);
    let draft_id = RwSignal::new(d.draft_id);
    let busy = RwSignal::new(false);
    let plan = RwSignal::new(Plan::default());
    let file_input = NodeRef::<leptos::html::Input>::new();
    let editor = NodeRef::<leptos::html::Div>::new();

    // Fill the editor whenever it is (re)created.
    Effect::new(move |_| {
        if let Some(el) = editor.get() {
            exec("defaultParagraphSeparator", Some("div"));
            el.set_inner_html(&html_content.get_value());
        }
    });
    let editor_html = move || editor.get_untracked().map(|e| e.inner_html());

    let all_rcpts = move || {
        let mut v = parse_addrs(&to.get_untracked());
        v.extend(parse_addrs(&cc.get_untracked()));
        v.extend(parse_addrs(&bcc.get_untracked()));
        v
    };

    let check_plan = move || {
        let rcpts = all_rcpts();
        let Some(s) = session() else { return };
        if rcpts.is_empty() {
            plan.set(Plan::default());
            return;
        }
        spawn_local(async move {
            match s.plan_recipients(&rcpts).await {
                Ok(p) => {
                    let mut pgp: Vec<String> = p
                        .external_encrypted
                        .iter()
                        .map(|(r, _)| r.clone())
                        .collect();
                    let mut plain = p.external_plain.clone();
                    // Mixed external recipients all get the plaintext copy.
                    if !plain.is_empty() {
                        plain.append(&mut pgp);
                    }
                    plan.set(Plan {
                        e2e: p.internal.iter().map(|(r, _)| r.clone()).collect(),
                        pgp,
                        plain,
                        error: None,
                    });
                }
                Err(e) => plan.set(Plan {
                    error: Some(e.to_string()),
                    ..Default::default()
                }),
            }
        });
    };
    if !to.get_untracked().is_empty() {
        check_plan();
    }

    let switch_mode = move |_| {
        if html_mode.get_untracked() {
            let h = editor_html().unwrap_or_default();
            if !html::is_blank(&h) && !util::confirm(t("compose.to_plain_confirm")) {
                return;
            }
            body.set(html::to_text(&html::sanitize(&h)));
            html_mode.set(false);
        } else {
            html_content.set_value(text_to_html(&body.get_untracked()));
            html_mode.set(true);
        }
    };

    let build = move || -> Option<(onyx_client::Session, Vec<u8>, Vec<String>)> {
        let s = session()?;
        let atts: Vec<(String, String, Vec<u8>)> = attachments
            .get_untracked()
            .into_iter()
            .map(|(n, c, d)| (n, c, (*d).clone()))
            .collect();
        let (text, html) = if html_mode.get_untracked() {
            (String::new(), editor_html())
        } else {
            (body.get_untracked(), None)
        };
        let raw = s.build_message(
            &parse_addrs(&to.get_untracked()),
            &parse_addrs(&cc.get_untracked()),
            &parse_addrs(&bcc.get_untracked()),
            subject.get_untracked().trim(),
            &text,
            html.as_deref(),
            in_reply_to.get_value().as_deref(),
            &atts,
        );
        Some((s, raw, all_rcpts()))
    };

    let close = move || ctx.compose.set(None);

    let send = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some((s, raw, rcpts)) = build() else {
            return;
        };
        if rcpts.is_empty() {
            ctx.error(t("compose.need_rcpt"));
            return;
        }
        if subject.get_untracked().trim().is_empty() && !util::confirm(t("compose.no_subject")) {
            return;
        }
        busy.set(true);
        let old_draft = draft_id.get_untracked();
        spawn_local(async move {
            let from = s.account.username.clone();
            match s.send_raw(&from, &rcpts, &raw).await {
                Ok(r) => {
                    if let Some(id) = old_draft {
                        let _ = s.delete_message(id).await;
                    }
                    close();
                    let mut parts = Vec::new();
                    if r.delivered_internal > 0 {
                        parts.push(tf(
                            "compose.delivered",
                            &[("n", &r.delivered_internal.to_string())],
                        ));
                    }
                    if r.queued_external > 0 {
                        parts.push(tf(
                            "compose.queued",
                            &[("n", &r.queued_external.to_string())],
                        ));
                    }
                    ctx.info(tf("compose.sent", &[("parts", &parts.join(", "))]));
                    ctx.refresh_soon();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let save_draft = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some((s, raw, _)) = build() else { return };
        let Some(drafts) = ctx.mailbox_by_role(role::DRAFTS) else {
            return;
        };
        busy.set(true);
        let old = draft_id.get_untracked();
        spawn_local(async move {
            let flags = [flag::DRAFT.to_string(), flag::SEEN.to_string()];
            match s.append(drafts.id, &raw, &flags, None).await {
                Ok(m) => {
                    draft_id.set(Some(m.id));
                    if let Some(id) = old {
                        let _ = s.delete_message(id).await;
                    }
                    ctx.info(t("compose.draft_saved"));
                    ctx.refresh_soon();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let discard = move |_| {
        let has_text = if html_mode.get_untracked() {
            !html::is_blank(&editor_html().unwrap_or_default())
        } else {
            !body.get_untracked().trim().is_empty()
        };
        let dirty = has_text || !subject.get_untracked().is_empty();
        if dirty
            && draft_id.get_untracked().is_none()
            && !util::confirm(t("compose.discard_confirm"))
        {
            return;
        }
        close();
    };

    let add_files = move |_| {
        let Some(input) = file_input.get() else {
            return;
        };
        let input: web_sys::HtmlInputElement = input.unchecked_into();
        spawn_local(async move {
            let files = util::read_files(&input).await;
            input.set_value("");
            attachments
                .update(|a| a.extend(files.into_iter().map(|(n, c, d)| (n, c, Arc::new(d)))));
        });
    };

    view! {
        <div class="modal-backdrop">
            <form class="composer" on:submit=|ev| ev.prevent_default()>
                <header>
                    <h2>{t("compose.title")}</h2>
                    <button type="button" class="icon" title=t("compose.close") on:click=discard>"✕"</button>
                </header>
                <div class="field">
                    <label for="c-to">{t("compose.to")}</label>
                    <input id="c-to" type="text" autocomplete="off" spellcheck="false" dir="auto" bind:value=to on:blur=move |_| check_plan() />
                    <button type="button" class="link small" on:click=move |_| show_cc.update(|v| *v = !*v)>{t("compose.cc_bcc")}</button>
                </div>
                <Show when=move || show_cc.get()>
                    <div class="field">
                        <label for="c-cc">{t("compose.cc")}</label>
                        <input id="c-cc" type="text" autocomplete="off" spellcheck="false" dir="auto" bind:value=cc on:blur=move |_| check_plan() />
                    </div>
                    <div class="field">
                        <label for="c-bcc">{t("compose.bcc")}</label>
                        <input id="c-bcc" type="text" autocomplete="off" spellcheck="false" dir="auto" bind:value=bcc on:blur=move |_| check_plan() />
                    </div>
                </Show>
                {move || {
                    let p = plan.get();
                    if let Some(e) = p.error {
                        return view! { <div class="plan"><span class="badge bad">{e}</span></div> }.into_any();
                    }
                    view! {
                        <div class="plan">
                            {(!p.e2e.is_empty()).then(|| view! {
                                <span class="badge ok" title=t("compose.e2e_title")>
                                    {t("compose.e2e")} {p.e2e.join(", ")}
                                </span>
                            })}
                            {(!p.pgp.is_empty()).then(|| view! {
                                <span class="badge ok" title=t("compose.pgp_title")>
                                    {t("compose.pgp")} {p.pgp.join(", ")}
                                </span>
                            })}
                            {(!p.plain.is_empty()).then(|| view! {
                                <span class="badge warn" title=t("compose.plain_title")>
                                    {t("compose.plain")} {p.plain.join(", ")}
                                </span>
                            })}
                        </div>
                    }.into_any()
                }}
                <div class="field">
                    <label for="c-subj">{t("compose.subject")}</label>
                    <input id="c-subj" type="text" dir="auto" bind:value=subject />
                </div>
                <Show
                    when=move || html_mode.get()
                    fallback=move || view! {
                        <textarea class="body" dir="auto" aria-label=t("compose.message") bind:value=body></textarea>
                    }
                >
                    <FormatBar />
                    <div
                        class="body editor"
                        contenteditable="true"
                        role="textbox"
                        aria-multiline="true"
                        dir="auto"
                        aria-label=t("compose.message")
                        node_ref=editor
                    ></div>
                </Show>
                {move || {
                    let atts = attachments.get();
                    (!atts.is_empty()).then(|| view! {
                        <div class="attachments">
                            {atts.into_iter().enumerate().map(|(i, (name, _, data))| view! {
                                <span class="chip">
                                    {format!("📎 {name} · {}", human_size(data.len()))}
                                    <button type="button" class="icon small" title=t("compose.remove") on:click=move |_| attachments.update(|a| { if i < a.len() { a.remove(i); } })>"✕"</button>
                                </span>
                            }).collect_view()}
                        </div>
                    })
                }}
                <footer>
                    <button type="submit" class="primary" disabled=busy on:click=send>
                        {move || if busy.get() { t("compose.encrypting") } else { t("compose.send") }}
                    </button>
                    <label class="button">
                        {t("compose.attach")}
                        <input type="file" multiple hidden node_ref=file_input on:change=add_files />
                    </label>
                    <button type="button" disabled=busy on:click=save_draft>{t("compose.save_draft")}</button>
                    <button type="button" class="link small" on:click=switch_mode>
                        {move || if html_mode.get() { t("compose.plain_text") } else { t("compose.rich_text") }}
                    </button>
                    <span class="grow"></span>
                    <button type="button" class="link danger" on:click=discard>{t("compose.discard")}</button>
                </footer>
            </form>
        </div>
    }
}

/// A draft opened from the Drafts folder for editing.
pub fn draft_from_parts(
    to: Vec<String>,
    cc: Vec<String>,
    subject: String,
    body: String,
    html_body: Option<String>,
    attachments: Vec<(String, String, Arc<Vec<u8>>)>,
    id: i64,
) -> Draft {
    Draft {
        to: to.join(", "),
        cc: cc.join(", "),
        subject,
        body,
        html: html_body.map(|h| html::sanitize(&h)),
        attachments,
        draft_id: Some(id),
        ..Default::default()
    }
}
