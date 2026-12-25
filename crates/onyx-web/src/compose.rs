use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::html;
use onyx_proto::{flag, role};
use wasm_bindgen::JsCast;

use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::pure::{
    complete_last, format_addr, last_token, link_target, match_contacts, text_to_html,
};
use crate::state::{Ctx, Draft, session};
use crate::util::{self, human_size, parse_addrs};

/// How the composer window is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// A window in the corner, resizable from its top-left handle.
    Normal,
    /// Filling the viewport.
    Maximized,
    /// Just the title bar; the rest of the app stays usable.
    Minimized,
}

const SIZE_KEY: &str = "onyx.compose.size";

/// The composer size the user last chose (width, height in px).
fn saved_size() -> Option<(f64, f64)> {
    let v = util::window()
        .local_storage()
        .ok()
        .flatten()?
        .get_item(SIZE_KEY)
        .ok()
        .flatten()?;
    let (w, h) = v.split_once('x')?;
    Some((w.parse().ok()?, h.parse().ok()?))
}

fn save_size(w: f64, h: f64) {
    if let Some(st) = util::window().local_storage().ok().flatten() {
        let _ = st.set_item(SIZE_KEY, &format!("{}x{}", w.round(), h.round()));
    }
}

#[derive(Clone, Default, PartialEq)]
struct Plan {
    e2e: Vec<String>,
    pgp: Vec<String>,
    plain: Vec<String>,
    error: Option<String>,
}

/// Whether nobody would get the message in the clear.
fn plain_empty(plan: &RwSignal<Plan>, encrypt: bool) -> bool {
    plan.with(|p| p.plain.is_empty() && (encrypt || p.pgp.is_empty()))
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
    let primary = ctx
        .account
        .get_untracked()
        .map(|a| a.username)
        .unwrap_or_default();
    let from = RwSignal::new(d.from.clone().unwrap_or_else(|| primary.clone()));
    // Addresses this message can be sent from: the account's own and its
    // masked addresses.
    let from_options = Memo::new(move |_| {
        let mut v: Vec<(String, bool)> = ctx
            .account
            .get()
            .map(|a| a.addresses.into_iter().map(|x| (x, false)).collect())
            .unwrap_or_default();
        ctx.masked.track();
        v.extend(crate::masked::sendable(ctx).into_iter().map(|x| (x, true)));
        let cur = from.get_untracked();
        if !v.iter().any(|(a, _)| a.eq_ignore_ascii_case(&cur)) {
            v.push((cur, false));
        }
        v
    });
    let busy = RwSignal::new(false);
    let plan = RwSignal::new(Plan::default());
    // Password protection for recipients outside OnyxMail.
    // Encrypt to outside recipients whose keys are known.
    let encrypt = RwSignal::new(true);
    let protect = RwSignal::new(false);
    let protect_pw = RwSignal::new(String::new());
    let protect_pw2 = RwSignal::new(String::new());
    let protect_hint = RwSignal::new(String::new());
    let protect_days = RwSignal::new(onyx_proto::EXTERNAL_MAX_DAYS);
    let file_input = NodeRef::<leptos::html::Input>::new();
    let editor = NodeRef::<leptos::html::Div>::new();
    let mode = RwSignal::new(Mode::Normal);
    let size = RwSignal::new(saved_size());
    // Pointer drag on the resize handle: start point and start size.
    let drag = StoredValue::new(None::<(f64, f64, f64, f64)>);
    let form = NodeRef::<leptos::html::Form>::new();
    let window_style = move || match (mode.get(), size.get()) {
        (Mode::Normal, Some((w, h))) => format!("width:{w}px;height:{h}px"),
        _ => String::new(),
    };
    let on_resize_start = move |ev: leptos::ev::PointerEvent| {
        let Some(f) = form.get_untracked() else {
            return;
        };
        let r = f.get_bounding_client_rect();
        drag.set_value(Some((
            ev.client_x() as f64,
            ev.client_y() as f64,
            r.width(),
            r.height(),
        )));
        if let Some(t) = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
        {
            let _ = t.set_pointer_capture(ev.pointer_id());
        }
        ev.prevent_default();
    };
    let on_resize_move = move |ev: leptos::ev::PointerEvent| {
        let Some((x0, y0, w0, h0)) = drag.get_value() else {
            return;
        };
        let w = util::window();
        let vw = w
            .inner_width()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(1200.0);
        let vh = w
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(800.0);
        // The window is anchored at the bottom right (left in RTL), so the
        // handle at its top corner grows it up and towards the start.
        let rtl = crate::i18n::current().is_rtl();
        let dx = ev.client_x() as f64 - x0;
        let dx = if rtl { dx } else { -dx };
        let nw = (w0 + dx).clamp(360.0, vw - 24.0);
        let nh = (h0 - (ev.client_y() as f64 - y0)).clamp(300.0, vh - 24.0);
        size.set(Some((nw, nh)));
    };
    let on_resize_end = move |_: leptos::ev::PointerEvent| {
        if drag.get_value().is_some() {
            drag.set_value(None);
            if let Some((w, h)) = size.get_untracked() {
                save_size(w, h);
            }
        }
    };
    let toggle_max = move || {
        mode.update(|m| {
            *m = if *m == Mode::Maximized {
                Mode::Normal
            } else {
                Mode::Maximized
            }
        })
    };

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
                Ok(p) => plan.set(Plan {
                    e2e: p.internal.into_iter().map(|k| k.0).collect(),
                    pgp: p.external_encrypted.into_iter().map(|k| k.0).collect(),
                    plain: p.external_plain,
                    error: None,
                }),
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
        let from_addr = from.get_untracked();
        let raw = s.build_message_as(
            &from_addr,
            s.default_name_for(&from_addr).as_deref(),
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

    // The message as it stands, to reopen it if sending is undone.
    let snapshot = move || Draft {
        to: to.get_untracked(),
        cc: cc.get_untracked(),
        bcc: bcc.get_untracked(),
        subject: subject.get_untracked(),
        body: body.get_untracked(),
        html: if html_mode.get_untracked() {
            editor_html()
        } else {
            None
        },
        in_reply_to: in_reply_to.get_value(),
        attachments: attachments.get_untracked(),
        draft_id: None,
        from: Some(from.get_untracked()),
    };

    // Send now (held for the undo delay, if one is set) or at `later`.
    let do_send = move |later: Option<i64>| {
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
        let undo = ctx
            .prefs
            .with_untracked(|p| p.undo_send.unwrap_or(onyx_proto::prefs::UNDO_SEND[0]));
        let send_at =
            later.or_else(|| (undo > 0).then(|| onyx_client::now_secs() + i64::from(undo)));
        // Password protection: checked here, applied by the client library.
        let protection = if protect.get_untracked() {
            let pw = protect_pw.get_untracked();
            let hint = protect_hint.get_untracked().trim().to_string();
            if crate::pure::password_strength(&pw) == 0 {
                ctx.error(t("protect.too_short"));
                return;
            }
            if pw != protect_pw2.get_untracked() {
                ctx.error(t("protect.mismatch"));
                return;
            }
            if !hint.is_empty() && hint.to_lowercase().contains(&pw.to_lowercase()) {
                ctx.error(t("protect.hint_has_pw"));
                return;
            }
            let days = protect_days.get_untracked();
            let until = send_at.unwrap_or_else(onyx_client::now_secs) + days * 86400;
            let name = s
                .account
                .display_name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| from.get_untracked());
            let notice = tf(
                "protect.notice",
                &[("sender", &name), ("date", &util::long_date(until))],
            );
            Some((pw, (!hint.is_empty()).then_some(hint), days, notice))
        } else {
            None
        };
        let draft = snapshot();
        let no_encrypt = !encrypt.get_untracked();
        // What the badges promised must still hold when the mail goes out.
        let shown_encrypted = plan.with_untracked(|p| p.pgp.clone());
        busy.set(true);
        let old_draft = draft_id.get_untracked();
        spawn_local(async move {
            let from = from.get_untracked();
            let protection =
                protection
                    .as_ref()
                    .map(|(pw, hint, days, notice)| onyx_client::Protection {
                        password: pw,
                        hint: hint.as_deref(),
                        days: *days,
                        notice,
                    });
            if protection.is_some() {
                // Let the button state paint before the key derivation.
                util::sleep(50).await;
            }
            let opts = onyx_client::SendOptions {
                send_at,
                protect: protection.as_ref(),
                no_encrypt,
                require_encrypted: &shown_encrypted,
            };
            match s.send_raw_with(&from, &rcpts, &raw, &opts).await {
                Ok(r) => {
                    if let Some(id) = old_draft {
                        let _ = s.delete_message(id).await;
                    }
                    close();
                    match r.scheduled {
                        Some(item) if later.is_some() => {
                            ctx.info(tf(
                                "compose.scheduled_for",
                                &[("when", &util::long_date(item.send_at))],
                            ));
                        }
                        Some(item) => crate::scheduled::offer_undo(ctx, item, draft),
                        None => {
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
                        }
                    }
                    ctx.refresh_soon();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };
    let send = move |_| do_send(None);
    let later_open = RwSignal::new(false);
    let later_value = RwSignal::new(String::new());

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
        <div
            class="modal-backdrop compose-host"
            class:maximized=move || mode.get() == Mode::Maximized
            class:minimized=move || mode.get() == Mode::Minimized
        >
            <form
                class="composer"
                role="dialog"
                aria-label=t("compose.title")
                node_ref=form
                style=window_style
                on:submit=|ev| ev.prevent_default()
            >
                <Show when=move || mode.get() == Mode::Normal>
                    <div
                        class="resize-handle"
                        title=t("compose.resize")
                        aria-hidden="true"
                        on:pointerdown=on_resize_start
                        on:pointermove=on_resize_move
                        on:pointerup=on_resize_end
                        on:pointercancel=on_resize_end
                        on:dblclick=move |_| {
                            size.set(None);
                            if let Some(st) = util::window().local_storage().ok().flatten() {
                                let _ = st.remove_item(SIZE_KEY);
                            }
                        }
                    ></div>
                </Show>
                <header on:dblclick=move |_| toggle_max()>
                    <h2 on:click=move |_| if mode.get_untracked() == Mode::Minimized { mode.set(Mode::Normal) }>
                        {move || {
                            let s = subject.get();
                            if mode.get() == Mode::Minimized && !s.trim().is_empty() { s } else { t("compose.title").to_string() }
                        }}
                    </h2>
                    <span class="window-buttons">
                        {move || if mode.get() == Mode::Minimized {
                            view! { <IconButton name="restore" label=t("compose.restore") on_click=move |_| mode.set(Mode::Normal) /> }.into_any()
                        } else {
                            view! { <IconButton name="minimize" label=t("compose.minimize") on_click=move |_| mode.set(Mode::Minimized) /> }.into_any()
                        }}
                        {move || if mode.get() == Mode::Maximized {
                            view! { <IconButton name="restore" label=t("compose.restore") on_click=move |_| mode.set(Mode::Normal) /> }.into_any()
                        } else {
                            view! { <IconButton name="maximize" label=t("compose.maximize") on_click=move |_| mode.set(Mode::Maximized) /> }.into_any()
                        }}
                        <IconButton name="close" label=t("compose.close") on_click=discard />
                    </span>
                </header>
                <div class="compose-body">
                <Show when=move || from_options.with(|o| o.len() > 1)>
                    <div class="field">
                        <label for="c-from">{t("compose.from")}</label>
                        <select id="c-from" class="from-select" on:change=move |ev| from.set(util::input_value(&ev))>
                            {move || from_options.get().into_iter().map(|(a, masked)| {
                                let sel = a.eq_ignore_ascii_case(&from.get_untracked());
                                let label = if masked { tf("compose.from_masked", &[("addr", &a)]) } else { a.clone() };
                                view! { <option value=a selected=sel>{label}</option> }
                            }).collect_view()}
                        </select>
                    </div>
                </Show>
                <div class="field">
                    <label for="c-to">{t("compose.to")}</label>
                    <RecipientInput id="c-to" value=to on_blur=Callback::new(move |_| check_plan()) />
                    <button type="button" class="link small" on:click=move |_| show_cc.update(|v| *v = !*v)>{t("compose.cc_bcc")}</button>
                </div>
                <Show when=move || show_cc.get()>
                    <div class="field">
                        <label for="c-cc">{t("compose.cc")}</label>
                        <RecipientInput id="c-cc" value=cc on_blur=Callback::new(move |_| check_plan()) />
                    </div>
                    <div class="field">
                        <label for="c-bcc">{t("compose.bcc")}</label>
                        <RecipientInput id="c-bcc" value=bcc on_blur=Callback::new(move |_| check_plan()) />
                    </div>
                </Show>
                {move || {
                    let p = plan.get();
                    if let Some(e) = p.error {
                        return view! { <div class="plan"><span class="badge bad">{e}</span></div> }.into_any();
                    }
                    let on = encrypt.get();
                    let has_key = !p.pgp.is_empty();
                    let (pgp, mut plain) = (p.pgp, p.plain);
                    let pgp = if on { pgp } else { plain.extend(pgp); Vec::new() };
                    let mixed = !pgp.is_empty() && !plain.is_empty();
                    view! {
                        <div class="plan">
                            {(!p.e2e.is_empty()).then(|| view! {
                                <span class="badge ok" title=t("compose.e2e_title")>
                                    {t("compose.e2e")} {p.e2e.join(", ")}
                                </span>
                            })}
                            {(!pgp.is_empty()).then(|| view! {
                                <span class="badge ok" title=t("compose.pgp_title")>
                                    {t("compose.pgp")} {pgp.join(", ")}
                                </span>
                            })}
                            {(!plain.is_empty()).then(|| {
                                let plain = plain.join(", ");
                                view! {
                                    {move || if protect.get() {
                                        view! {
                                            <span class="badge ok" title=t("protect.badge_title")>
                                                "🔒 " {t("protect.badge")} " " {plain.clone()}
                                            </span>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <span class="badge warn" title=t("compose.plain_title")>
                                                {t("compose.plain")} {plain.clone()}
                                            </span>
                                        }.into_any()
                                    }}
                                }
                            })}
                            {has_key.then(|| view! {
                                <label class="check small protect-toggle">
                                    <input type="checkbox" bind:checked=encrypt />
                                    {t("compose.encrypt")}
                                </label>
                            })}
                            {(!plain_empty(&plan, on)).then(|| view! {
                                <label class="check small protect-toggle">
                                    <input type="checkbox" bind:checked=protect />
                                    {t("protect.toggle")}
                                </label>
                            })}
                            <Show when=move || mixed && !protect.get()>
                                <p class="notice small">{t("compose.mixed")}</p>
                            </Show>
                        </div>
                    }.into_any()
                }}
                <Show when=move || protect.get() && !plain_empty(&plan, encrypt.get())>
                    <div class="protect">
                        <p class="muted small">{t("protect.explain")}</p>
                        <div class="protect-grid">
                            <label>
                                {t("protect.password")}
                                <input type="password" autocomplete="new-password" bind:value=protect_pw />
                            </label>
                            <label>
                                {t("protect.repeat")}
                                <input type="password" autocomplete="new-password" bind:value=protect_pw2 />
                            </label>
                            <label>
                                {t("protect.expires")}
                                <select on:change=move |ev| if let Ok(n) = util::input_value(&ev).parse() { protect_days.set(n) }>
                                    {move || [1i64, 3, 7, 14, 28].into_iter().map(|n| view! {
                                        <option value=n.to_string() selected=n == protect_days.get()>
                                            {if n == 1 { t("protect.one_day").to_string() } else { tf("protect.days", &[("n", &n.to_string())]) }}
                                        </option>
                                    }).collect_view()}
                                </select>
                            </label>
                            <label class="wide">
                                {t("protect.hint")}
                                <input type="text" maxlength="200" dir="auto" placeholder=t("protect.hint_placeholder") bind:value=protect_hint />
                            </label>
                        </div>
                        {move || {
                            let pw = protect_pw.get();
                            (!pw.is_empty()).then(|| {
                                let n = crate::pure::password_strength(&pw);
                                let label = match n {
                                    0 => t("protect.strength0"),
                                    1 => t("protect.strength1"),
                                    2 => t("protect.strength2"),
                                    _ => t("protect.strength3"),
                                };
                                view! {
                                    <div class="strength">
                                        <span class=format!("meter s{n}") aria-hidden="true"><span></span></span>
                                        <span class="small">{label}</span>
                                    </div>
                                }
                            })
                        }}
                        <p class="muted small">{t("protect.share")}</p>
                    </div>
                </Show>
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
                                    <Icon name="attach" />
                                    {format!("{name} · {}", human_size(data.len()))}
                                    <button type="button" class="icon small" title=t("compose.remove") aria-label=t("compose.remove") on:click=move |_| attachments.update(|a| { if i < a.len() { a.remove(i); } })><Icon name="close" /></button>
                                </span>
                            }).collect_view()}
                        </div>
                    })
                }}
                <footer>
                    <div class="split-button">
                        <button type="submit" class="primary" disabled=busy on:click=send>
                            {move || if busy.get() { t("compose.encrypting") } else { t("compose.send") }}
                        </button>
                        <button
                            type="button"
                            class="primary icon-only"
                            disabled=busy
                            title=t("compose.send_later")
                            aria-label=t("compose.send_later")
                            aria-expanded=move || later_open.get().to_string()
                            on:click=move |_| later_open.update(|o| *o = !*o)
                        ><Icon name="clock" /></button>
                        <Show when=move || later_open.get()>
                            <div class="popover send-later" role="menu">
                                <strong>{t("compose.send_later")}</strong>
                                {crate::scheduled::presets().into_iter().map(|(label, at)| view! {
                                    <button type="button" class="menu-item" role="menuitem" on:click=move |_| { later_open.set(false); do_send(Some(at)); }>
                                        <span>{label}</span>
                                        <span class="muted small">{util::long_date(at)}</span>
                                    </button>
                                }).collect_view()}
                                <label class="small">{t("compose.pick_time")}
                                    <input type="datetime-local" bind:value=later_value min=crate::scheduled::local_input(onyx_client::now_secs()) />
                                </label>
                                <button type="button" class="small" on:click=move |_| {
                                    match crate::scheduled::parse_local(&later_value.get_untracked()) {
                                        Some(at) if at > onyx_client::now_secs() => { later_open.set(false); do_send(Some(at)); }
                                        _ => ctx.error(t("compose.bad_time")),
                                    }
                                }>{t("compose.schedule")}</button>
                            </div>
                        </Show>
                    </div>
                    <label class="button">
                        <Icon name="attach" />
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
                </div>
            </form>
        </div>
    }
}

/// A recipient field that suggests addresses from the address book.
#[component]
fn RecipientInput(
    id: &'static str,
    value: RwSignal<String>,
    #[prop(into)] on_blur: Callback<()>,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let sugg = RwSignal::new(Vec::<(String, String)>::new());
    let active = RwSignal::new(0usize);
    let list_id = StoredValue::new(format!("{id}-suggestions"));
    let update = move || {
        let v = value.get_untracked();
        let token = last_token(&v).to_string();
        let mut taken = parse_addrs(&v);
        taken.retain(|a| a != &token);
        let book = crate::contacts::address_list(ctx);
        let found: Vec<(String, String)> = match_contacts(&book, &token, &taken, 8)
            .into_iter()
            .cloned()
            .collect();
        active.set(0);
        sugg.set(found);
    };
    let choose = move |i: usize| {
        let Some((name, email)) = sugg.with_untracked(|s| s.get(i).cloned()) else {
            return;
        };
        value.update(|v| *v = complete_last(v, &format_addr(&name, &email)));
        sugg.set(Vec::new());
    };
    let on_key = move |ev: leptos::ev::KeyboardEvent| {
        let n = sugg.with_untracked(Vec::len);
        if n == 0 {
            return;
        }
        match ev.key().as_str() {
            "ArrowDown" => {
                ev.prevent_default();
                active.update(|a| *a = (*a + 1) % n);
            }
            "ArrowUp" => {
                ev.prevent_default();
                active.update(|a| *a = (*a + n - 1) % n);
            }
            "Enter" | "Tab" => {
                ev.prevent_default();
                choose(active.get_untracked());
            }
            "Escape" => {
                ev.prevent_default();
                ev.stop_propagation();
                sugg.set(Vec::new());
            }
            _ => {}
        }
    };
    view! {
        <span class="rcpt-wrap">
            <input
                id=id
                type="text"
                autocomplete="off"
                spellcheck="false"
                dir="auto"
                role="combobox"
                aria-autocomplete="list"
                aria-controls=list_id.get_value()
                aria-expanded=move || if sugg.with(Vec::is_empty) { "false" } else { "true" }
                aria-activedescendant=move || (!sugg.with(Vec::is_empty)).then(|| format!("{}-{}", list_id.get_value(), active.get()))
                bind:value=value
                on:input=move |_| update()
                on:keydown=on_key
                on:blur=move |_| {
                    sugg.set(Vec::new());
                    on_blur.run(());
                }
            />
            <Show when=move || !sugg.with(Vec::is_empty)>
                <ul class="suggestions" id=list_id.get_value() role="listbox">
                    {move || sugg.get().into_iter().enumerate().map(|(i, (name, email))| {
                        let lid = list_id.get_value();
                        view! {
                            <li
                                id=format!("{lid}-{i}")
                                role="option"
                                aria-selected=move || if active.get() == i { "true" } else { "false" }
                                class:active=move || active.get() == i
                                on:mousedown=move |ev| { ev.prevent_default(); choose(i); }
                            >
                                <span class="name">{name}</span>
                                <span class="muted small">{email}</span>
                            </li>
                        }
                    }).collect_view()}
                </ul>
            </Show>
        </span>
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
