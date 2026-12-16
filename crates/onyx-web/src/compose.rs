use std::sync::Arc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{flag, role};
use wasm_bindgen::JsCast;

use crate::state::{Ctx, Draft, session};
use crate::util::{self, human_size, parse_addrs};

#[derive(Clone, Default, PartialEq)]
struct Plan {
    e2e: Vec<String>,
    pgp: Vec<String>,
    plain: Vec<String>,
    error: Option<String>,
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
    let body = RwSignal::new(d.body);
    let attachments = RwSignal::new(d.attachments);
    let in_reply_to = d.in_reply_to;
    let draft_id = RwSignal::new(d.draft_id);
    let busy = RwSignal::new(false);
    let plan = RwSignal::new(Plan::default());
    let file_input = NodeRef::<leptos::html::Input>::new();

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

    let build = move || -> Option<(onyx_client::Session, Vec<u8>, Vec<String>)> {
        let s = session()?;
        let atts: Vec<(String, String, Vec<u8>)> = attachments
            .get_untracked()
            .into_iter()
            .map(|(n, c, d)| (n, c, (*d).clone()))
            .collect();
        let raw = s.build_message(
            &parse_addrs(&to.get_untracked()),
            &parse_addrs(&cc.get_untracked()),
            &parse_addrs(&bcc.get_untracked()),
            subject.get_untracked().trim(),
            &body.get_untracked(),
            in_reply_to.as_deref(),
            &atts,
        );
        Some((s, raw, all_rcpts()))
    };

    let close = move || ctx.compose.set(None);

    let send = {
        let build = build.clone();
        move |_| {
            if busy.get_untracked() {
                return;
            }
            let Some((s, raw, rcpts)) = build() else {
                return;
            };
            if rcpts.is_empty() {
                ctx.error("Add at least one recipient.");
                return;
            }
            if subject.get_untracked().trim().is_empty()
                && !util::confirm("Send this message without a subject?")
            {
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
                            parts.push(format!(
                                "{} delivered end-to-end encrypted",
                                r.delivered_internal
                            ));
                        }
                        if r.queued_external > 0 {
                            parts.push(format!(
                                "{} queued for external delivery",
                                r.queued_external
                            ));
                        }
                        ctx.info(format!("Message sent ({}).", parts.join(", ")));
                        ctx.refresh_soon();
                    }
                    Err(e) => ctx.api_error(e),
                }
                busy.set(false);
            });
        }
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
                    ctx.info("Draft saved (encrypted).");
                    ctx.refresh_soon();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let discard = move |_| {
        let dirty = !body.get_untracked().trim().is_empty() || !subject.get_untracked().is_empty();
        if dirty && draft_id.get_untracked().is_none() && !util::confirm("Discard this message?") {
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
                    <h2>"New message"</h2>
                    <button type="button" class="icon" title="Close" on:click=discard>"✕"</button>
                </header>
                <div class="field">
                    <label for="c-to">"To"</label>
                    <input id="c-to" type="text" autocomplete="off" spellcheck="false" bind:value=to on:blur=move |_| check_plan() />
                    <button type="button" class="link small" on:click=move |_| show_cc.update(|v| *v = !*v)>"Cc/Bcc"</button>
                </div>
                <Show when=move || show_cc.get()>
                    <div class="field">
                        <label for="c-cc">"Cc"</label>
                        <input id="c-cc" type="text" autocomplete="off" spellcheck="false" bind:value=cc on:blur=move |_| check_plan() />
                    </div>
                    <div class="field">
                        <label for="c-bcc">"Bcc"</label>
                        <input id="c-bcc" type="text" autocomplete="off" spellcheck="false" bind:value=bcc on:blur=move |_| check_plan() />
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
                                <span class="badge ok" title="Encrypted on this device to the recipient’s key">
                                    "🔒 End-to-end: " {p.e2e.join(", ")}
                                </span>
                            })}
                            {(!p.pgp.is_empty()).then(|| view! {
                                <span class="badge ok" title="Recipient publishes an OpenPGP key (WKD); sent as PGP/MIME">
                                    "🔒 PGP: " {p.pgp.join(", ")}
                                </span>
                            })}
                            {(!p.plain.is_empty()).then(|| view! {
                                <span class="badge warn" title="These servers can read the message. It travels over TLS when the receiving server supports it.">
                                    "Not end-to-end encrypted: " {p.plain.join(", ")}
                                </span>
                            })}
                        </div>
                    }.into_any()
                }}
                <div class="field">
                    <label for="c-subj">"Subject"</label>
                    <input id="c-subj" type="text" bind:value=subject />
                </div>
                <textarea class="body" aria-label="Message" bind:value=body></textarea>
                {move || {
                    let atts = attachments.get();
                    (!atts.is_empty()).then(|| view! {
                        <div class="attachments">
                            {atts.into_iter().enumerate().map(|(i, (name, _, data))| view! {
                                <span class="chip">
                                    {format!("📎 {name} · {}", human_size(data.len()))}
                                    <button type="button" class="icon small" title="Remove" on:click=move |_| attachments.update(|a| { if i < a.len() { a.remove(i); } })>"✕"</button>
                                </span>
                            }).collect_view()}
                        </div>
                    })
                }}
                <footer>
                    <button type="submit" class="primary" disabled=busy on:click=send>
                        {move || if busy.get() { "Encrypting…" } else { "Send" }}
                    </button>
                    <label class="button">
                        "Attach"
                        <input type="file" multiple hidden node_ref=file_input on:change=add_files />
                    </label>
                    <button type="button" disabled=busy on:click=save_draft>"Save draft"</button>
                    <span class="grow"></span>
                    <button type="button" class="link danger" on:click=discard>"Discard"</button>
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
    attachments: Vec<(String, String, Arc<Vec<u8>>)>,
    id: i64,
) -> Draft {
    Draft {
        to: to.join(", "),
        cc: cc.join(", "),
        subject,
        body,
        attachments,
        draft_id: Some(id),
        ..Default::default()
    }
}
