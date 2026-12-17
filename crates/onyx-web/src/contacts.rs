//! The address book: list, editor, .vcf import/export, the list of
//! always-accepted senders, and helpers used by the composer and menus.
//!
//! Each contact's name and email addresses are signed but readable by the
//! server (that is how it knows whom you trust); everything else is signed
//! and encrypted to your own key in this browser.

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::{Contact, ContactEntry};
use wasm_bindgen::JsCast;

use crate::i18n::{t, tf};
use crate::icons::{Icon, IconButton};
use crate::menu::{Entry, MenuItem};
use crate::pure::{bare_addr, display_name, fold, format_addr};
use crate::state::{Ctx, Draft, session};
use crate::util::{self, navigate};

/// Reload the address book into `ctx.contacts`.
pub fn reload(ctx: Ctx) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.contacts().await {
            Ok(mut list) => {
                sort(&mut list);
                ctx.contacts.set(list);
            }
            Err(e) => ctx.api_error(e),
        }
    });
}

fn sort(list: &mut [ContactEntry]) {
    list.sort_by_key(|c| fold(&c.contact.name));
}

/// The contact with this email address, if any.
pub fn find_by_email(ctx: Ctx, email: &str) -> Option<ContactEntry> {
    let email = email.trim().to_lowercase();
    ctx.contacts.with_untracked(|cs| {
        cs.iter()
            .find(|c| c.contact.emails.iter().any(|e| e.to_lowercase() == email))
            .cloned()
    })
}

/// (name, email) for every address in the book, for autocompletion.
pub fn address_list(ctx: Ctx) -> Vec<(String, String)> {
    ctx.contacts.with_untracked(|cs| {
        cs.iter()
            .flat_map(|c| {
                c.contact
                    .emails
                    .iter()
                    .map(|e| (c.contact.name.clone(), e.clone()))
            })
            .collect()
    })
}

/// OpenPGP keys saved on contacts: (email, key) for each of their addresses.
pub fn pinned_keys(ctx: Ctx) -> Vec<(String, onyx_crypto::PublicKey)> {
    ctx.contacts.with_untracked(|cs| {
        cs.iter()
            .filter(|c| !c.contact.pgp_key.trim().is_empty())
            .filter_map(|c| {
                let k =
                    onyx_crypto::PublicKey::from_bytes(c.contact.pgp_key.trim().as_bytes()).ok()?;
                Some(
                    c.contact
                        .emails
                        .iter()
                        .map(move |e| (e.to_lowercase(), k.clone())),
                )
            })
            .flatten()
            .collect()
    })
}

/// Add an address to the book (as a new contact) and say so.
pub fn quick_add(ctx: Ctx, from: &str) {
    let email = bare_addr(from);
    if email.is_empty() {
        return;
    }
    let name = display_name(from);
    let name = if name == email { String::new() } else { name };
    let Some(s) = session() else { return };
    spawn_local(async move {
        let c = Contact::new(
            if name.is_empty() { &email } else { &name },
            vec![email.clone()],
        );
        match s.save_contact(None, &c).await {
            Ok(saved) => {
                ctx.contacts.update(|l| {
                    l.push(saved);
                    sort(l);
                });
                ctx.info(tf("contacts.added", &[("who", &email)]));
            }
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Always accept mail from an address or domain, and say so.
pub fn allow_sender(ctx: Ctx, pattern: String) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.allow_add(&pattern).await {
            Ok(list) => {
                ctx.allow_list.set(list);
                ctx.info(tf("contacts.allowed", &[("who", &pattern)]));
            }
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Context-menu entries about the sender of a message.
pub fn sender_menu_entries(ctx: Ctx, from: &str, out: &mut Vec<Entry>) {
    let email = bare_addr(from);
    if !email.contains('@') {
        return;
    }
    if find_by_email(ctx, &email).is_some() {
        out.push(Entry::Item(MenuItem::new(
            t("contacts.open_contact"),
            "contacts",
            move || {
                navigate("#/contacts");
            },
        )));
    } else {
        let f = from.to_string();
        out.push(Entry::Item(MenuItem::new(
            t("contacts.add_sender"),
            "contact-plus",
            move || quick_add(ctx, &f),
        )));
    }
    let domain = email
        .rsplit_once('@')
        .map(|d| d.1.to_string())
        .unwrap_or_default();
    let e2 = email.clone();
    out.push(Entry::Item(
        MenuItem::new(t("contacts.trust_sender"), "shield", || {}).with_sub(vec![
            Entry::Item(MenuItem::new(e2.clone(), "contacts", move || {
                allow_sender(ctx, e2.clone())
            })),
            Entry::Item(MenuItem::new(format!("@{domain}"), "shield", move || {
                allow_sender(ctx, format!("@{domain}"))
            })),
        ]),
    ));
}

/// Which contact the editor shows.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sel {
    New,
    Id(i64),
}

#[component]
pub fn ContactsPage() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let query = RwSignal::new(String::new());
    let sel = RwSignal::new(None::<Sel>);
    reload(ctx);
    load_allow_list(ctx);

    let filtered = move || {
        let q = fold(query.get().trim());
        ctx.contacts.with(|cs| {
            cs.iter()
                .filter(|c| {
                    q.is_empty()
                        || fold(&c.contact.name).contains(&q)
                        || c.contact
                            .emails
                            .iter()
                            .any(|e| e.to_lowercase().contains(&q))
                        || fold(&c.contact.organization).contains(&q)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    };

    let file_input = NodeRef::<leptos::html::Input>::new();
    let import = move |_| {
        let Some(input) = file_input.get() else {
            return;
        };
        let input: web_sys::HtmlInputElement = input.unchecked_into();
        let Some(s) = session() else { return };
        spawn_local(async move {
            let files = util::read_files(&input).await;
            input.set_value("");
            let mut n = 0;
            for (_, _, data) in files {
                let text = String::from_utf8_lossy(&data);
                for c in Contact::from_vcf(&text) {
                    match s.save_contact(None, &c).await {
                        Ok(_) => n += 1,
                        Err(e) => {
                            ctx.api_error(e);
                            break;
                        }
                    }
                }
            }
            ctx.info(tf("contacts.imported", &[("n", &n.to_string())]));
            reload(ctx);
        });
    };
    let export = move |_| {
        let all: String = ctx
            .contacts
            .with_untracked(|cs| cs.iter().map(|c| c.contact.to_vcf()).collect());
        if all.is_empty() {
            ctx.info(t("contacts.none"));
            return;
        }
        util::download("contacts.vcf", "text/vcard", all.as_bytes());
    };

    view! {
        <section class="list contacts-list">
            <header class="list-head">
                <h2>{t("contacts.title")}</h2>
                <IconButton name="plus" label=t("contacts.new") on_click=move |_| sel.set(Some(Sel::New)) />
                <label class="button icon" title=t("contacts.import") aria-label=t("contacts.import")>
                    <Icon name="upload" />
                    <input type="file" accept=".vcf,text/vcard,text/x-vcard" multiple hidden node_ref=file_input on:change=import />
                </label>
                <IconButton name="download" label=t("contacts.export") on_click=export />
                <input
                    type="search"
                    class="search"
                    placeholder=t("contacts.search")
                    aria-label=t("contacts.search")
                    prop:value=move || query.get()
                    on:input=move |ev| query.set(util::input_value(&ev))
                />
            </header>
            <div class="rows" role="list">
                {move || {
                    let list = filtered();
                    if list.is_empty() {
                        return view! { <p class="placeholder">{t("contacts.none")}</p> }.into_any();
                    }
                    list.into_iter().map(|c| {
                        let id = c.id;
                        let initials: String = c.contact.name.split_whitespace().filter_map(|w| w.chars().next()).take(2).collect();
                        let email = c.contact.emails.first().cloned().unwrap_or_default();
                        view! {
                            <button
                                type="button"
                                class="row contact-row"
                                role="listitem"
                                class:selected=move || sel.get() == Some(Sel::Id(id))
                                on:click=move |_| sel.set(Some(Sel::Id(id)))
                            >
                                <span class="avatar" aria-hidden="true">{initials.to_uppercase()}</span>
                                <span class="row-main">
                                    <span class="from">{c.contact.name.clone()}</span>
                                    <span class="snippet">{email}</span>
                                </span>
                                {(!c.verified).then(|| view! { <span class="badge bad" title=t("contacts.unverified_title")>{t("contacts.unverified")}</span> })}
                            </button>
                        }
                    }).collect_view().into_any()
                }}
            </div>
        </section>
        <main class="reader contacts-pane">
            {move || match sel.get() {
                None => view! {
                    <div class="contacts-intro">
                        <div class="placeholder center">
                            <Icon name="contacts" />
                            <p>{t("contacts.select")}</p>
                            <p class="muted small">{t("contacts.privacy")}</p>
                        </div>
                        <AllowListCard />
                    </div>
                }.into_any(),
                Some(s) => {
                    let entry = match s {
                        Sel::New => None,
                        Sel::Id(id) => ctx.contacts.with_untracked(|cs| cs.iter().find(|c| c.id == id).cloned()),
                    };
                    view! { <Editor entry sel /> }.into_any()
                }
            }}
        </main>
    }
}

fn lines(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[component]
fn Editor(entry: Option<ContactEntry>, sel: RwSignal<Option<Sel>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = entry.as_ref().map(|e| e.id);
    let verified = entry.as_ref().is_none_or(|e| e.verified);
    let c = entry.map(|e| e.contact).unwrap_or_default();
    let uid = StoredValue::new(c.uid.clone());
    let name = RwSignal::new(c.name.clone());
    let emails = RwSignal::new(c.emails.join("\n"));
    let phones = RwSignal::new(c.phones.join("\n"));
    let org = RwSignal::new(c.organization.clone());
    let title = RwSignal::new(c.title.clone());
    let address = RwSignal::new(c.address.clone());
    let birthday = RwSignal::new(c.birthday.clone());
    let urls = RwSignal::new(c.urls.join("\n"));
    let note = RwSignal::new(c.note.clone());
    let pgp_key = RwSignal::new(c.pgp_key.clone());
    let busy = RwSignal::new(false);

    let key_info = move || {
        let k = pgp_key.get();
        if k.trim().is_empty() {
            return None;
        }
        Some(
            match onyx_crypto::PublicKey::from_bytes(k.trim().as_bytes()) {
                Ok(pk) => (true, tf("contacts.key_ok", &[("fp", &pk.fingerprint())])),
                Err(_) => (false, t("contacts.key_bad").to_string()),
            },
        )
    };

    let collect = move || Contact {
        uid: if uid.get_value().is_empty() {
            Contact::new("", vec![]).uid
        } else {
            uid.get_value()
        },
        name: name.get_untracked().trim().to_string(),
        emails: lines(&emails.get_untracked().replace(',', "\n")),
        phones: lines(&phones.get_untracked()),
        organization: org.get_untracked().trim().to_string(),
        title: title.get_untracked().trim().to_string(),
        address: address.get_untracked().trim().to_string(),
        birthday: birthday.get_untracked().trim().to_string(),
        urls: lines(&urls.get_untracked()),
        note: note.get_untracked().trim().to_string(),
        pgp_key: pgp_key.get_untracked().trim().to_string(),
    };

    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let mut c = collect();
        if c.name.is_empty() {
            match c.emails.first() {
                Some(e) => c.name = e.clone(),
                None => {
                    ctx.error(t("contacts.need_name"));
                    return;
                }
            }
        }
        if let Some(bad) = c
            .emails
            .iter()
            .find(|e| !e.contains('@') || e.contains(char::is_whitespace))
        {
            ctx.error(tf("contacts.bad_email", &[("email", bad)]));
            return;
        }
        if !c.pgp_key.is_empty()
            && onyx_crypto::PublicKey::from_bytes(c.pgp_key.as_bytes()).is_err()
        {
            ctx.error(t("contacts.key_bad"));
            return;
        }
        let Some(s) = session() else { return };
        busy.set(true);
        spawn_local(async move {
            match s.save_contact(id, &c).await {
                Ok(saved) => {
                    let new_id = saved.id;
                    ctx.contacts.update(|l| {
                        l.retain(|x| x.id != new_id);
                        l.push(saved);
                        sort(l);
                    });
                    sel.set(Some(Sel::Id(new_id)));
                    ctx.info(t("contacts.saved"));
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };

    let delete = move |_| {
        let Some(id) = id else {
            sel.set(None);
            return;
        };
        if !util::confirm(&tf(
            "contacts.delete_confirm",
            &[("name", &name.get_untracked())],
        )) {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.delete_contact(id).await {
                Ok(()) => {
                    ctx.contacts.update(|l| l.retain(|x| x.id != id));
                    sel.set(None);
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };

    let write = move |_| {
        let c = collect();
        if let Some(e) = c.emails.first() {
            ctx.compose.set(Some(Draft {
                to: format_addr(&c.name, e),
                ..Default::default()
            }));
        }
    };

    let field = |label: &'static str, sig: RwSignal<String>, kind: &'static str| {
        view! {
            <label>
                {label}
                <input type=kind dir="auto" bind:value=sig />
            </label>
        }
    };
    let area = |label: &'static str,
                hint: &'static str,
                sig: RwSignal<String>,
                rows: u32,
                mono: bool| {
        view! {
            <label>
                {label}
                <textarea rows=rows dir="auto" class:mono=mono placeholder=hint bind:value=sig></textarea>
            </label>
        }
    };

    view! {
        <div class="toolbar">
            <IconButton name="back" class="back" label=t("reader.back") on_click=move |_| sel.set(None) />
            <h2 class="grow">{move || {
                let n = name.get();
                if n.trim().is_empty() { t("contacts.new").to_string() } else { n }
            }}</h2>
            <Show when=move || id.is_some()>
                <IconButton name="edit" label=t("contacts.write") on_click=write />
                <IconButton name="trash" class="danger" label=t("settings.delete") on_click=delete />
            </Show>
        </div>
        <form class="contact-form" on:submit=save>
            {(!verified).then(|| view! { <p class="notice">{t("contacts.unverified_title")}</p> })}
            <fieldset>
                <legend><Icon name="shield" />{t("contacts.public_part")}</legend>
                {field(t("contacts.name"), name, "text")}
                {area(t("contacts.emails"), t("contacts.one_per_line"), emails, 2, false)}
            </fieldset>
            <fieldset>
                <legend><Icon name="lock" />{t("contacts.private_part")}</legend>
                {area(t("contacts.phones"), t("contacts.one_per_line"), phones, 2, false)}
                <div class="two">
                    {field(t("contacts.organization"), org, "text")}
                    {field(t("contacts.job_title"), title, "text")}
                </div>
                {area(t("contacts.address"), "", address, 3, false)}
                {field(t("contacts.birthday"), birthday, "text")}
                {area(t("contacts.websites"), t("contacts.one_per_line"), urls, 2, false)}
                {area(t("contacts.note"), "", note, 3, false)}
                {area(t("contacts.pgp_key"), t("contacts.pgp_key_hint"), pgp_key, 4, true)}
                {move || key_info().map(|(ok, msg)| view! { <p class="small" class:ok-text=ok class:error=!ok>{msg}</p> })}
            </fieldset>
            <div class="hrow">
                <button type="submit" class="primary" disabled=busy>{t("contacts.save")}</button>
                <button type="button" class="link" on:click=move |_| sel.set(None)>{t("contacts.cancel")}</button>
            </div>
        </form>
    }
}

fn load_allow_list(ctx: Ctx) {
    let Some(s) = session() else { return };
    spawn_local(async move {
        match s.allow_list().await {
            Ok(l) => ctx.allow_list.set(l),
            Err(e) => ctx.api_error(e),
        }
    });
}

/// Senders always accepted, even when their mail fails DMARC.
#[component]
fn AllowListCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let input = RwSignal::new(String::new());
    let add = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let p = input.get_untracked().trim().to_string();
        if p.is_empty() {
            return;
        }
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.allow_add(&p).await {
                Ok(l) => {
                    ctx.allow_list.set(l);
                    input.set(String::new());
                }
                Err(e) => ctx.api_error(e),
            }
        });
    };
    view! {
        <div class="card allow-card">
            <h3><Icon name="shield" />{t("contacts.trusted_title")}</h3>
            <p class="muted small">{t("contacts.trusted_help")}</p>
            <ul class="plain-list">
                {move || {
                    let l = ctx.allow_list.get();
                    if l.is_empty() {
                        return view! { <li class="muted">{t("contacts.trusted_none")}</li> }.into_any();
                    }
                    l.into_iter().map(|p| {
                        let p2 = p.clone();
                        view! {
                            <li>
                                <span class="mono">{p}</span>
                                <button class="link small danger" on:click=move |_| {
                                    let p = p2.clone();
                                    let Some(s) = session() else { return };
                                    spawn_local(async move {
                                        match s.allow_delete(&p).await {
                                            Ok(l) => ctx.allow_list.set(l),
                                            Err(e) => ctx.api_error(e),
                                        }
                                    });
                                }>{t("settings.delete")}</button>
                            </li>
                        }
                    }).collect_view().into_any()
                }}
            </ul>
            <form class="hrow" on:submit=add>
                <input type="text" placeholder="name@example.com, @example.com" aria-label=t("contacts.trusted_add") bind:value=input />
                <button type="submit">{t("contacts.trusted_add")}</button>
            </form>
        </div>
    }
}
