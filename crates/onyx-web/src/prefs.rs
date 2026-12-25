//! Applying user preferences: language (and text direction), colour theme
//! and accent. Preferences are stored on the server with the account; a copy
//! of the visual ones is kept in `localStorage` so the sign-in screen already
//! looks right. That copy holds no secrets.

use leptos::prelude::*;
use onyx_proto::Prefs;

use crate::i18n::{self, Lang};
use crate::state::Ctx;
use crate::util;

const STORAGE_KEY: &str = "onyx.prefs";

/// Set when the language was picked on the sign-in screen: that explicit
/// choice then wins over the account's saved language at sign-in.
static CHOSE_LANG_SIGNED_OUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn storage() -> Option<web_sys::Storage> {
    util::window().local_storage().ok().flatten()
}

fn load_local() -> Prefs {
    storage()
        .and_then(|s| s.get_item(STORAGE_KEY).ok().flatten())
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

fn save_local(p: &Prefs) {
    let visual = Prefs {
        lang: p.lang.clone(),
        theme: p.theme.clone(),
        accent: p.accent.clone(),
        compose_html: None,
        undo_send: None,
        attach_key: None,
    };
    if let Some(s) = storage() {
        let _ = s.set_item(
            STORAGE_KEY,
            &serde_json::to_string(&visual).unwrap_or_default(),
        );
    }
}

/// The browser's preferred languages, best first.
fn browser_langs() -> Vec<String> {
    let nav = util::window().navigator();
    let mut v: Vec<String> = nav
        .languages()
        .iter()
        .filter_map(|l| l.as_string())
        .collect();
    if let Some(l) = nav.language() {
        v.push(l);
    }
    v
}

pub fn lang_of(p: &Prefs) -> Lang {
    p.lang
        .as_deref()
        .and_then(Lang::from_code)
        .unwrap_or_else(|| {
            let langs = browser_langs();
            Lang::negotiate(langs.iter().map(String::as_str))
        })
}

/// Apply preferences to the page and the app.
pub fn apply(ctx: &Ctx, p: &Prefs) {
    let lang = lang_of(p);
    if let Some(root) = util::window().document().and_then(|d| d.document_element()) {
        let _ = root.set_attribute("lang", lang.code());
        let _ = root.set_attribute("dir", if lang.is_rtl() { "rtl" } else { "ltr" });
        let theme = p.theme.as_deref().unwrap_or("system");
        let _ = root.set_attribute("data-theme", theme);
        let _ = root.set_attribute("data-accent", p.accent.as_deref().unwrap_or("onyx"));
    }
    if let Some(d) = util::window().document() {
        d.set_title("OnyxMail");
    }
    save_local(p);
    ctx.prefs.set(p.clone());
    i18n::set_current(lang);
    if ctx.lang.get_untracked() != lang {
        ctx.lang.set(lang);
    }
}

/// At startup: what this browser used last time.
pub fn init(ctx: &Ctx) {
    apply(ctx, &load_local());
}

/// After sign-in: the account's preferences win, but keep what was chosen
/// on this device for fields the account never set.
pub fn adopt_account(ctx: &Ctx, account: &Prefs) {
    let local = load_local();
    let chose = CHOSE_LANG_SIGNED_OUT.swap(false, std::sync::atomic::Ordering::Relaxed);
    if chose && local.lang.is_some() && local.lang != account.lang {
        let mut p = account.clone();
        p.lang = local.lang;
        p.theme = p.theme.or(local.theme);
        p.accent = p.accent.or(local.accent);
        ctx.prefs.set(p.clone());
        update(ctx, |_| {});
        return;
    }
    let merged = Prefs {
        lang: account.lang.clone().or(local.lang),
        theme: account.theme.clone().or(local.theme),
        accent: account.accent.clone().or(local.accent),
        compose_html: account.compose_html,
        undo_send: account.undo_send,
        attach_key: account.attach_key,
    };
    apply(ctx, &merged);
}

/// Change preferences: apply at once, then save to the account.
pub fn update(ctx: &Ctx, f: impl FnOnce(&mut Prefs)) {
    let mut p = ctx.prefs.get_untracked();
    let before = p.lang.clone();
    f(&mut p);
    apply(ctx, &p);
    let Some(mut s) = crate::state::session() else {
        if p.lang != before {
            CHOSE_LANG_SIGNED_OUT.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        return;
    };
    let ctx = *ctx;
    leptos::task::spawn_local(async move {
        match s.set_prefs(&p).await {
            Ok(a) => {
                let a = a.clone();
                crate::state::with_session_mut(|cur| cur.account = a.clone());
                ctx.account.set(Some(a));
            }
            Err(e) => ctx.api_error(e),
        }
    });
}
