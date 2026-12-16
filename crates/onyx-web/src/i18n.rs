//! User interface translations.
//!
//! Each language is a flat JSON object in `locales/<code>.json` mapping a key
//! to its text; `{name}` marks a placeholder. English is the source language
//! and the fallback for keys a translation lacks. Translations are embedded
//! in the binary and parsed on first use.
//!
//! The current language is process-global: the app re-renders from the top
//! when it changes (see `app.rs`), so views can call [`t`] directly.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    Nl,
    De,
    Fr,
    Es,
    Pt,
    It,
    Pl,
    Sv,
    He,
    Yi,
    Zh,
    Ja,
}

const SOURCES: [(Lang, &str, &str, &str); 13] = [
    (
        Lang::En,
        "en",
        "English",
        include_str!("../locales/en.json"),
    ),
    (
        Lang::Nl,
        "nl",
        "Nederlands",
        include_str!("../locales/nl.json"),
    ),
    (
        Lang::De,
        "de",
        "Deutsch",
        include_str!("../locales/de.json"),
    ),
    (
        Lang::Fr,
        "fr",
        "Français",
        include_str!("../locales/fr.json"),
    ),
    (
        Lang::Es,
        "es",
        "Español",
        include_str!("../locales/es.json"),
    ),
    (
        Lang::Pt,
        "pt",
        "Português",
        include_str!("../locales/pt.json"),
    ),
    (
        Lang::It,
        "it",
        "Italiano",
        include_str!("../locales/it.json"),
    ),
    (Lang::Pl, "pl", "Polski", include_str!("../locales/pl.json")),
    (
        Lang::Sv,
        "sv",
        "Svenska",
        include_str!("../locales/sv.json"),
    ),
    (Lang::He, "he", "עברית", include_str!("../locales/he.json")),
    (Lang::Yi, "yi", "ייִדיש", include_str!("../locales/yi.json")),
    (Lang::Zh, "zh", "中文", include_str!("../locales/zh.json")),
    (Lang::Ja, "ja", "日本語", include_str!("../locales/ja.json")),
];

impl Lang {
    pub const ALL: [Lang; 13] = [
        Lang::En,
        Lang::Nl,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::Pt,
        Lang::It,
        Lang::Pl,
        Lang::Sv,
        Lang::He,
        Lang::Yi,
        Lang::Zh,
        Lang::Ja,
    ];

    fn idx(self) -> usize {
        Self::ALL.iter().position(|l| *l == self).unwrap_or(0)
    }

    /// BCP 47 code, as stored in `Prefs::lang`.
    pub fn code(self) -> &'static str {
        SOURCES[self.idx()].1
    }

    /// The language's name in itself, for the language picker.
    pub fn native_name(self) -> &'static str {
        SOURCES[self.idx()].2
    }

    /// Written right to left (Hebrew, Yiddish).
    pub fn is_rtl(self) -> bool {
        matches!(self, Lang::He | Lang::Yi)
    }

    pub fn from_code(code: &str) -> Option<Lang> {
        let primary = code
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        // "iw" and "ji" are the old ISO codes some systems still report.
        let primary = match primary.as_str() {
            "iw" => "he",
            "ji" => "yi",
            p => p,
        };
        Self::ALL.into_iter().find(|l| l.code() == primary)
    }

    /// The first supported language in a browser preference list.
    pub fn negotiate<'a>(preferred: impl IntoIterator<Item = &'a str>) -> Lang {
        preferred
            .into_iter()
            .find_map(Lang::from_code)
            .unwrap_or_default()
    }
}

type Table = HashMap<&'static str, &'static str>;

fn tables() -> &'static Vec<Table> {
    static TABLES: OnceLock<Vec<Table>> = OnceLock::new();
    TABLES.get_or_init(|| {
        SOURCES
            .iter()
            .map(|(_, code, _, src)| {
                let map: HashMap<String, String> = serde_json::from_str(src)
                    .unwrap_or_else(|e| panic!("locales/{code}.json: {e}"));
                map.into_iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, v)| {
                        (
                            &*Box::leak(k.into_boxed_str()),
                            &*Box::leak(v.into_boxed_str()),
                        )
                    })
                    .collect()
            })
            .collect()
    })
}

/// Text for `key` in `lang`, falling back to English, then to the key itself.
pub fn tr(lang: Lang, key: &'static str) -> &'static str {
    let t = tables();
    t[lang.idx()]
        .get(key)
        .or_else(|| t[0].get(key))
        .copied()
        .unwrap_or(key)
}

/// [`tr`] with `{name}` placeholders filled in.
pub fn trf(lang: Lang, key: &'static str, args: &[(&str, &str)]) -> String {
    let mut s = tr(lang, key).to_string();
    for (name, value) in args {
        s = s.replace(&format!("{{{name}}}"), value);
    }
    s
}

static CURRENT: AtomicUsize = AtomicUsize::new(0);

pub fn current() -> Lang {
    Lang::ALL[CURRENT.load(Ordering::Relaxed).min(Lang::ALL.len() - 1)]
}

pub fn set_current(lang: Lang) {
    CURRENT.store(lang.idx(), Ordering::Relaxed);
}

/// Translate in the current language.
pub fn t(key: &'static str) -> &'static str {
    tr(current(), key)
}

/// Translate with placeholders in the current language.
pub fn tf(key: &'static str, args: &[(&str, &str)]) -> String {
    trf(current(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn placeholders(s: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = s;
        while let Some(i) = rest.find('{') {
            rest = &rest[i + 1..];
            if let Some(j) = rest.find('}') {
                out.insert(rest[..j].to_string());
                rest = &rest[j + 1..];
            }
        }
        out
    }

    fn parsed(src: &str) -> HashMap<String, String> {
        serde_json::from_str(src).unwrap()
    }

    #[test]
    fn every_locale_has_every_key_and_placeholder() {
        let en = parsed(SOURCES[0].3);
        assert!(en.len() > 100);
        for (_, code, _, src) in &SOURCES[1..] {
            let map = parsed(src);
            let mut missing: Vec<_> = en.keys().filter(|k| !map.contains_key(*k)).collect();
            missing.sort();
            assert!(missing.is_empty(), "{code}: missing {missing:?}");
            let mut extra: Vec<_> = map.keys().filter(|k| !en.contains_key(*k)).collect();
            extra.sort();
            assert!(extra.is_empty(), "{code}: unknown keys {extra:?}");
            for (k, v) in &map {
                assert!(!v.trim().is_empty(), "{code}: {k} is empty");
                assert_eq!(
                    placeholders(v),
                    placeholders(&en[k]),
                    "{code}: placeholders differ in {k}"
                );
            }
        }
    }

    #[test]
    fn lookup_and_fallback() {
        assert_eq!(tr(Lang::En, "auth.sign_in"), "Sign in");
        assert_eq!(tr(Lang::Nl, "auth.sign_in"), "Inloggen");
        assert_eq!(tr(Lang::De, "no.such.key"), "no.such.key");
        assert_eq!(
            trf(Lang::En, "mail.to_list", &[("list", "a, b")]),
            "To: a, b"
        );
    }

    #[test]
    fn codes() {
        assert_eq!(Lang::from_code("pt-BR"), Some(Lang::Pt));
        assert_eq!(Lang::from_code("iw"), Some(Lang::He));
        assert_eq!(Lang::from_code("xx"), None);
        assert_eq!(Lang::negotiate(["xx", "de-AT", "fr"]), Lang::De);
        assert_eq!(Lang::negotiate([]), Lang::En);
        assert!(Lang::Yi.is_rtl() && !Lang::Ja.is_rtl());
        for l in Lang::ALL {
            assert_eq!(Lang::from_code(l.code()), Some(l));
            assert!(onyx_proto_langs().contains(&l.code()));
        }
    }

    fn onyx_proto_langs() -> Vec<&'static str> {
        // Mirrors onyx_proto::prefs::LANGUAGES (onyx-proto is a wasm-only
        // dependency of this crate, so the list is checked by value here).
        vec![
            "en", "nl", "de", "fr", "es", "pt", "it", "pl", "sv", "he", "yi", "zh", "ja",
        ]
    }
}
