use wasm_bindgen::JsCast;

pub use crate::pure::{display_name, parse_addrs};

pub fn window() -> web_sys::Window {
    web_sys::window().expect("window")
}

pub fn origin() -> String {
    window().location().origin().unwrap_or_default()
}

pub fn hash() -> String {
    window().location().hash().unwrap_or_default()
}

/// Navigate within the SPA (`to` like `#/mail/3`).
pub fn navigate(to: &str) {
    let _ = window().location().set_hash(to);
}

pub async fn sleep(ms: u32) {
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

pub fn confirm(msg: &str) -> bool {
    window().confirm_with_message(msg).unwrap_or(false)
}

pub fn prompt(msg: &str, default: &str) -> Option<String> {
    window()
        .prompt_with_message_and_default(msg, default)
        .ok()
        .flatten()
}

/// Short human date for message lists: time today, otherwise date.
pub fn short_date(ts: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    let now = js_sys::Date::new_0();
    let opts = js_sys::Object::new();
    let set = |k: &str, v: &str| {
        let _ = js_sys::Reflect::set(&opts, &k.into(), &v.into());
    };
    if d.to_date_string() == now.to_date_string() {
        set("hour", "2-digit");
        set("minute", "2-digit");
    } else if d.get_full_year() == now.get_full_year() {
        set("month", "short");
        set("day", "numeric");
    } else {
        set("year", "numeric");
        set("month", "short");
        set("day", "numeric");
    }
    d.to_locale_string("default", &opts).into()
}

/// "Dec 16" for a UTC day (DMARC reports count whole UTC days).
pub fn utc_day(ts: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    let opts = js_sys::Object::new();
    for (k, v) in [("month", "short"), ("day", "numeric"), ("timeZone", "UTC")] {
        let _ = js_sys::Reflect::set(&opts, &k.into(), &v.into());
    }
    d.to_locale_date_string("default", &opts).into()
}

pub fn long_date(ts: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    let opts = js_sys::Object::new();
    for (k, v) in [
        ("weekday", "short"),
        ("year", "numeric"),
        ("month", "short"),
        ("day", "numeric"),
        ("hour", "2-digit"),
        ("minute", "2-digit"),
    ] {
        let _ = js_sys::Reflect::set(&opts, &k.into(), &v.into());
    }
    d.to_locale_string("default", &opts).into()
}

pub fn human_size(n: usize) -> String {
    match n {
        n if n < 1024 => format!("{n} B"),
        n if n < 1024 * 1024 => format!("{:.0} KB", n as f64 / 1024.0),
        n => format!("{:.1} MB", n as f64 / 1048576.0),
    }
}

/// Offer `data` as a file download.
pub fn download(name: &str, ctype: &str, data: &[u8]) {
    let arr = js_sys::Uint8Array::from(data);
    let parts = js_sys::Array::of1(&arr);
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type(ctype);
    let Ok(blob) = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts) else {
        return;
    };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else {
        return;
    };
    let doc = window().document().expect("document");
    if let Ok(a) = doc.create_element("a") {
        let a: web_sys::HtmlAnchorElement = a.unchecked_into();
        a.set_href(&url);
        a.set_download(name);
        a.click();
    }
    let _ = web_sys::Url::revoke_object_url(&url);
}

/// The `value` of the element an event came from: `<input>`, `<select>` or
/// `<textarea>`.
pub fn input_value(ev: &web_sys::Event) -> String {
    leptos::prelude::event_target_value(ev)
}

/// Read the files picked in an `<input type=file>`.
pub async fn read_files(input: &web_sys::HtmlInputElement) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    let Some(list) = input.files() else {
        return out;
    };
    for i in 0..list.length() {
        let Some(f) = list.get(i) else { continue };
        let Ok(buf) = wasm_bindgen_futures::JsFuture::from(f.array_buffer()).await else {
            continue;
        };
        let data = js_sys::Uint8Array::new(&buf).to_vec();
        let ctype = match f.type_() {
            t if t.is_empty() => "application/octet-stream".to_string(),
            t => t,
        };
        out.push((f.name(), ctype, data));
    }
    out
}
