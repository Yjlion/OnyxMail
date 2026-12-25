//! Serves the compiled web client (embedded at build time from `crates/onyx-web/dist`).

use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::RustEmbed)]
#[folder = "../onyx-web/dist"]
#[allow_missing = true]
struct Assets;

pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; \
img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-src 'self' blob:; worker-src 'self' blob:; \
manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";

pub async fn static_handler(uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (file, path) = match Assets::get(path) {
        Some(f) if !path.is_empty() => (f, path.to_string()),
        _ => match Assets::get("index.html") {
            // SPA fallback
            Some(f) => (f, "index.html".to_string()),
            None => {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<!doctype html><title>OnyxMail</title><p>OnyxMail server is running. The web client was not built into this binary \
                     (run <code>crates/onyx-web/build.sh</code>, then rebuild the server).</p>",
                )
                    .into_response();
            }
        },
    };
    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    let cache = if is_hashed(&path) {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let accepts_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim().starts_with("gzip")));
    let gz = (accepts_gzip && path != "index.html")
        .then(|| Assets::get(&format!("{path}.gz")))
        .flatten();
    let gzipped = gz.is_some();
    let data = gz.map(|g| g.data).unwrap_or(file.data);
    let mut resp = (StatusCode::OK, data.into_owned()).into_response();
    let h = resp.headers_mut();
    if gzipped {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref()).unwrap(),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

/// Whether a file name carries a hash of its content, as `build.sh` gives
/// everything but the files browsers want under a fixed name (`index.html`,
/// `sw.js`, the manifest and its icons).
fn is_hashed(path: &str) -> bool {
    let stem = path.split('.').next().unwrap_or_default();
    stem.rsplit_once('-')
        .is_some_and(|(_, h)| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_hashed_names_are_cached() {
        for (p, hashed) in [
            ("onyx_web_bg-0123456789abcdef.wasm", true),
            ("index.html", false),
            ("sw.js", false),
            ("icon-192.png", false),
        ] {
            assert_eq!(super::is_hashed(p), hashed, "{p}");
        }
    }
}
