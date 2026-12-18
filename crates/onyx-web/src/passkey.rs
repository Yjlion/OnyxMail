//! `navigator.credentials` for passkeys, through `js_sys::Reflect` so the
//! WebAuthn dictionaries need no web-sys bindings.

use js_sys::{Array, Object, Reflect, Uint8Array};
use onyx_proto::{B64, PasskeyAssertion, PasskeyCreation, PasskeyRegistration, PasskeyRequest};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::i18n::t;

/// The browser offers WebAuthn here (it needs a secure context).
pub fn supported() -> bool {
    let w = crate::util::window();
    w.is_secure_context()
        && Reflect::get(&w, &"PublicKeyCredential".into()).is_ok_and(|v| !v.is_undefined())
}

fn set(o: &Object, k: &str, v: impl Into<JsValue>) {
    let _ = Reflect::set(o, &k.into(), &v.into());
}

fn obj(pairs: &[(&str, JsValue)]) -> Object {
    let o = Object::new();
    for (k, v) in pairs {
        set(&o, k, v.clone());
    }
    o
}

fn bytes(b: &[u8]) -> JsValue {
    Uint8Array::from(b).buffer().into()
}

fn read(v: &JsValue, path: &[&str]) -> Result<Vec<u8>, String> {
    let mut cur = v.clone();
    for k in path {
        cur = Reflect::get(&cur, &(*k).into()).map_err(|_| format!("missing {k}"))?;
    }
    if cur.is_undefined() || cur.is_null() {
        return Err(format!("missing {}", path.join(".")));
    }
    Ok(Uint8Array::new(&cur).to_vec())
}

fn descriptors(ids: &[B64]) -> Array {
    ids.iter()
        .map(|id| JsValue::from(obj(&[("type", "public-key".into()), ("id", bytes(&id.0))])))
        .collect()
}

/// Call `navigator.credentials.<method>({publicKey})`.
async fn call(method: &str, public_key: Object) -> Result<JsValue, String> {
    let nav = crate::util::window().navigator();
    let creds = Reflect::get(&nav, &"credentials".into()).map_err(|_| t("passkey.unsupported"))?;
    let f: js_sys::Function = Reflect::get(&creds, &method.into())
        .ok()
        .and_then(|f| f.dyn_into().ok())
        .ok_or_else(|| t("passkey.unsupported").to_string())?;
    let opts = obj(&[("publicKey", public_key.into())]);
    let promise: js_sys::Promise = f
        .call1(&creds, &opts)
        .map_err(js_error)?
        .dyn_into()
        .map_err(|_| t("passkey.unsupported").to_string())?;
    let v = JsFuture::from(promise).await.map_err(js_error)?;
    if v.is_null() {
        return Err(t("passkey.cancelled").into());
    }
    Ok(v)
}

/// A browser error in words: cancelling is the common case.
fn js_error(e: JsValue) -> String {
    let name = Reflect::get(&e, &"name".into())
        .ok()
        .and_then(|n| n.as_string())
        .unwrap_or_default();
    match name.as_str() {
        "NotAllowedError" | "AbortError" => t("passkey.cancelled").into(),
        "InvalidStateError" => t("passkey.already").into(),
        "SecurityError" => t("passkey.insecure").into(),
        _ => Reflect::get(&e, &"message".into())
            .ok()
            .and_then(|m| m.as_string())
            .unwrap_or(name),
    }
}

/// Create a passkey for `opts` and wrap the answer for the server.
pub async fn create(opts: &PasskeyCreation, name: &str) -> Result<PasskeyRegistration, String> {
    let params: Array = opts
        .algs
        .iter()
        .map(|a| {
            JsValue::from(obj(&[
                ("type", "public-key".into()),
                ("alg", JsValue::from_f64(*a as f64)),
            ]))
        })
        .collect();
    let pk = obj(&[
        ("challenge", bytes(&opts.challenge.0)),
        (
            "rp",
            obj(&[
                ("id", opts.rp_id.as_str().into()),
                ("name", opts.rp_name.as_str().into()),
            ])
            .into(),
        ),
        (
            "user",
            obj(&[
                ("id", bytes(&opts.user_id.0)),
                ("name", opts.user_name.as_str().into()),
                ("displayName", opts.display_name.as_str().into()),
            ])
            .into(),
        ),
        ("pubKeyCredParams", params.into()),
        ("excludeCredentials", descriptors(&opts.exclude).into()),
        ("attestation", "none".into()),
        ("timeout", JsValue::from_f64(120_000.0)),
        (
            "authenticatorSelection",
            obj(&[
                ("residentKey", "discouraged".into()),
                ("userVerification", "discouraged".into()),
            ])
            .into(),
        ),
    ]);
    let cred = call("create", pk).await?;
    Ok(PasskeyRegistration {
        name: name.to_string(),
        client_data_json: B64(read(&cred, &["response", "clientDataJSON"])?),
        attestation_object: B64(read(&cred, &["response", "attestationObject"])?),
    })
}

/// Sign the challenge in `req` with one of the user's passkeys.
pub async fn get(req: &PasskeyRequest) -> Result<PasskeyAssertion, String> {
    let pk = obj(&[
        ("challenge", bytes(&req.challenge.0)),
        ("rpId", req.rp_id.as_str().into()),
        ("allowCredentials", descriptors(&req.allow).into()),
        ("userVerification", "discouraged".into()),
        ("timeout", JsValue::from_f64(120_000.0)),
    ]);
    let cred = call("get", pk).await?;
    Ok(PasskeyAssertion {
        credential_id: B64(read(&cred, &["rawId"])?),
        client_data_json: B64(read(&cred, &["response", "clientDataJSON"])?),
        authenticator_data: B64(read(&cred, &["response", "authenticatorData"])?),
        signature: B64(read(&cred, &["response", "signature"])?),
    })
}
