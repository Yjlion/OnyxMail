//! Passkeys (WebAuthn level 2) as a second sign-in factor.
//!
//! A small verifier of our own: a CBOR reader for the attestation object and
//! COSE keys, and ES256, EdDSA and RS256 signatures from crates already in
//! the tree. Attestation statements are not checked (we ask for "none"):
//! the passkey is a second factor next to the password, and which make of
//! authenticator holds it does not matter.
//!
//! Challenges are stateless, so either replication node can check them: a
//! random nonce, an expiry and the user ID, sealed with an HMAC of the server
//! secret. A challenge works once per node ([`Used`]).

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::Config;

/// COSE algorithm identifiers we accept, in order of preference.
pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;
pub const RS256: i64 = -257;
pub const ALGS: [i64; 3] = [ES256, EDDSA, RS256];

/// How long a challenge is valid.
pub const CHALLENGE_TTL: i64 = 300;
/// Passkeys a user may register.
pub const MAX_PER_USER: i64 = 10;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub String);

fn bad<T>(m: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(m.into()))
}

// ---------- CBOR (RFC 8949, the subset CTAP2 uses) ----------

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Uint(u64),
    /// A negative integer, as its value.
    Neg(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn int(&self) -> Option<i128> {
        match self {
            Cbor::Uint(n) => Some(*n as i128),
            Cbor::Neg(n) => Some(*n),
            _ => None,
        }
    }

    /// A map entry by integer key (COSE) or text key (attestation object).
    fn get_int(&self, k: i128) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(key, _)| key.int() == Some(k)).map(|e| &e.1),
            _ => None,
        }
    }

    fn get_text(&self, k: &str) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m
                .iter()
                .find(|(key, _)| matches!(key, Cbor::Text(t) if t == k))
                .map(|e| &e.1),
            _ => None,
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// Decode one CBOR item from the start of `data`; returns it and the number
/// of bytes it took. Indefinite lengths, tags and floats are refused.
pub fn cbor_decode(data: &[u8]) -> Result<(Cbor, usize), Invalid> {
    let mut pos = 0;
    let v = decode_item(data, &mut pos, 0)?;
    Ok((v, pos))
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Invalid> {
    let end = pos
        .checked_add(n)
        .filter(|e| *e <= data.len())
        .ok_or_else(|| Invalid("truncated CBOR".into()))?;
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn decode_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<Cbor, Invalid> {
    if depth > 16 {
        return bad("CBOR nested too deeply");
    }
    let first = take(data, pos, 1)?[0];
    let major = first >> 5;
    let info = first & 0x1f;
    let arg: u64 = match info {
        0..=23 => info as u64,
        24 => take(data, pos, 1)?[0] as u64,
        25 => u16::from_be_bytes(take(data, pos, 2)?.try_into().unwrap()) as u64,
        26 => u32::from_be_bytes(take(data, pos, 4)?.try_into().unwrap()) as u64,
        27 => u64::from_be_bytes(take(data, pos, 8)?.try_into().unwrap()),
        _ => return bad("unsupported CBOR length"),
    };
    // No item can hold more elements than there are bytes left.
    let left = (data.len() - *pos) as u64;
    Ok(match major {
        0 => Cbor::Uint(arg),
        1 => Cbor::Neg(-1 - arg as i128),
        2 | 3 => {
            if arg > left {
                return bad("truncated CBOR");
            }
            let b = take(data, pos, arg as usize)?.to_vec();
            if major == 2 {
                Cbor::Bytes(b)
            } else {
                Cbor::Text(String::from_utf8(b).map_err(|_| Invalid("bad CBOR text".into()))?)
            }
        }
        4 => {
            if arg > left {
                return bad("truncated CBOR");
            }
            let mut v = Vec::with_capacity(arg as usize);
            for _ in 0..arg {
                v.push(decode_item(data, pos, depth + 1)?);
            }
            Cbor::Array(v)
        }
        5 => {
            if arg > left / 2 {
                return bad("truncated CBOR");
            }
            let mut v = Vec::with_capacity(arg as usize);
            for _ in 0..arg {
                let k = decode_item(data, pos, depth + 1)?;
                let val = decode_item(data, pos, depth + 1)?;
                v.push((k, val));
            }
            Cbor::Map(v)
        }
        7 => match info {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 => Cbor::Null,
            _ => return bad("unsupported CBOR simple value"),
        },
        _ => return bad("unsupported CBOR type"),
    })
}

// ---------- COSE keys ----------

/// A credential public key, parsed from its COSE encoding.
#[derive(Debug, Clone)]
pub enum CoseKey {
    Es256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rs256(rsa::RsaPublicKey),
}

impl CoseKey {
    pub fn parse(cose: &[u8]) -> Result<(CoseKey, i64), Invalid> {
        let (m, _) = cbor_decode(cose)?;
        let kty = m.get_int(1).and_then(Cbor::int);
        let alg = m
            .get_int(3)
            .and_then(Cbor::int)
            .ok_or_else(|| Invalid("COSE key without algorithm".into()))?;
        let field = |k: i128| m.get_int(k).and_then(Cbor::bytes);
        let key = match (kty, alg as i64) {
            // EC2, P-256
            (Some(2), ES256) => {
                if m.get_int(-1).and_then(Cbor::int) != Some(1) {
                    return bad("unsupported curve");
                }
                let (x, y) = match (field(-2), field(-3)) {
                    (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => (x, y),
                    _ => return bad("bad EC2 key"),
                };
                let mut sec1 = vec![4u8];
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                CoseKey::Es256(
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| Invalid("bad EC2 key".into()))?,
                )
            }
            // OKP, Ed25519
            (Some(1), EDDSA) => {
                if m.get_int(-1).and_then(Cbor::int) != Some(6) {
                    return bad("unsupported curve");
                }
                let x: [u8; 32] = field(-2)
                    .and_then(|x| x.try_into().ok())
                    .ok_or_else(|| Invalid("bad OKP key".into()))?;
                CoseKey::Ed25519(
                    ed25519_dalek::VerifyingKey::from_bytes(&x)
                        .map_err(|_| Invalid("bad OKP key".into()))?,
                )
            }
            // RSA
            (Some(3), RS256) => {
                let (n, e) = match (field(-1), field(-2)) {
                    (Some(n), Some(e)) => (n, e),
                    _ => return bad("bad RSA key"),
                };
                let key = rsa::RsaPublicKey::new(
                    rsa::BigUint::from_bytes_be(n),
                    rsa::BigUint::from_bytes_be(e),
                )
                .map_err(|_| Invalid("bad RSA key".into()))?;
                if rsa::traits::PublicKeyParts::size(&key) < 256 {
                    return bad("RSA key too short");
                }
                CoseKey::Rs256(key)
            }
            _ => return bad("unsupported key algorithm"),
        };
        Ok((key, alg as i64))
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            CoseKey::Es256(k) => {
                use p256::ecdsa::signature::Verifier;
                p256::ecdsa::Signature::from_der(sig).is_ok_and(|s| k.verify(msg, &s).is_ok())
            }
            CoseKey::Ed25519(k) => ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| k.verify_strict(msg, &s).is_ok()),
            CoseKey::Rs256(k) => k
                .verify(
                    rsa::Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(msg),
                    sig,
                )
                .is_ok(),
        }
    }
}

// ---------- challenges ----------

const NONCE: usize = 16;
const MAC: usize = 16;

fn challenge_mac(secret: &[u8; 32], purpose: &str, user_id: i64, data: &[u8]) -> [u8; MAC] {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    m.update(b"onyx-webauthn\0");
    m.update(purpose.as_bytes());
    m.update(b"\0");
    m.update(&user_id.to_be_bytes());
    m.update(data);
    m.finalize().into_bytes()[..MAC].try_into().unwrap()
}

/// A new challenge for `purpose` ("register" or "login") and this user.
pub fn new_challenge(secret: &[u8; 32], purpose: &str, user_id: i64, now: i64) -> Vec<u8> {
    let mut c = vec![0u8; NONCE];
    rand::Rng::fill(&mut rand::thread_rng(), &mut c[..]);
    c.extend_from_slice(&(now + CHALLENGE_TTL).to_be_bytes());
    let mac = challenge_mac(secret, purpose, user_id, &c);
    c.extend_from_slice(&mac);
    c
}

fn check_challenge(secret: &[u8; 32], purpose: &str, user_id: i64, c: &[u8], now: i64) -> bool {
    if c.len() != NONCE + 8 + MAC {
        return false;
    }
    let (data, mac) = c.split_at(NONCE + 8);
    let expires = i64::from_be_bytes(data[NONCE..].try_into().unwrap());
    let want = challenge_mac(secret, purpose, user_id, data);
    // Constant-time comparison.
    let diff = want.iter().zip(mac).fold(0u8, |a, (x, y)| a | (x ^ y));
    diff == 0 && now <= expires
}

/// Challenges already answered on this node, until they expire.
#[derive(Default)]
pub struct Used(Mutex<HashMap<Vec<u8>, i64>>);

impl Used {
    /// Record a challenge; false if it was already used.
    fn claim(&self, c: &[u8], now: i64) -> bool {
        let mut m = self.0.lock().unwrap();
        m.retain(|_, exp| *exp >= now);
        if m.contains_key(c) {
            return false;
        }
        m.insert(c.to_vec(), now + CHALLENGE_TTL);
        true
    }
}

// ---------- ceremonies ----------

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[derive(serde::Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Check clientDataJSON; returns the challenge it carries.
fn client_data(cfg: &Config, json: &[u8], kind: &str) -> Result<Vec<u8>, Invalid> {
    let cd: ClientData =
        serde_json::from_slice(json).map_err(|_| Invalid("bad clientDataJSON".into()))?;
    if cd.kind != kind {
        return bad("wrong ceremony type");
    }
    if cd.cross_origin || !cfg.origin_allowed(&cd.origin) {
        tracing::info!(origin = cd.origin, "passkey from an origin not allowed");
        return bad("origin not allowed for passkeys");
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cd.challenge.trim_end_matches('='))
        .map_err(|_| Invalid("bad challenge".into()))
}

/// The fixed part of authenticator data, after checking the RP ID hash and
/// the user-presence flag. Returns (flags, sign count).
fn auth_data_head(cfg: &Config, ad: &[u8]) -> Result<(u8, u32), Invalid> {
    if ad.len() < 37 {
        return bad("authenticator data too short");
    }
    if ad[..32] != Sha256::digest(cfg.rp_id().as_bytes())[..] {
        return bad("passkey is for another site");
    }
    let flags = ad[32];
    if flags & 0x01 == 0 {
        return bad("user presence not confirmed");
    }
    Ok((flags, u32::from_be_bytes(ad[33..37].try_into().unwrap())))
}

/// A credential that passed registration.
#[derive(Debug, Clone)]
pub struct NewCredential {
    pub cred_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub alg: i64,
    pub sign_count: u32,
}

/// Verify a registration (`navigator.credentials.create`) response.
pub fn verify_registration(
    cfg: &Config,
    secret: &[u8; 32],
    used: &Used,
    user_id: i64,
    client_data_json: &[u8],
    attestation_object: &[u8],
    now: i64,
) -> Result<NewCredential, Invalid> {
    let challenge = client_data(cfg, client_data_json, "webauthn.create")?;
    if !check_challenge(secret, "register", user_id, &challenge, now) {
        return bad("the passkey request expired; try again");
    }
    let (att, _) = cbor_decode(attestation_object)?;
    let ad = att
        .get_text("authData")
        .and_then(Cbor::bytes)
        .ok_or_else(|| Invalid("attestation without authData".into()))?;
    let (flags, sign_count) = auth_data_head(cfg, ad)?;
    if flags & 0x40 == 0 {
        return bad("no credential in the response");
    }
    // aaguid (16), credential ID length (2), credential ID, COSE key.
    let rest = &ad[37..];
    if rest.len() < 18 {
        return bad("authenticator data too short");
    }
    let len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
    if len == 0 || len > 1023 || rest.len() < 18 + len {
        return bad("bad credential ID");
    }
    let cred_id = rest[18..18 + len].to_vec();
    let key_bytes = &rest[18 + len..];
    let (_, key_len) = cbor_decode(key_bytes)?;
    let public_key = key_bytes[..key_len].to_vec();
    let (_, alg) = CoseKey::parse(&public_key)?;
    if !used.claim(&challenge, now) {
        return bad("the passkey request was already used");
    }
    Ok(NewCredential {
        cred_id,
        public_key,
        alg,
        sign_count,
    })
}

/// A stored credential, as the assertion check needs it.
pub struct Stored<'a> {
    pub public_key: &'a [u8],
    pub sign_count: u32,
}

/// Verify a sign-in (`navigator.credentials.get`) response for a credential
/// of this user. Returns the new sign count.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    cfg: &Config,
    secret: &[u8; 32],
    used: &Used,
    user_id: i64,
    stored: Stored<'_>,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    now: i64,
) -> Result<u32, Invalid> {
    let challenge = client_data(cfg, client_data_json, "webauthn.get")?;
    if !check_challenge(secret, "login", user_id, &challenge, now) {
        return bad("the passkey request expired; try again");
    }
    let (_, count) = auth_data_head(cfg, authenticator_data)?;
    let (key, _) = CoseKey::parse(stored.public_key)?;
    let mut msg = authenticator_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data_json));
    if !key.verify(&msg, signature) {
        return bad("bad passkey signature");
    }
    // A counter that goes backwards means a cloned authenticator. Many
    // passkeys always report 0, which says nothing.
    if (count != 0 || stored.sign_count != 0) && count <= stored.sign_count {
        tracing::warn!("passkey sign count did not increase: possible clone");
        return bad("passkey sign count did not increase");
    }
    if !used.claim(&challenge, now) {
        return bad("the passkey request was already used");
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_basics() {
        // {1: 2, 3: -7, "a": h'0102', -1: [true, null]}
        let data = [
            0xa4, 0x01, 0x02, 0x03, 0x26, 0x61, b'a', 0x42, 1, 2, 0x20, 0x82, 0xf5, 0xf6,
        ];
        let (v, n) = cbor_decode(&data).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(v.get_int(1), Some(&Cbor::Uint(2)));
        assert_eq!(v.get_int(3).and_then(Cbor::int), Some(-7));
        assert_eq!(v.get_text("a").and_then(Cbor::bytes), Some(&[1u8, 2][..]));
        assert_eq!(
            v.get_int(-1),
            Some(&Cbor::Array(vec![Cbor::Bool(true), Cbor::Null]))
        );
        // Truncated and hostile lengths fail cleanly.
        assert!(cbor_decode(&data[..5]).is_err());
        assert!(cbor_decode(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(cbor_decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(cbor_decode(&[0x81; 64]).is_err());
    }

    #[test]
    fn challenges() {
        let s = [7u8; 32];
        let c = new_challenge(&s, "login", 5, 1000);
        assert!(check_challenge(&s, "login", 5, &c, 1000 + CHALLENGE_TTL));
        assert!(!check_challenge(&s, "login", 5, &c, 1001 + CHALLENGE_TTL));
        assert!(!check_challenge(&s, "login", 6, &c, 1000));
        assert!(!check_challenge(&s, "register", 5, &c, 1000));
        assert!(!check_challenge(&[8u8; 32], "login", 5, &c, 1000));
        let used = Used::default();
        assert!(used.claim(&c, 1000));
        assert!(!used.claim(&c, 1001));
    }
}
