//! Two-factor authentication: RFC 6238 time-based one-time passwords
//! (HMAC-SHA1, 30 s steps, 6 digits, the format every authenticator app
//! supports) and single-use recovery codes.

use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const STEP: i64 = 30;
pub const DIGITS: u32 = 6;
/// Accept codes from one step before and after the current one (clock skew).
pub const WINDOW: i64 = 1;
pub const RECOVERY_CODES: usize = 10;

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = B32
            .iter()
            .position(|&x| x == c.to_ascii_uppercase() as u8)? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// A new random 160-bit secret.
pub fn new_secret() -> Vec<u8> {
    let mut s = vec![0u8; 20];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

/// HOTP value (RFC 4226) for `counter`.
pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(DIGITS)
}

pub fn step_of(unix: i64) -> i64 {
    unix.div_euclid(STEP)
}

/// Check `code` at time `unix`. Returns the matching time step, which must be
/// greater than `last_step` (a code is accepted only once).
pub fn verify(secret: &[u8], code: &str, unix: i64, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let now = step_of(unix);
    (now - WINDOW..=now + WINDOW)
        .filter(|s| *s > last_step && *s >= 0)
        .find(|s| constant_eq(hotp(secret, *s as u64), want))
}

fn constant_eq(a: u32, b: u32) -> bool {
    (a ^ b) == 0
}

/// `otpauth://` URI for authenticator apps (and the QR code).
pub fn uri(secret: &[u8], issuer: &str, account: &str) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP}",
        enc(issuer),
        enc(account),
        base32_encode(secret),
        enc(issuer)
    )
}

/// Key that seals TOTP secrets at rest (derived from the server secret, so
/// a stolen database alone does not reveal them).
pub fn seal_key(server_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"onyx-totp-seal:");
    h.update(server_secret);
    h.finalize().into()
}

pub fn seal(server_secret: &[u8; 32], secret: &[u8]) -> Vec<u8> {
    onyx_crypto::lock::seal(&seal_key(server_secret), secret, b"onyx-totp")
}

pub fn open(server_secret: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    onyx_crypto::lock::open(&seal_key(server_secret), sealed, b"onyx-totp").ok()
}

/// Recovery codes look like `k7qd-m2xp-9fha`: 60 bits, easy to type.
pub fn new_recovery_codes() -> Vec<String> {
    const ALPHA: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut r = rand::thread_rng();
    (0..RECOVERY_CODES)
        .map(|_| {
            (0..3)
                .map(|_| {
                    (0..4)
                        .map(|_| ALPHA[r.gen_range(0..ALPHA.len())] as char)
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("-")
        })
        .collect()
}

/// Hash of a recovery code as typed (case, spaces and dashes ignored).
pub fn recovery_hash(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    crate::util::sha256_hex(format!("onyx-recovery:{norm}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1 seed, truncated to 6 digits.
    const SEED: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_vectors() {
        for (t, code) in [
            (59, 287082),
            (1111111109, 81804),
            (1111111111, 50471),
            (1234567890, 5924),
            (2000000000, 279037),
            (20000000000, 353130),
        ] {
            assert_eq!(hotp(SEED, step_of(t) as u64), code, "t={t}");
        }
    }

    #[test]
    fn verify_window_and_replay() {
        let t = 1111111109;
        assert_eq!(verify(SEED, "081804", t, 0), Some(step_of(t)));
        assert_eq!(verify(SEED, "081 804", t + 30, 0), Some(step_of(t)));
        assert_eq!(verify(SEED, "081804", t + 90, 0), None);
        // The same code cannot be used twice.
        assert_eq!(verify(SEED, "081804", t, step_of(t)), None);
        assert_eq!(verify(SEED, "81804", t, 0), None);
        assert_eq!(verify(SEED, "abcdef", t, 0), None);
    }

    #[test]
    fn base32_roundtrip() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
        let s = new_secret();
        assert_eq!(base32_decode(&base32_encode(&s)).unwrap(), s);
        assert!(base32_decode("0189").is_none());
    }

    #[test]
    fn sealing_and_codes() {
        let k = [5u8; 32];
        let s = new_secret();
        assert_eq!(open(&k, &seal(&k, &s)).unwrap(), s);
        assert!(open(&[6u8; 32], &seal(&k, &s)).is_none());
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert_eq!(codes[0].len(), 14);
        assert_eq!(
            recovery_hash(&codes[0]),
            recovery_hash(&format!(" {} ", codes[0].to_uppercase().replace('-', "")))
        );
        let u = uri(&s, "OnyxMail", "a@b.test");
        assert!(u.starts_with("otpauth://totp/OnyxMail:a@b.test?secret="));
    }
}
