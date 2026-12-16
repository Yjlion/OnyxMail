//! Symmetric sealing of secrets (the user's private key) with the KEK.
//!
//! Format: `"onyxlock1" || nonce(24) || XChaCha20-Poly1305(ciphertext+tag)`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::{Error, Result};

const MAGIC: &[u8] = b"onyxlock1";

pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).expect("system randomness");
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encryption cannot fail");
    let mut out = Vec::with_capacity(MAGIC.len() + 24 + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let rest = sealed.strip_prefix(MAGIC).ok_or(Error::Unlock)?;
    if rest.len() < 24 + 16 {
        return Err(Error::Unlock);
    }
    let (nonce, ct) = rest.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Unlock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let k = [7u8; 32];
        let s = seal(&k, b"secret", b"alice");
        assert_eq!(open(&k, &s, b"alice").unwrap(), b"secret");
        assert!(open(&k, &s, b"bob").is_err());
        assert!(open(&[8u8; 32], &s, b"alice").is_err());
        let mut t = s.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(open(&k, &t, b"alice").is_err());
    }
}
