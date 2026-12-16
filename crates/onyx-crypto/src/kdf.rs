//! Password key derivation (client side).
//!
//! ```text
//! master = Argon2id(password, salt, params)            (32 bytes)
//! auth   = HKDF-SHA256(master, info="onyx/auth/v1")     sent to the server
//! kek    = HKDF-SHA256(master, info="onyx/kek/v1")      never leaves the client
//! ```
//!
//! The server only ever sees `auth`, which it hashes again before storing.
//! Knowing `auth` does not reveal `kek`.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// Argon2id parameters, stored per user on the server and returned by
/// `prelogin` so every client derives identical keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 1 lane: OWASP-recommended and fine in a browser.
    fn default() -> Self {
        Self {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Cheap parameters for tests only.
    pub fn insecure_for_tests() -> Self {
        Self {
            m_cost: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// True if the parameters meet the minimum a client should accept from a
    /// server. A malicious server could otherwise hand out weak parameters
    /// to make offline guessing of the password (from `auth_key`) cheap.
    pub fn is_strong(&self) -> bool {
        self.m_cost >= 19 * 1024 && self.t_cost >= 2
    }

    /// Reject parameters a malicious server could use to weaken the KDF.
    pub fn validate(&self) -> Result<()> {
        if self.t_cost == 0 || self.p_cost == 0 || self.m_cost < 8 * self.p_cost {
            return Err(Error::Kdf("invalid argon2 parameters".into()));
        }
        Ok(())
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    /// Sent to the server as the login credential.
    pub auth_key: [u8; 32],
    /// Unlocks the private key. Never sent anywhere.
    pub kek: [u8; 32],
}

impl DerivedKeys {
    pub fn auth_key_b64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.auth_key)
    }
}

/// Generate a random 16-byte salt for a new account.
pub fn new_salt() -> [u8; 16] {
    let mut s = [0u8; 16];
    getrandom::getrandom(&mut s).expect("system randomness");
    s
}

/// Normalise the username part of the salt input so that "Alice@Example.com"
/// and "alice@example.com" derive the same keys.
fn salt_input(salt: &[u8], username: &str) -> Vec<u8> {
    let mut v = salt.to_vec();
    v.extend_from_slice(username.trim().to_lowercase().as_bytes());
    v
}

pub fn derive(
    password: &str,
    username: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<DerivedKeys> {
    params.validate()?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
            .map_err(|e| Error::Kdf(e.to_string()))?,
    );
    let mut master = [0u8; 32];
    argon
        .hash_password_into(
            password.as_bytes(),
            &salt_input(salt, username),
            &mut master,
        )
        .map_err(|e| Error::Kdf(e.to_string()))?;

    let hk = Hkdf::<Sha256>::new(None, &master);
    let mut keys = DerivedKeys {
        auth_key: [0; 32],
        kek: [0; 32],
    };
    hk.expand(b"onyx/auth/v1", &mut keys.auth_key)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    hk.expand(b"onyx/kek/v1", &mut keys.kek)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    master.zeroize();
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        let p = KdfParams::insecure_for_tests();
        let a = derive("hunter2", "Alice@example.com", b"0123456789abcdef", p).unwrap();
        let b = derive("hunter2", "alice@example.com", b"0123456789abcdef", p).unwrap();
        assert_eq!(a.auth_key, b.auth_key);
        assert_eq!(a.kek, b.kek);
        assert_ne!(a.auth_key, a.kek);
        let c = derive("hunter3", "alice@example.com", b"0123456789abcdef", p).unwrap();
        assert_ne!(a.auth_key, c.auth_key);
    }
}
