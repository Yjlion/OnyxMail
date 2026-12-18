//! OpenPGP message encryption / decryption.
//!
//! Stored message bodies are binary OpenPGP messages (SEIPDv1, AES-256)
//! containing the complete raw RFC 5322 message. Summaries are the same, with
//! a small JSON [`Summary`] as payload.

use pgp::composed::{Message, MessageBuilder, SignedPublicSubKey};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use serde::{Deserialize, Serialize};

use crate::keys::{PrivateKey, PublicKey};
use crate::{Error, Result};

fn encryption_subkey(key: &PublicKey) -> Result<&SignedPublicSubKey> {
    key.0
        .public_subkeys
        .iter()
        .filter(|sk| sk.algorithm().can_encrypt())
        .filter(|sk| {
            // Honour key flags when present.
            sk.signatures.iter().all(|sig| {
                let f = sig.key_flags();
                f.encrypt_comms() || f.encrypt_storage() || (!f.sign() && !f.certify())
            })
        })
        .last()
        .ok_or(Error::NoEncryptionKey)
}

/// Encrypt `data` so that each of `recipients` can decrypt it.
pub fn encrypt(recipients: &[&PublicKey], data: &[u8]) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(Error::Invalid("no recipients".into()));
    }
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    for r in recipients {
        builder.encrypt_to_key(&mut rng, encryption_subkey(r)?)?;
    }
    Ok(builder.to_vec(&mut rng)?)
}

/// Same as [`encrypt`] but ASCII armored (for PGP/MIME to external recipients).
pub fn encrypt_armored(recipients: &[&PublicKey], data: &[u8]) -> Result<String> {
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    for r in recipients {
        builder.encrypt_to_key(&mut rng, encryption_subkey(r)?)?;
    }
    Ok(builder.to_armored_string(&mut rng, Default::default())?)
}

/// Decrypt a binary or armored OpenPGP message.
pub fn decrypt(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    let msg = if data.starts_with(b"-----BEGIN PGP") {
        Message::from_armor(data)?.0
    } else {
        Message::from_bytes(data)?
    };
    let mut msg = msg.decrypt(&Password::empty(), &key.0)?;
    if msg.is_compressed() {
        msg = msg.decompress()?;
    }
    msg.as_data_vec().map_err(|e| Error::Invalid(e.to_string()))
}

/// Argon2 parameters for password-protected messages: 3 passes, 4 lanes,
/// 2^16 KiB = 64 MiB (RFC 9106's second recommendation).
const PW_ARGON2: (u8, u8, u8) = (3, 4, 16);

/// Encrypt `data` with a password only (no public key): SEIPDv2 with
/// AES-256/OCB, and the session key under an Argon2 S2K. For mail to people
/// outside OnyxMail, who open it in the browser.
pub fn encrypt_with_password(password: &str, data: &[u8]) -> Result<Vec<u8>> {
    use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
    use pgp::types::StringToKey;
    if password.is_empty() {
        return Err(Error::Invalid("empty password".into()));
    }
    let mut rng = rand::thread_rng();
    let (t, p, m) = PW_ARGON2;
    let mut builder = MessageBuilder::from_bytes("", data.to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::C64KiB,
    );
    let s2k = StringToKey::new_argon2(&mut rng, t, p, m);
    builder.encrypt_with_password(&mut rng, s2k, &Password::from(password))?;
    Ok(builder.to_vec(&mut rng)?)
}

/// Decrypt a message from [`encrypt_with_password`]. A wrong password is an
/// error.
pub fn decrypt_with_password(password: &str, data: &[u8]) -> Result<Vec<u8>> {
    let msg = Message::from_bytes(data)?;
    let mut msg = msg.decrypt_with_password(&Password::from(password))?;
    if msg.is_compressed() {
        msg = msg.decompress()?;
    }
    msg.as_data_vec().map_err(|e| Error::Invalid(e.to_string()))
}

/// True if `data` looks like an OpenPGP message (binary or armored).
pub fn is_pgp_message(data: &[u8]) -> bool {
    data.starts_with(b"-----BEGIN PGP MESSAGE")
        || data
            .first()
            .is_some_and(|b| b & 0x80 != 0 && Message::from_bytes(data).is_ok())
}

/// Encrypted per-message metadata used to render message lists.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    pub subject: String,
    /// Unix seconds from the Date: header (falls back to receive time).
    pub date: i64,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    /// Set by the server for inbound mail: e.g. "pass", "fail".
    #[serde(default)]
    pub auth_results: Option<String>,
    /// The `List-Id` header (without angle brackets), for filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_id: Option<String>,
}

impl Summary {
    pub fn encrypt(&self, recipients: &[&PublicKey]) -> Result<Vec<u8>> {
        encrypt(recipients, &serde_json::to_vec(self)?)
    }

    pub fn decrypt(key: &PrivateKey, data: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(&decrypt(key, data)?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let body = b"Subject: secret\r\n\r\nfor your eyes only\r\n";
        let ct = encrypt_with_password("open sesame 42", body).unwrap();
        assert!(is_pgp_message(&ct));
        assert_eq!(decrypt_with_password("open sesame 42", &ct).unwrap(), body);
        assert!(decrypt_with_password("open sesame 43", &ct).is_err());
        assert!(decrypt_with_password("", &ct).is_err());
        assert!(encrypt_with_password("", body).is_err());
    }

    #[test]
    fn roundtrip_multi_recipient() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let b = PrivateKey::generate("b@x.test").unwrap();
        let c = PrivateKey::generate("c@x.test").unwrap();
        let body = b"Subject: hi\r\n\r\nhello world\r\n";
        let ct = encrypt(&[&a.public_key(), &b.public_key()], body).unwrap();
        assert!(is_pgp_message(&ct));
        assert!(!is_pgp_message(body));
        assert_eq!(decrypt(&a, &ct).unwrap(), body);
        assert_eq!(decrypt(&b, &ct).unwrap(), body);
        assert!(decrypt(&c, &ct).is_err());

        let arm = encrypt_armored(&[&a.public_key()], body).unwrap();
        assert_eq!(decrypt(&a, arm.as_bytes()).unwrap(), body);
    }

    #[test]
    fn summary_roundtrip() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let s = Summary {
            from: "b@y".into(),
            subject: "Top secret".into(),
            date: 5,
            ..Default::default()
        };
        let ct = s.encrypt(&[&a.public_key()]).unwrap();
        assert!(!ct.windows(10).any(|w| w == b"Top secret"));
        assert_eq!(Summary::decrypt(&a, &ct).unwrap(), s);
    }
}
