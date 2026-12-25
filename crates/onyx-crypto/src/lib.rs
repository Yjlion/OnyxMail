//! OnyxMail cryptography.
//!
//! This crate is used by every *client* (web client compiled to WASM, the CLI
//! bridge) and by the server for the one operation it is allowed to do:
//! encrypting inbound mail to a user's **public** key.
//!
//! * [`kdf`]   – password → (auth key, key-encryption key) derivation.
//! * [`lock`]  – sealing the user's private key with the key-encryption key.
//! * [`keys`]  – OpenPGP key generation / parsing.
//! * [`message`] – OpenPGP encryption / decryption of mail and summaries.
//! * [`contact`] – address-book cards: signed public part, encrypted private part.
//! * [`calendar`] – calendar keys and event cards.

pub mod calendar;
pub mod contact;
pub mod kdf;
pub mod keys;
pub mod lock;
pub mod message;
pub mod mime;
pub mod pgpmail;

pub use kdf::{DerivedKeys, KdfParams};
pub use keys::{PrivateKey, PublicKey};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("openpgp: {0}")]
    Pgp(#[from] pgp::errors::Error),
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("decryption failed (wrong password or corrupted data)")]
    Unlock,
    #[error("key has no usable encryption subkey")]
    NoEncryptionKey,
    #[error("invalid data: {0}")]
    Invalid(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
