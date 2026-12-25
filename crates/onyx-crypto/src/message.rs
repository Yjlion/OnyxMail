//! OpenPGP message encryption / decryption.
//!
//! Stored message bodies are binary OpenPGP messages (SEIPDv1, AES-256)
//! containing the complete raw RFC 5322 message. Summaries are the same, with
//! a small JSON [`Summary`] as payload.

use pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Message, MessageBuilder,
    SignedPublicSubKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::Signature;
use pgp::types::{KeyDetails, Password, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::keys::{PrivateKey, PublicKey};
use crate::{Error, Result};

/// The newest encryption subkey that is neither revoked nor expired.
fn encryption_subkey(key: &PublicKey) -> Result<&SignedPublicSubKey> {
    key.0
        .public_subkeys
        .iter()
        .filter(|sk| sk.algorithm().can_encrypt())
        .filter(|sk| crate::keys::subkey_usable(sk))
        .rfind(|sk| {
            // Honour key flags when present.
            sk.signatures.iter().all(|sig| {
                let f = sig.key_flags();
                f.encrypt_comms() || f.encrypt_storage() || (!f.sign() && !f.certify())
            })
        })
        .ok_or(Error::NoEncryptionKey)
}

/// Whether mail can be encrypted to `key` now: it is not revoked or
/// expired, and has a usable encryption subkey.
pub fn can_encrypt_to(key: &PublicKey) -> bool {
    key.is_live() && encryption_subkey(key).is_ok()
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

/// Encrypt (and, with `signer`, sign) `data` for PGP/MIME, ASCII armored.
/// The key IDs of `to` are visible in the message; those of `hidden`
/// (Bcc recipients) are left blank.
pub fn encrypt_signed_armored(
    to: &[&PublicKey],
    hidden: &[&PublicKey],
    signer: Option<&PrivateKey>,
    data: &[u8],
) -> Result<String> {
    if to.is_empty() && hidden.is_empty() {
        return Err(Error::Invalid("no recipients".into()));
    }
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    for r in to {
        builder.encrypt_to_key(&mut rng, encryption_subkey(r)?)?;
    }
    for r in hidden {
        builder.encrypt_to_key_anonymous(&mut rng, encryption_subkey(r)?)?;
    }
    if let Some(k) = signer {
        builder.sign(&k.0.primary_key, Password::empty(), HashAlgorithm::Sha256);
    }
    Ok(builder.to_armored_string(&mut rng, Default::default())?)
}

/// Encrypt `data` to `key`'s own public key and sign it, so that the owner
/// can later tell that nobody else (the server, say) wrote it.
pub fn seal_own(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    encrypt_signed(&key.public_key(), key, data)
}

/// Sign `data` and encrypt it, with the signature inside.
pub fn encrypt_signed(to: &PublicKey, signer: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder.encrypt_to_key(&mut rng, encryption_subkey(to)?)?;
    builder.sign(
        &signer.0.primary_key,
        Password::empty(),
        HashAlgorithm::Sha256,
    );
    Ok(builder.to_vec(&mut rng)?)
}

/// Open a message from [`seal_own`]; fails unless `key` signed it.
pub fn open_own(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    match decrypt_verify(key, data, &[key.public_key()])? {
        (data, Verdict::Valid(_)) => Ok(data),
        _ => Err(Error::Invalid("not signed by its owner".into())),
    }
}

/// What checking a message's OpenPGP signature found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Verdict {
    /// The message is not signed.
    #[default]
    Unsigned,
    /// Signed by a key we do not have.
    UnknownKey,
    /// Signed by one of the given keys (its fingerprint).
    Valid(String),
    /// The signature names one of the given keys but does not match: the
    /// message was changed, or the signature is forged.
    Invalid,
}

/// The primary key or a subkey, as a verifier.
enum SigningPart<'a> {
    Primary(&'a pgp::packet::PublicKey),
    Sub(&'a pgp::packet::PublicSubkey),
}

impl SigningPart<'_> {
    fn as_dyn(&self) -> &dyn VerifyingKey {
        match self {
            Self::Primary(k) => *k,
            Self::Sub(k) => *k,
        }
    }

    fn verify(&self, sig: &Signature, data: &[u8]) -> bool {
        match self {
            Self::Primary(k) => sig.verify(k, data).is_ok(),
            Self::Sub(k) => sig.verify(k, data).is_ok(),
        }
    }

    /// Whether `sig` says it was made by this key.
    fn made(&self, sig: &Signature) -> bool {
        let k = self.as_dyn();
        let (fp, id) = (k.fingerprint(), k.legacy_key_id());
        sig.issuer_fingerprint().contains(&&fp) || sig.issuer_key_id().contains(&&id)
    }
}

/// Every key of `k` that may sign data.
fn signing_keys(k: &PublicKey) -> Vec<SigningPart<'_>> {
    let mut v = vec![SigningPart::Primary(&k.0.primary_key)];
    for sk in &k.0.public_subkeys {
        if crate::keys::subkey_usable(sk) && sk.signatures.iter().any(|s| s.key_flags().sign()) {
            v.push(SigningPart::Sub(&sk.key));
        }
    }
    v
}

/// Judge signatures against `keys`, with `ok` doing the actual check.
fn judge(
    sigs: &[&Signature],
    keys: &[PublicKey],
    ok: impl Fn(usize, &SigningPart<'_>) -> bool,
) -> Verdict {
    // MD5 and SHA-1 can be forged, so such a signature proves nothing. It is
    // no sign of tampering either: GnuPG falls back to SHA-1 when the
    // recipient's key lists no preferred algorithms.
    let strong = |s: &&Signature| {
        !matches!(
            s.hash_alg(),
            Some(HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160)
        )
    };
    if !sigs.iter().any(strong) {
        return Verdict::Unsigned;
    }
    let mut named = false;
    for (i, sig) in sigs.iter().enumerate().filter(|(_, s)| strong(s)) {
        for k in keys.iter().filter(|k| k.is_live()) {
            for sk in signing_keys(k) {
                if !sk.made(sig) {
                    continue;
                }
                named = true;
                if ok(i, &sk) {
                    return Verdict::Valid(k.fingerprint());
                }
            }
        }
    }
    if named {
        Verdict::Invalid
    } else {
        Verdict::UnknownKey
    }
}

/// Decrypt a message and check its signature against `keys`.
pub fn decrypt_verify(
    key: &PrivateKey,
    data: &[u8],
    keys: &[PublicKey],
) -> Result<(Vec<u8>, Verdict)> {
    let msg = if data.starts_with(b"-----BEGIN PGP") {
        Message::from_armor(data)?.0
    } else {
        Message::from_bytes(data)?
    };
    let mut msg = msg.decrypt(&Password::empty(), &key.0)?;
    if msg.is_compressed() {
        msg = msg.decompress()?;
    }
    let out = msg
        .as_data_vec()
        .map_err(|e| Error::Invalid(e.to_string()))?;
    let verdict = match &msg {
        Message::Signed { reader, .. } => {
            let n = reader.num_signatures().unwrap_or(0);
            let sigs: Vec<&Signature> = (0..n)
                .filter_map(|i| reader.signature(i).ok().flatten())
                .collect();
            judge(&sigs, keys, |i, k| {
                msg.verify_nested_explicit(i, k.as_dyn()).is_ok()
            })
        }
        _ => Verdict::Unsigned,
    };
    Ok((out, verdict))
}

/// Check a detached (armored or binary) signature over `data`.
pub fn verify_signature(keys: &[PublicKey], data: &[u8], sig: &[u8]) -> Verdict {
    let parsed = if sig.trim_ascii_start().starts_with(b"-----BEGIN") {
        DetachedSignature::from_armor_single(sig.trim_ascii_start()).map(|(s, _)| s)
    } else {
        DetachedSignature::from_bytes(sig)
    };
    let Ok(s) = parsed else {
        return Verdict::Invalid;
    };
    judge(&[&s.signature], keys, |_, k| k.verify(&s.signature, data))
}

/// Check an inline ("clearsigned") message; returns its text.
pub fn verify_cleartext(keys: &[PublicKey], text: &str) -> Option<(String, Verdict)> {
    let (m, _) = CleartextSignedMessage::from_string(text).ok()?;
    let signed = m.signed_text();
    let sigs: Vec<&Signature> = m.signatures().iter().collect();
    let v = judge(&sigs, keys, |i, k| k.verify(sigs[i], signed.as_bytes()));
    Some((signed.replace("\r\n", "\n"), v))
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
    fn signed_and_encrypted() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let b = PrivateKey::generate("b@x.test").unwrap();
        let c = PrivateKey::generate("c@x.test").unwrap();
        let ct = encrypt_signed_armored(&[&b.public_key()], &[&c.public_key()], Some(&a), b"hi")
            .unwrap();
        for k in [&b, &c] {
            let (pt, v) = decrypt_verify(k, ct.as_bytes(), &[a.public_key()]).unwrap();
            assert_eq!(pt, b"hi");
            assert_eq!(v, Verdict::Valid(a.fingerprint()));
        }
        let v = decrypt_verify(&b, ct.as_bytes(), &[c.public_key()])
            .unwrap()
            .1;
        assert_eq!(v, Verdict::UnknownKey);
        // The hidden recipient's and the sender's key IDs are not readable.
        let (msg, _) = Message::from_armor(ct.as_bytes()).unwrap();
        let Message::Encrypted { esk, .. } = msg else {
            panic!()
        };
        let ids = format!("{esk:?}").to_lowercase();
        let id = |k: &PrivateKey| {
            k.0.secret_subkeys[0]
                .key
                .legacy_key_id()
                .to_string()
                .to_lowercase()
        };
        assert!(ids.contains(&id(&b)), "{ids}");
        assert!(!ids.contains(&id(&c)) && !ids.contains(&id(&a)));

        let plain = encrypt(&[&b.public_key()], b"x").unwrap();
        assert_eq!(
            decrypt_verify(&b, &plain, &[]).unwrap().1,
            Verdict::Unsigned
        );
    }

    #[test]
    fn detached_signatures() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let b = PrivateKey::generate("b@x.test").unwrap();
        let sig = crate::contact::sign_detached(&a, b"body").unwrap();
        let keys = [a.public_key()];
        assert_eq!(
            verify_signature(&keys, b"body", &sig),
            Verdict::Valid(a.fingerprint())
        );
        assert_eq!(verify_signature(&keys, b"b0dy", &sig), Verdict::Invalid);
        assert_eq!(
            verify_signature(&[b.public_key()], b"body", &sig),
            Verdict::UnknownKey
        );
        assert_eq!(verify_signature(&keys, b"body", b"junk"), Verdict::Invalid);
    }

    #[test]
    fn own_seal() {
        let a = PrivateKey::generate("a@x.test").unwrap();
        let s = seal_own(&a, b"mine").unwrap();
        assert_eq!(open_own(&a, &s).unwrap(), b"mine");
        // Anyone can encrypt to the public key, but not pass as the owner.
        let forged = encrypt(&[&a.public_key()], b"mine").unwrap();
        assert!(open_own(&a, &forged).is_err());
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
