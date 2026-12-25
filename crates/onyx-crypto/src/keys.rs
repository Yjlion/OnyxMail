//! OpenPGP keys.
//!
//! New accounts get a v4 key that GnuPG, Thunderbird and ProtonMail all
//! understand: an Ed25519 certify/sign primary key plus a Curve25519 ECDH
//! encryption subkey.

use pgp::composed::{
    ArmorOptions, Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{Features, KeyFlags, Signature, SignatureType, UserId};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, Timestamp};

use crate::{Error, Result};

/// A user's public key (certificate).
#[derive(Clone, Debug)]
pub struct PublicKey(pub(crate) SignedPublicKey);

/// A user's unlocked private key. Only clients ever hold one of these.
#[derive(Clone, Debug)]
pub struct PrivateKey(pub(crate) SignedSecretKey);

impl PrivateKey {
    /// Generate a new key pair for `email` (`Display Name <email>` is also accepted).
    pub fn generate(user_id: &str) -> Result<Self> {
        let mut enc = SubkeyParamsBuilder::default();
        enc.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false);

        let uid = if user_id.contains('<') {
            user_id.to_string()
        } else {
            format!("<{user_id}>")
        };
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(uid)
            // Without these GnuPG signs mail to us with SHA-1.
            .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256].into_iter().collect())
            .preferred_hash_algorithms(
                [HashAlgorithm::Sha256, HashAlgorithm::Sha512]
                    .into_iter()
                    .collect(),
            )
            .subkeys(vec![
                enc.build().map_err(|e| Error::Invalid(e.to_string()))?,
            ]);
        let params = params.build().map_err(|e| Error::Invalid(e.to_string()))?;
        let key = params.generate(rand::thread_rng())?;
        Ok(Self(key))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(SignedPublicKey::from(self.0.clone()))
    }

    /// The public key with `address` as its only user ID. The key's own
    /// user ID is the account's primary address, which mail from an alias
    /// should not carry.
    pub fn public_key_for(&self, address: &str) -> Result<PublicKey> {
        let mut public = SignedPublicKey::from(self.0.clone());
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        flags.set_sign(true);
        let uid = UserId::from_str(Default::default(), format!("<{address}>"))?;
        let details = pgp::composed::KeyDetails::new(
            Some(uid),
            vec![],
            vec![],
            flags,
            Features::from(&[1u8][..]), // SEIPDv1
            [SymmetricKeyAlgorithm::AES256].into_iter().collect(),
            [HashAlgorithm::Sha256, HashAlgorithm::Sha512]
                .into_iter()
                .collect(),
            Default::default(),
            Default::default(),
        );
        public.details = details.sign(
            rand::thread_rng(),
            &self.0.primary_key,
            &public.primary_key,
            &Password::empty(),
        )?;
        Ok(PublicKey(public))
    }

    /// A secret for `purpose` that only the holder of this key can compute,
    /// for naming things on the server without revealing what they are.
    pub fn derive_secret(&self, purpose: &str) -> Result<[u8; 32]> {
        let ikm = zeroize::Zeroizing::new(self.0.primary_key.to_bytes()?);
        let mut out = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, &ikm)
            .expand(purpose.as_bytes(), &mut out)
            .expect("32 bytes is a valid HKDF length");
        Ok(out)
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(self.0.fingerprint().as_bytes())
    }

    /// Binary OpenPGP transferable secret key (unencrypted: seal it with
    /// [`crate::lock::seal`] before it leaves memory).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_bytes()?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (key, _) = SignedSecretKey::from_reader_single(bytes)?;
        key.verify_bindings()?;
        Ok(Self(key))
    }

    /// ASCII-armored export, e.g. for importing into GnuPG.
    pub fn to_armored(&self) -> Result<String> {
        Ok(self.0.to_armored_string(ArmorOptions::default())?)
    }

    /// Seal this key with a key-encryption key. `aad` should be the
    /// lower-cased account address so a sealed key cannot be swapped between
    /// accounts.
    pub fn lock(&self, kek: &[u8; 32], aad: &str) -> Result<Vec<u8>> {
        let mut raw = self.to_bytes()?;
        let sealed = crate::lock::seal(kek, &raw, aad.as_bytes());
        zeroize::Zeroize::zeroize(&mut raw);
        Ok(sealed)
    }

    pub fn unlock(sealed: &[u8], kek: &[u8; 32], aad: &str) -> Result<Self> {
        let mut raw = crate::lock::open(kek, sealed, aad.as_bytes())?;
        let k = Self::from_bytes(&raw);
        zeroize::Zeroize::zeroize(&mut raw);
        k
    }
}

/// Whether the newest binding signature of a subkey is in force: not
/// revoked, not expired.
pub(crate) fn subkey_usable(sk: &SignedPublicSubKey) -> bool {
    if sk
        .signatures
        .iter()
        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
    {
        return false;
    }
    let newest = sk
        .signatures
        .iter()
        .max_by_key(|s| s.created().map(|t| t.as_secs()));
    newest.is_none_or(|s| !expired(sk.key.created_at().as_secs(), s))
}

/// Whether a key made at `created` is past the lifetime `sig` gives it.
fn expired(created: u32, sig: &Signature) -> bool {
    match sig.key_expiration_time().and_then(|d| d.as_secs()) {
        Some(secs) if secs > 0 => {
            u64::from(created) + u64::from(secs) <= u64::from(Timestamp::now().as_secs())
        }
        _ => false,
    }
}

impl PublicKey {
    /// Neither revoked nor expired (as far as the key itself says).
    pub fn is_live(&self) -> bool {
        let d = &self.0.details;
        if !d.revocation_signatures.is_empty() {
            return false;
        }
        let newest = d
            .direct_signatures
            .iter()
            .chain(d.users.iter().flat_map(|u| u.signatures.iter()))
            .filter(|s| {
                matches!(
                    s.typ(),
                    Some(
                        SignatureType::Key
                            | SignatureType::CertGeneric
                            | SignatureType::CertPersona
                            | SignatureType::CertCasual
                            | SignatureType::CertPositive
                    )
                )
            })
            .max_by_key(|s| s.created().map(|t| t.as_secs()));
        newest.is_none_or(|s| !expired(self.0.primary_key.created_at().as_secs(), s))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_bytes()?)
    }

    /// Parse a binary or ASCII-armored public key and verify its self-signatures.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (key, _) = SignedPublicKey::from_reader_single(bytes)?;
        key.verify_bindings()?;
        Ok(Self(key))
    }

    pub fn to_armored(&self) -> Result<String> {
        Ok(self.0.to_armored_string(ArmorOptions::default())?)
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(self.0.fingerprint().as_bytes())
    }

    /// User IDs on the key, e.g. `["Alice <alice@example.com>"]`.
    pub fn user_ids(&self) -> Vec<String> {
        self.0
            .details
            .users
            .iter()
            .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
            .collect()
    }

    /// True if the key carries a user ID for `email` (case-insensitive).
    pub fn has_email(&self, email: &str) -> bool {
        let needle = email.trim().to_lowercase();
        self.user_ids().iter().any(|u| {
            let u = u.to_lowercase();
            u == needle || u.contains(&format!("<{needle}>"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_lock_unlock() {
        let k = PrivateKey::generate("alice@example.com").unwrap();
        let pk = k.public_key();
        assert!(pk.has_email("Alice@Example.com"));
        assert_eq!(pk.fingerprint(), k.fingerprint());

        let kek = [9u8; 32];
        let sealed = k.lock(&kek, "alice@example.com").unwrap();
        let k2 = PrivateKey::unlock(&sealed, &kek, "alice@example.com").unwrap();
        assert_eq!(k2.fingerprint(), k.fingerprint());
        assert!(PrivateKey::unlock(&sealed, &[1u8; 32], "alice@example.com").is_err());

        let pk2 = PublicKey::from_bytes(pk.to_armored().unwrap().as_bytes()).unwrap();
        assert_eq!(pk2.fingerprint(), pk.fingerprint());
    }

    #[test]
    fn alias_user_id() {
        let k = PrivateKey::generate("Alice <alice@example.com>").unwrap();
        let a = k.public_key_for("shop@example.com").unwrap();
        assert_eq!(a.user_ids(), ["<shop@example.com>"]);
        assert_eq!(a.fingerprint(), k.fingerprint());
        // It parses (self-signatures are checked) and can be used.
        let a = PublicKey::from_bytes(&a.to_bytes().unwrap()).unwrap();
        assert!(a.is_live() && crate::message::can_encrypt_to(&a));
        let ct = crate::message::encrypt(&[&a], b"hi").unwrap();
        assert_eq!(crate::message::decrypt(&k, &ct).unwrap(), b"hi");
    }
}
