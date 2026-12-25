//! Keys and cards of encrypted calendars, after Proton Calendar's model.
//!
//! * Every calendar has an OpenPGP key of its own, locked with a random
//!   passphrase (standard OpenPGP secret key encryption).
//! * A **member** of the calendar has the passphrase, encrypted to and
//!   signed by their address key. The signature covers the calendar, the
//!   address and what the member may do, so the server can neither swap the
//!   key for one it knows nor add a member.
//! * **Sealed cards** are signed by the author and encrypted to the
//!   calendar key. The packet with the session key is kept apart from the
//!   data: sharing a card later means adding a key packet, not encrypting
//!   it again. The signature is inside, so that it does not help anybody
//!   guess the content.
//! * **Signed cards** hold what the server may read.

use pgp::types::Password;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::contact::{sign_detached, verify_detached};
use crate::keys::{PrivateKey, PublicKey};
use crate::message::{self, Verdict};
use crate::{Error, Result};

/// An unlocked calendar key.
#[derive(Clone, Debug)]
pub struct CalendarKey {
    key: PrivateKey,
    passphrase: Zeroizing<String>,
}

/// A member's access to a calendar, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub email: String,
    /// Bit field; 1 is the owner. The rest is for shared calendars.
    pub permissions: u32,
    pub passphrase: Vec<u8>,
    pub signature: Vec<u8>,
}

pub const OWNER: u32 = 1;

/// An encrypted card: the packet with the session key, and the data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCard {
    pub key_packet: Vec<u8>,
    pub data: Vec<u8>,
}

fn member_text(calendar: &str, email: &str, permissions: u32, passphrase: &str) -> Vec<u8> {
    format!("onyxmail calendar member\n{calendar}\n{email}\n{permissions}\n{passphrase}")
        .into_bytes()
}

impl CalendarKey {
    /// A new key for the calendar with this id. Returns it unlocked, and
    /// locked for storing.
    pub fn generate(calendar: &str) -> Result<(Self, Vec<u8>)> {
        use base64::Engine;
        let mut random = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(random.as_mut());
        let passphrase =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(random.as_ref()));
        let key = PrivateKey::generate(&format!("{calendar}@calendar.invalid"))?;
        let mut locked = key.0.clone();
        let mut rng = rand::thread_rng();
        let password = Password::from(passphrase.as_str());
        locked.primary_key.set_password(&mut rng, &password)?;
        for k in &mut locked.secret_subkeys {
            k.key.set_password(&mut rng, &password)?;
        }
        let locked = PrivateKey(locked).to_bytes()?;
        Ok((Self { key, passphrase }, locked))
    }

    /// Make `who` a member: only somebody holding the unlocked key can.
    pub fn member(
        &self,
        calendar: &str,
        email: &str,
        permissions: u32,
        to: &PublicKey,
        signer: &PrivateKey,
    ) -> Result<Member> {
        let text = member_text(calendar, email, permissions, &self.passphrase);
        Ok(Member {
            email: email.into(),
            permissions,
            passphrase: message::encrypt(&[to], self.passphrase.as_bytes())?,
            signature: sign_detached(signer, &text)?,
        })
    }

    /// Unlock a calendar key as the member `m`. Fails unless `inviter`
    /// (the member themselves, for their own calendars) signed for it.
    pub fn open(
        calendar: &str,
        locked: &[u8],
        m: &Member,
        me: &PrivateKey,
        inviter: &PublicKey,
    ) -> Result<Self> {
        let refused = || Error::Invalid("the calendar key was not signed by its owner".into());
        let passphrase = Zeroizing::new(
            String::from_utf8(message::decrypt(me, &m.passphrase)?).map_err(|_| refused())?,
        );
        let text = member_text(calendar, &m.email, m.permissions, &passphrase);
        verify_detached(inviter, &text, &m.signature).map_err(|_| refused())?;
        let mut key = PrivateKey::from_bytes(locked)?;
        let password = Password::from(passphrase.as_str());
        // A key that was never locked did not need the passphrase, so the
        // signature says nothing about it.
        if !key.0.primary_key.secret_params().is_encrypted()
            || !key
                .0
                .secret_subkeys
                .iter()
                .all(|k| k.key.secret_params().is_encrypted())
        {
            return Err(refused());
        }
        key.0.primary_key.remove_password(&password)?;
        for k in &mut key.0.secret_subkeys {
            k.key.remove_password(&password)?;
        }
        Ok(Self { key, passphrase })
    }

    /// Sign `text` as `author` and encrypt it to the calendar.
    pub fn seal(&self, author: &PrivateKey, text: &str) -> Result<SealedCard> {
        let msg = message::encrypt_signed(&self.key.public_key(), author, text.as_bytes())?;
        split(msg)
    }

    /// Open a card; fails unless `author` signed it.
    pub fn unseal(&self, author: &PublicKey, card: &SealedCard) -> Result<String> {
        let msg = [card.key_packet.as_slice(), &card.data].concat();
        match message::decrypt_verify(&self.key, &msg, std::slice::from_ref(author))? {
            (text, Verdict::Valid(_)) => {
                String::from_utf8(text).map_err(|_| Error::Invalid("not UTF-8".into()))
            }
            _ => Err(Error::Invalid(
                "the card was not signed by its author".into(),
            )),
        }
    }
}

/// Cut a message after its first packets, those with the session key.
fn split(msg: Vec<u8>) -> Result<SealedCard> {
    let bad = || Error::Invalid("unexpected packet".into());
    let mut at = 0;
    // 0xC1: a public-key encrypted session key packet, new format.
    while msg.get(at) == Some(&0xC1) {
        let b = |i: usize| msg.get(at + i).map(|b| *b as usize).ok_or_else(bad);
        at += match b(1)? {
            n @ 0..=191 => 2 + n,
            n @ 192..=223 => 3 + ((n - 192) << 8) + b(2)? + 192,
            _ => return Err(bad()),
        };
    }
    if at == 0 || at >= msg.len() {
        return Err(bad());
    }
    let mut key_packet = msg;
    let data = key_packet.split_off(at);
    Ok(SealedCard { key_packet, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_owner_can_make_members() {
        let ann = PrivateKey::generate("ann@x.test").unwrap();
        let eve = PrivateKey::generate("eve@x.test").unwrap();
        let (key, locked) = CalendarKey::generate("c1").unwrap();
        let m = key
            .member("c1", "ann@x.test", OWNER, &ann.public_key(), &ann)
            .unwrap();
        let open = |id: &str, locked: &[u8], m: &Member| {
            CalendarKey::open(id, locked, m, &ann, &ann.public_key())
        };
        let again = open("c1", &locked, &m).unwrap();
        let card = again.seal(&ann, "secret text").unwrap();
        assert_eq!(key.unseal(&ann.public_key(), &card).unwrap(), "secret text");

        // The key is locked as stored.
        assert!(
            PrivateKey::from_bytes(&locked)
                .is_ok_and(|k| { k.0.primary_key.secret_params().is_encrypted() })
        );

        // The server swaps the key and passphrase for its own.
        let (theirs, their_locked) = CalendarKey::generate("c1").unwrap();
        let forged = theirs
            .member("c1", "ann@x.test", OWNER, &ann.public_key(), &eve)
            .unwrap();
        assert!(open("c1", &their_locked, &forged).is_err());
        assert!(open("c1", &their_locked, &m).is_err());
        // An unlocked key of its own, with the genuine member row.
        assert!(open("c1", &theirs.key.to_bytes().unwrap(), &m).is_err());
        // Other calendar, other permissions, other address.
        assert!(open("c2", &locked, &m).is_err());
        let mut x = m.clone();
        x.permissions = 2;
        assert!(open("c1", &locked, &x).is_err());
        let mut x = m.clone();
        x.email = "eve@x.test".into();
        assert!(open("c1", &locked, &x).is_err());
        // Without the passphrase the key is of no use.
        assert!(CalendarKey::open("c1", &locked, &m, &eve, &ann.public_key()).is_err());
    }

    #[test]
    fn cards() {
        let ann = PrivateKey::generate("ann@x.test").unwrap();
        let eve = PrivateKey::generate("eve@x.test").unwrap();
        let (key, _) = CalendarKey::generate("c1").unwrap();
        let (other, _) = CalendarKey::generate("c2").unwrap();
        for text in ["", "short", &"long ".repeat(50_000)] {
            let c = key.seal(&ann, text).unwrap();
            assert!(c.key_packet.len() < 300);
            assert_eq!(key.unseal(&ann.public_key(), &c).unwrap(), text);
            // Written by somebody else who has the public key.
            let forged = key.seal(&eve, text).unwrap();
            assert!(key.unseal(&ann.public_key(), &forged).is_err());
            assert!(other.unseal(&ann.public_key(), &c).is_err());
            let mut broken = c.clone();
            let n = broken.data.len() / 2;
            broken.data[n] ^= 1;
            assert!(key.unseal(&ann.public_key(), &broken).is_err());
            // The key packet of another card does not fit.
            let mixed = SealedCard {
                key_packet: key.seal(&ann, text).unwrap().key_packet,
                data: c.data,
            };
            assert!(key.unseal(&ann.public_key(), &mixed).is_err());
        }
    }
}
