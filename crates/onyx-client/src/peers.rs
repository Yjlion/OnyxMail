//! Keys of correspondents outside this server: which one to use, and
//! learning them from mail (Autocrypt headers and attached keys).
//!
//! Learned keys are kept on the server encrypted to the account, under a
//! keyed hash of the address, so the server does not learn whose they are.

use hmac::{Hmac, Mac};
use onyx_crypto::pgpmail::{self, Opened};
use onyx_crypto::{PublicKey, message, mime};
use onyx_proto::{B64, PeerKeyItem, StoredContact};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{Error, Result, Session, url_escape};

/// An Autocrypt key is no longer used when newer mail came without one for
/// this long (the 35 days of the Autocrypt specification).
const STALE: i64 = 35 * 86400;
/// Do not store "seen again" more often than this.
const TOUCH: i64 = 7 * 86400;

/// How we came to know a recipient's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// Saved on a contact.
    Contact,
    /// The Web Key Directory of the recipient's domain.
    Directory,
    /// Proton's key server.
    Proton,
    /// From mail the recipient sent.
    Learned,
}

/// A key learned from mail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerKey {
    pub addr: String,
    /// Binary public key.
    pub key: B64,
    /// Date of the newest message the key came with.
    pub key_date: i64,
    /// Date of the newest message from this address.
    pub last_seen: i64,
    /// From an `Autocrypt:` header rather than an attachment.
    pub autocrypt: bool,
    /// The sender asked for encrypted answers.
    #[serde(default)]
    pub mutual: bool,
    /// Fingerprint of the key this one replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
}

impl PeerKey {
    pub fn public_key(&self) -> Option<PublicKey> {
        PublicKey::from_bytes(&self.key.0).ok()
    }

    /// The key, if mail should be encrypted to it now.
    pub fn usable(&self) -> Option<PublicKey> {
        if self.autocrypt && self.last_seen - self.key_date > STALE {
            return None;
        }
        self.public_key().filter(message::can_encrypt_to)
    }
}

/// What changed when a message was looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Learned {
    New,
    /// The sender uses another key than before; the old fingerprint.
    Changed(String),
}

/// What a message says about its sender's key, as of `date`.
struct Seen {
    key: Option<PublicKey>,
    autocrypt: bool,
    mutual: bool,
    date: i64,
}

/// Merge what a message says into what is known. `None`: nothing to store.
fn merge(addr: &str, old: Option<&PeerKey>, seen: &Seen) -> Option<(PeerKey, Option<Learned>)> {
    let Some(key) = &seen.key else {
        let old = old?;
        return (seen.date - old.last_seen > TOUCH).then(|| {
            let mut k = old.clone();
            k.last_seen = seen.date;
            (k, None)
        });
    };
    let new = PeerKey {
        addr: addr.to_string(),
        key: B64(key.to_bytes().ok()?),
        key_date: seen.date,
        last_seen: seen.date.max(old.map_or(0, |o| o.last_seen)),
        autocrypt: seen.autocrypt,
        mutual: seen.mutual,
        previous: None,
    };
    let Some(old) = old else {
        return Some((new, Some(Learned::New)));
    };
    // An old message never replaces what a newer one said.
    if seen.date <= old.key_date {
        return None;
    }
    let old_fp = old.public_key().map(|k| k.fingerprint());
    if old_fp.as_deref() != Some(&key.fingerprint()) {
        let old_fp = old_fp.unwrap_or_default();
        let new = PeerKey {
            previous: Some(old_fp.clone()),
            ..new
        };
        return Some((new, Some(Learned::Changed(old_fp))));
    }
    // (The key itself may differ in a renewed self-signature.)
    let same = old.usable().is_some() && old.mutual == new.mutual && old.autocrypt == new.autocrypt;
    if same && seen.date - old.key_date < TOUCH {
        return None;
    }
    let previous = old.previous.clone();
    Some((PeerKey { previous, ..new }, None))
}

impl Session {
    fn peer_tag(&self, addr: &str) -> Result<String> {
        self.private_tag("onyx-peer-key-tag", &addr.trim().to_lowercase())
    }

    /// A name for `text` that only this account can work out, in
    /// hexadecimal.
    pub(crate) fn private_tag(&self, purpose: &str, text: &str) -> Result<String> {
        let secret = self.private_key().derive_secret(purpose)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("any key length works");
        mac.update(text.as_bytes());
        Ok(mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }

    fn open_peer_key(&self, i: &PeerKeyItem) -> Option<PeerKey> {
        let json = message::open_own(self.private_key(), &i.data.0).ok()?;
        serde_json::from_slice(&json).ok()
    }

    /// The key learned from mail by `addr`, if any.
    pub async fn peer_key(&self, addr: &str) -> Result<Option<PeerKey>> {
        let path = format!("/peer-keys/{}", self.peer_tag(addr)?);
        match self.client.get::<PeerKeyItem>(&path).await {
            Ok(i) => Ok(self
                .open_peer_key(&i)
                .filter(|k| k.addr.eq_ignore_ascii_case(addr.trim()))),
            // Also what a server without this feature answers.
            Err(Error::Api {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// All learned keys, by address.
    pub async fn peer_keys(&self) -> Result<Vec<PeerKey>> {
        let l: Vec<PeerKeyItem> = self.client.get("/peer-keys").await?;
        let mut v: Vec<PeerKey> = l.iter().filter_map(|i| self.open_peer_key(i)).collect();
        v.sort_by(|a, b| a.addr.cmp(&b.addr));
        Ok(v)
    }

    async fn save_peer_key(&self, k: &PeerKey) -> Result<()> {
        let json = serde_json::to_vec(k).map_err(|e| Error::Other(e.to_string()))?;
        let data = B64(message::seal_own(self.private_key(), &json)?);
        let path = format!("/peer-keys/{}", self.peer_tag(&k.addr)?);
        self.client
            .send_empty(reqwest::Method::PUT, &path, &data)
            .await
    }

    /// Forget the key learned from `addr`.
    pub async fn forget_peer_key(&self, addr: &str) -> Result<()> {
        self.delete_path(&format!("/peer-keys/{}", self.peer_tag(addr)?))
            .await
    }

    /// The key saved on a contact for `addr`. Only contacts carrying our
    /// own signature count, so the server cannot plant a key.
    pub async fn contact_key(&self, addr: &str) -> Result<Option<PublicKey>> {
        let stored: Vec<StoredContact> = self
            .client
            .get(&format!("/contacts?email={}", url_escape(addr)))
            .await?;
        Ok(stored
            .iter()
            .filter_map(|c| self.open_contact(c).ok())
            .filter(|c| {
                c.verified
                    && c.contact
                        .emails
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(addr.trim()))
            })
            .find_map(|c| PublicKey::from_bytes(c.contact.pgp_key.trim().as_bytes()).ok()))
    }

    /// Keys to check a message from `addr` with: the one saved on the
    /// contact, or else the one learned from earlier mail. Asks nobody but
    /// our own server, so the sender does not find out that and when their
    /// mail is read.
    pub async fn sender_keys(&self, addr: &str) -> Vec<PublicKey> {
        if let Ok(Some(k)) = self.contact_key(addr).await {
            return vec![k];
        }
        match self.peer_key(addr).await {
            Ok(Some(p)) => p.public_key().into_iter().collect(),
            _ => Vec::new(),
        }
    }

    /// Decrypt and check a received message as other programs send it. The
    /// keys to check signatures with are only looked up if there is one.
    pub async fn open_mail(&self, raw: &[u8]) -> Opened {
        let o = pgpmail::open(raw, Some(self.private_key()), &[]);
        if o.verdict != message::Verdict::UnknownKey {
            return o;
        }
        let from = mime::from_addresses(raw);
        let [from] = from.as_slice() else {
            return o;
        };
        let keys = self.sender_keys(from).await;
        if keys.is_empty() {
            return o;
        }
        pgpmail::open(raw, Some(self.private_key()), &keys)
    }

    /// Learn the sender's key from a message, for encrypting answers.
    /// Call this only for mail from outside that passed the server's sender
    /// check and is not spam; anything else could plant a wrong key.
    pub async fn learn_key(
        &self,
        raw: &[u8],
        opened: &Opened,
        received_at: i64,
    ) -> Result<Option<Learned>> {
        let from = mime::from_addresses(raw);
        let [from] = from.as_slice() else {
            return Ok(None);
        };
        let domain = |a: &str| a.rsplit_once('@').map(|(_, d)| d.to_lowercase());
        let own = |a: &String| domain(a) == domain(from);
        if domain(from).is_none() || self.account.addresses.iter().any(own) {
            return Ok(None);
        }
        let ac = pgpmail::autocrypt(raw);
        let seen = Seen {
            autocrypt: ac.is_some(),
            mutual: ac.as_ref().is_some_and(|a| a.mutual),
            key: ac
                .map(|a| a.key)
                .or_else(|| pgpmail::attached_key(raw, opened)),
            // A date in the future must not lock out later messages.
            date: mime::summarize(raw, received_at).date.min(received_at),
        };
        let old = self.peer_key(from).await?;
        let Some((key, what)) = merge(from, old.as_ref(), &seen) else {
            return Ok(None);
        };
        self.save_peer_key(&key).await?;
        Ok(what)
    }

    /// The key to encrypt to for a recipient outside this server, given
    /// what the server's lookup found.
    pub(crate) async fn external_key(
        &self,
        addr: &str,
        found: Option<(PublicKey, KeySource)>,
    ) -> Result<Option<(PublicKey, KeySource)>> {
        let good = |k: &PublicKey| message::can_encrypt_to(k);
        if let Some(k) = self.contact_key(addr).await?.filter(good) {
            return Ok(Some((k, KeySource::Contact)));
        }
        if let Some(f) = found.filter(|(k, _)| good(k)) {
            return Ok(Some(f));
        }
        let learned = self.peer_key(addr).await?.and_then(|p| p.usable());
        Ok(learned.map(|k| (k, KeySource::Learned)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onyx_crypto::PrivateKey;

    const DAY: i64 = 86400;

    fn seen(key: Option<&PrivateKey>, date: i64) -> Seen {
        Seen {
            key: key.map(|k| k.public_key()),
            autocrypt: key.is_some(),
            mutual: true,
            date,
        }
    }

    #[test]
    fn newest_message_decides() {
        let a = PrivateKey::generate("bob@ext.test").unwrap();
        let b = PrivateKey::generate("bob@ext.test").unwrap();
        let me = "bob@ext.test";
        assert!(merge(me, None, &seen(None, DAY)).is_none());
        let (k, what) = merge(me, None, &seen(Some(&a), 100 * DAY)).unwrap();
        assert_eq!(what, Some(Learned::New));
        assert!(k.usable().is_some());
        // The same key again soon after: nothing to store.
        assert!(merge(me, Some(&k), &seen(Some(&a), 101 * DAY)).is_none());
        // An older message with another key changes nothing.
        assert!(merge(me, Some(&k), &seen(Some(&b), 99 * DAY)).is_none());
        let (n, what) = merge(me, Some(&k), &seen(Some(&b), 101 * DAY)).unwrap();
        assert_eq!(what, Some(Learned::Changed(a.fingerprint())));
        assert_eq!(n.public_key().unwrap().fingerprint(), b.fingerprint());
        assert_eq!(n.previous, Some(a.fingerprint()));
    }

    #[test]
    fn stale_keys_are_not_used() {
        let a = PrivateKey::generate("bob@ext.test").unwrap();
        let me = "bob@ext.test";
        let (k, _) = merge(me, None, &seen(Some(&a), 100 * DAY)).unwrap();
        assert!(merge(me, Some(&k), &seen(None, 103 * DAY)).is_none());
        let (k, _) = merge(me, Some(&k), &seen(None, 120 * DAY)).unwrap();
        assert!(k.usable().is_some());
        let (k, _) = merge(me, Some(&k), &seen(None, 140 * DAY)).unwrap();
        assert!(k.usable().is_none());
        // Mail with the key makes it usable again.
        let (k, _) = merge(me, Some(&k), &seen(Some(&a), 141 * DAY)).unwrap();
        assert!(k.usable().is_some());
    }
}
