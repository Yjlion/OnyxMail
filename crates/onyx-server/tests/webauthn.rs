//! Passkeys as a second factor, against a software authenticator: register,
//! sign in, replay and clone detection, wrong origin, removal, admin reset.

mod common;

use base64::Engine;
use onyx_client::{Client, SecondFactor};
use onyx_proto::*;
use p256::ecdsa::signature::Signer;
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://mail.onyx.test";

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        b64url(challenge)
    )
    .into_bytes()
}

/// CBOR byte string header.
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = match b.len() {
        n if n < 24 => vec![0x40 | n as u8],
        n if n < 256 => vec![0x58, n as u8],
        n => vec![0x59, (n >> 8) as u8, n as u8],
    };
    v.extend_from_slice(b);
    v
}

enum Key {
    P256(p256::ecdsa::SigningKey),
    Ed(ed25519_dalek::SigningKey),
}

/// A software authenticator holding one credential.
struct Authenticator {
    cred_id: Vec<u8>,
    key: Key,
    counter: u32,
}

impl Authenticator {
    fn p256(counter: u32) -> Self {
        Self {
            cred_id: rand::random::<[u8; 16]>().to_vec(),
            key: Key::P256(p256::ecdsa::SigningKey::random(&mut rand::thread_rng())),
            counter,
        }
    }

    fn ed25519() -> Self {
        Self {
            cred_id: rand::random::<[u8; 16]>().to_vec(),
            key: Key::Ed(ed25519_dalek::SigningKey::from_bytes(&rand::random())),
            counter: 0,
        }
    }

    fn cose(&self) -> Vec<u8> {
        match &self.key {
            Key::P256(k) => {
                let p = k.verifying_key().to_encoded_point(false);
                let mut v = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
                v.extend(cbor_bytes(p.x().unwrap()));
                v.push(0x22);
                v.extend(cbor_bytes(p.y().unwrap()));
                v
            }
            Key::Ed(k) => {
                let mut v = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21];
                v.extend(cbor_bytes(k.verifying_key().as_bytes()));
                v
            }
        }
    }

    fn auth_data(&self, rp_id: &str, flags: u8, attested: bool) -> Vec<u8> {
        let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.cred_id);
            ad.extend(self.cose());
        }
        ad
    }

    fn create(&self, opts: &PasskeyCreation, origin: &str, name: &str) -> PasskeyRegistration {
        let ad = self.auth_data(&opts.rp_id, 0x41, true);
        // {"fmt": "none", "attStmt": {}, "authData": ad}
        let mut att = vec![0xa3, 0x63];
        att.extend_from_slice(b"fmt");
        att.push(0x64);
        att.extend_from_slice(b"none");
        att.push(0x67);
        att.extend_from_slice(b"attStmt");
        att.push(0xa0);
        att.push(0x68);
        att.extend_from_slice(b"authData");
        att.extend(cbor_bytes(&ad));
        PasskeyRegistration {
            name: name.into(),
            client_data_json: B64(client_data("webauthn.create", &opts.challenge.0, origin)),
            attestation_object: B64(att),
        }
    }

    fn get(&mut self, req: &PasskeyRequest, origin: &str) -> PasskeyAssertion {
        assert!(req.allow.iter().any(|c| c.0 == self.cred_id));
        if self.counter > 0 {
            self.counter += 1;
        }
        let ad = self.auth_data(&req.rp_id, 0x01, false);
        let cdj = client_data("webauthn.get", &req.challenge.0, origin);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        let signature = match &self.key {
            Key::P256(k) => {
                let s: p256::ecdsa::Signature = k.sign(&msg);
                s.to_der().as_bytes().to_vec()
            }
            Key::Ed(k) => k.sign(&msg).to_bytes().to_vec(),
        };
        PasskeyAssertion {
            credential_id: B64(self.cred_id.clone()),
            client_data_json: B64(cdj),
            authenticator_data: B64(ad),
            signature: B64(signature),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_second_factor() {
    let h = common::start(&[], "").await;
    let admin = h.user("root@onyx.test", true).await;
    let mut s = h.user("pia@onyx.test", false).await;
    let pw = "pia@onyx.test's long passphrase";

    // Register a P-256 passkey (counter-keeping authenticator).
    let mut a = Authenticator::p256(5);
    let opts = s.passkey_register_start().await.unwrap();
    assert_eq!(opts.rp_id, "mail.onyx.test");
    assert!(opts.algs.contains(&-7) && opts.exclude.is_empty());
    // A wrong origin, or another user's challenge, is refused.
    assert!(
        s.passkey_register_finish(&a.create(&opts, "https://evil.test", "x"))
            .await
            .is_err()
    );
    let other = admin.passkey_register_start().await.unwrap();
    assert!(
        s.passkey_register_finish(&a.create(&other, ORIGIN, "x"))
            .await
            .is_err()
    );
    let reg = s
        .passkey_register_finish(&a.create(&opts, ORIGIN, "Laptop"))
        .await
        .unwrap();
    assert_eq!(reg.passkey.name, "Laptop");
    let codes = reg.recovery_codes.expect("first second factor gets codes");
    assert_eq!(codes.len(), 10);
    assert_eq!(s.account.passkeys, 1);
    assert!(!s.account.totp_enabled);
    // The same challenge cannot register twice.
    assert!(
        s.passkey_register_finish(&a.create(&opts, ORIGIN, "Again"))
            .await
            .is_err()
    );

    // The password alone is no longer enough.
    let err = Client::new(&h.base)
        .login("pia@onyx.test", pw, "t")
        .await
        .err()
        .unwrap();
    assert!(err.needs_totp(), "{err:?}");
    let pending = Client::new(&h.base)
        .prepare_login("pia@onyx.test", pw)
        .await
        .unwrap();
    let o = pending.second_factor_options().await.unwrap();
    assert!(!o.totp);
    let req = o.passkey.expect("passkey challenge");
    assert_eq!(req.allow.len(), 1);

    // Sign in with the passkey; the assertion cannot be replayed.
    let assertion = a.get(&req, ORIGIN);
    let ok = pending
        .finish("t", Some(SecondFactor::Passkey(&assertion)))
        .await
        .unwrap();
    assert!(ok.mailboxes().await.is_ok());
    let err = pending
        .finish("t", Some(SecondFactor::Passkey(&assertion)))
        .await
        .err()
        .unwrap();
    assert!(err.bad_totp(), "{err:?}");
    let list = s.passkeys().await.unwrap();
    assert!(list[0].last_used.is_some());

    // A wrong origin fails, and so does a counter that does not move
    // (a cloned authenticator).
    let req = pending
        .second_factor_options()
        .await
        .unwrap()
        .passkey
        .unwrap();
    let bad = a.get(&req, "https://mail.onyx.test.evil.test");
    assert!(
        pending
            .finish("t", Some(SecondFactor::Passkey(&bad)))
            .await
            .is_err()
    );
    let mut clone = Authenticator {
        cred_id: a.cred_id.clone(),
        key: match &a.key {
            Key::P256(k) => Key::P256(k.clone()),
            Key::Ed(_) => unreachable!(),
        },
        // The server saw 6 (the wrong-origin try was not stored); the
        // clone's next assertion repeats 6.
        counter: 5,
    };
    let cloned = clone.get(&req, ORIGIN);
    assert!(
        pending
            .finish("t", Some(SecondFactor::Passkey(&cloned)))
            .await
            .err()
            .unwrap()
            .bad_totp()
    );
    // An assertion from a passkey of another account does not count.
    let mut stranger = Authenticator::p256(0);
    stranger.cred_id = a.cred_id.clone();
    let forged = stranger.get(&req, ORIGIN);
    assert!(
        pending
            .finish("t", Some(SecondFactor::Passkey(&forged)))
            .await
            .is_err()
    );
    // Recovery codes work too.
    pending
        .finish("t", Some(SecondFactor::RecoveryCode(&codes[0])))
        .await
        .unwrap();

    // A second passkey (Ed25519, no counter), renamed; no new codes.
    let mut b = Authenticator::ed25519();
    let opts = s.passkey_register_start().await.unwrap();
    assert_eq!(opts.exclude.len(), 1);
    let reg = s
        .passkey_register_finish(&b.create(&opts, ORIGIN, "Phone"))
        .await
        .unwrap();
    assert!(reg.recovery_codes.is_none());
    let list = s.rename_passkey(reg.passkey.id, "My phone").await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].name, "My phone");
    for _ in 0..2 {
        let req = pending
            .second_factor_options()
            .await
            .unwrap()
            .passkey
            .unwrap();
        let asr = b.get(&req, ORIGIN);
        pending
            .finish("t", Some(SecondFactor::Passkey(&asr)))
            .await
            .unwrap();
    }

    // Removing needs a second factor; a passkey will do.
    let laptop = list[0].id;
    assert!(s.remove_passkey(laptop, "").await.is_err());
    assert!(s.remove_passkey(laptop, "12345678").await.is_err());
    let req = s.passkey_challenge().await.unwrap();
    let left = s.remove_passkey(laptop, b.get(&req, ORIGIN)).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(s.account.passkeys, 1);
    // ... and so does a recovery code. With no second factor left, the
    // recovery codes go and the password is enough again.
    let left = s
        .remove_passkey(reg.passkey.id, codes[1].as_str())
        .await
        .unwrap();
    assert!(left.is_empty());
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes")
        .fetch_one(&h.st.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
    Client::new(&h.base)
        .login("pia@onyx.test", pw, "t")
        .await
        .unwrap();

    // The admin's reset-2fa removes passkeys too.
    let opts = s.passkey_register_start().await.unwrap();
    s.passkey_register_finish(&a.create(&opts, ORIGIN, "Laptop"))
        .await
        .unwrap();
    let users = admin.admin_users().await.unwrap();
    let pia = users.iter().find(|u| u.address == "pia@onyx.test").unwrap();
    assert_eq!(pia.passkeys, 1);
    admin.admin_user_action(pia.id, "reset-2fa").await.unwrap();
    assert!(s.passkeys().await.unwrap().is_empty());
    Client::new(&h.base)
        .login("pia@onyx.test", pw, "t")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_with_totp() {
    let h = common::start(&[], "[webauthn]\nrp_id = \"localhost\"\n").await;
    let mut s = h.user("tom@onyx.test", false).await;
    let pw = "tom@onyx.test's long passphrase";
    // Development: rp_id localhost accepts http://localhost:<port>.
    let mut a = Authenticator::p256(0);
    let opts = s.passkey_register_start().await.unwrap();
    assert_eq!(opts.rp_id, "localhost");
    assert!(
        s.passkey_register_finish(&a.create(&opts, ORIGIN, "x"))
            .await
            .is_err()
    );
    let codes = s
        .passkey_register_finish(&a.create(&opts, "http://localhost:18080", "Key"))
        .await
        .unwrap()
        .recovery_codes
        .unwrap();

    // Turning TOTP on keeps the existing recovery codes; turning it off
    // again keeps the passkey and the codes.
    let setup = s.totp_setup().await.unwrap();
    let secret = onyx_server::totp::base32_decode(&setup.secret).unwrap();
    let step = onyx_server::totp::step_of(onyx_server::util::now());
    let code = format!("{:06}", onyx_server::totp::hotp(&secret, step as u64));
    let fresh = s.totp_enable(&code).await.unwrap();
    assert!(fresh.is_empty());
    let pending = Client::new(&h.base)
        .prepare_login("tom@onyx.test", pw)
        .await
        .unwrap();
    let o = pending.second_factor_options().await.unwrap();
    assert!(o.totp && o.passkey.is_some());
    let req = s.passkey_challenge().await.unwrap();
    s.totp_disable(a.get(&req, "http://localhost:18080"))
        .await
        .unwrap();
    assert!(!s.account.totp_enabled);
    assert_eq!(s.account.passkeys, 1);
    pending
        .finish("t", Some(SecondFactor::RecoveryCode(&codes[0])))
        .await
        .unwrap();
    // Regenerating recovery codes with a passkey.
    let req = s.passkey_challenge().await.unwrap();
    let new = s
        .regenerate_recovery_codes(a.get(&req, "http://localhost"))
        .await
        .unwrap();
    assert_eq!(new.len(), 10);
}
