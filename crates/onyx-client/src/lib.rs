//! OnyxMail client library.
//!
//! [`Client`] speaks the HTTP API; [`Session`] is a logged-in client holding
//! the user's **unlocked private key** and does all encryption/decryption
//! locally. Nothing in here ever sends plaintext mail to the server except
//! messages addressed to external (non-OnyxMail) recipients, which must be
//! relayed over SMTP.

pub use onyx_crypto::contact::Contact;
use onyx_crypto::message::{self, Summary};
use onyx_crypto::{KdfParams, PrivateKey, PublicKey, kdf, mime, pgpmail};
use onyx_proto::*;
use serde::{Deserialize, Serialize};

pub mod archive;
pub mod calendar;
pub mod html;
pub mod peers;
pub mod pgpmime;
pub mod push;
pub mod rules;

pub use peers::{KeySource, Learned, PeerKey};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("crypto error: {0}")]
    Crypto(#[from] onyx_crypto::Error),
    #[error("the server offered weak key-derivation parameters; refusing to log in")]
    WeakKdf,
    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Error::Api { status: 401, .. })
    }

    /// Login needs a code from the authenticator app.
    pub fn needs_totp(&self) -> bool {
        matches!(self, Error::Api { code, .. } if code == onyx_proto::error::TOTP_REQUIRED)
    }

    /// The second factor was wrong (or already used).
    pub fn bad_totp(&self) -> bool {
        matches!(self, Error::Api { code, .. } if code == onyx_proto::error::TOTP_INVALID)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn kdf_params(k: &Kdf) -> KdfParams {
    KdfParams {
        m_cost: k.m_cost,
        t_cost: k.t_cost,
        p_cost: k.p_cost,
    }
}

fn proto_kdf(k: &KdfParams) -> Kdf {
    Kdf {
        m_cost: k.m_cost,
        t_cost: k.t_cost,
        p_cost: k.p_cost,
    }
}

/// Unauthenticated / authenticated HTTP API client.
#[derive(Clone)]
pub struct Client {
    base: String,
    http: reqwest::Client,
    token: Option<String>,
    /// Accept weak KDF parameters (tests only).
    pub allow_weak_kdf: bool,
}

impl Client {
    /// `base` is the server origin, e.g. `https://mail.example.com`.
    pub fn new(base: &str) -> Self {
        let base = base.trim_end_matches('/').to_string();
        #[cfg(not(target_arch = "wasm32"))]
        let http = reqwest::Client::builder()
            .user_agent(concat!("onyx-client/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("http client");
        #[cfg(target_arch = "wasm32")]
        let http = reqwest::Client::new();
        Self {
            base,
            http,
            token: None,
            allow_weak_kdf: false,
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}{}", self.base, API_PREFIX, path)
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.http.request(method, self.url(path));
        if let Some(t) = &self.token {
            r = r.bearer_auth(t);
        }
        r
    }

    async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        match serde_json::from_str::<ApiError>(&text) {
            Ok(e) => Err(Error::Api {
                status,
                code: e.error,
                message: e.message,
            }),
            Err(_) => Err(Error::Api {
                status,
                code: "http".into(),
                message: format!(
                    "HTTP {status}: {}",
                    text.chars().take(200).collect::<String>()
                ),
            }),
        }
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T> {
        Ok(
            Self::check(self.req(reqwest::Method::GET, path).send().await?)
                .await?
                .json()
                .await?,
        )
    }

    async fn send_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        Ok(Self::check(self.req(method, path).json(body).send().await?)
            .await?
            .json()
            .await?)
    }

    /// Send a request whose answer has no content.
    async fn send_empty<B: Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
    ) -> Result<()> {
        Self::check(self.req(method, path).json(body).send().await?).await?;
        Ok(())
    }

    async fn post<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(reqwest::Method::POST, path, body).await
    }

    pub async fn info(&self) -> Result<ServerInfo> {
        self.get("/info").await
    }

    /// A password-protected message, for the recipient's page (no sign-in).
    pub async fn secure_open(&self, token: &str) -> Result<ExternalOpen> {
        self.get(&format!("/secure/{token}")).await
    }

    pub async fn invite_info(&self, token: &str) -> Result<InviteInfo> {
        self.get(&format!("/auth/invite/{token}")).await
    }

    /// Complete signup: generates the key pair locally, seals it with a key
    /// derived from `password`, and registers the account.
    pub async fn signup(
        mut self,
        invite_token: &str,
        password: &str,
        display_name: Option<&str>,
    ) -> Result<Session> {
        let invite = self.invite_info(invite_token).await?;
        let params = kdf_params(&invite.kdf);
        if !params.is_strong() && !self.allow_weak_kdf {
            return Err(Error::WeakKdf);
        }
        let username = invite.username.clone();
        let salt = kdf::new_salt();
        let keys = kdf::derive(password, &username, &salt, params)?;
        let uid = match display_name {
            Some(n) if !n.trim().is_empty() => {
                format!("{} <{username}>", n.trim().replace(['<', '>'], ""))
            }
            _ => username.clone(),
        };
        let private = PrivateKey::generate(&uid)?;
        let locked = private.lock(&keys.kek, &username)?;
        let req = SignupRequest {
            invite_token: invite_token.to_string(),
            username: username.clone(),
            display_name: display_name.map(str::to_string),
            salt: B64(salt.to_vec()),
            kdf: proto_kdf(&params),
            auth_key: B64(keys.auth_key.to_vec()),
            public_key: B64(private.public_key().to_bytes()?),
            locked_private_key: B64(locked),
        };
        let resp: LoginResponse = self.post("/auth/signup", &req).await?;
        self.token = Some(resp.token.clone());
        Ok(Session {
            client: self,
            account: resp.account,
            key: private,
        })
    }

    /// Log in with username + password. The password never leaves this process.
    ///
    /// For accounts with two-factor authentication this fails with an error
    /// for which [`Error::needs_totp`] is true; use [`Client::prepare_login`]
    /// and [`PendingLogin::finish`] to supply the code without running the
    /// (slow) key derivation again.
    pub async fn login(self, username: &str, password: &str, client_name: &str) -> Result<Session> {
        self.prepare_login(username, password)
            .await?
            .finish(client_name, None)
            .await
    }

    /// First half of a login: fetch the KDF parameters and derive the keys.
    pub async fn prepare_login(self, username: &str, password: &str) -> Result<PendingLogin> {
        let username = username.trim().to_lowercase();
        let pre: PreloginResponse = self
            .post(
                "/auth/prelogin",
                &PreloginRequest {
                    username: username.clone(),
                },
            )
            .await?;
        let params = kdf_params(&pre.kdf);
        if !params.is_strong() && !self.allow_weak_kdf {
            return Err(Error::WeakKdf);
        }
        let keys = kdf::derive(password, &username, &pre.salt.0, params)?;
        Ok(PendingLogin {
            client: self,
            username,
            auth_key: keys.auth_key.to_vec(),
            kek: keys.kek,
        })
    }
}

/// Second factor for [`PendingLogin::finish`].
#[derive(Debug, Clone, Copy)]
pub enum SecondFactor<'a> {
    Totp(&'a str),
    RecoveryCode(&'a str),
    /// An answer to the challenge from [`PendingLogin::second_factor_options`].
    Passkey(&'a PasskeyAssertion),
}

/// Keys derived from the password, waiting for the server to accept them
/// (possibly after a second factor). Holds secrets: drop it when done.
#[derive(Clone)]
pub struct PendingLogin {
    client: Client,
    username: String,
    auth_key: Vec<u8>,
    kek: [u8; 32],
}

impl PendingLogin {
    pub fn username(&self) -> &str {
        &self.username
    }

    fn request(&self, client_name: &str) -> LoginRequest {
        LoginRequest {
            username: self.username.clone(),
            auth_key: B64(self.auth_key.clone()),
            client: Some(client_name.to_string()),
            totp: None,
            recovery_code: None,
            passkey: None,
        }
    }

    /// The second factors the account accepts (after [`Error::needs_totp`]),
    /// with a fresh passkey challenge if it has passkeys.
    pub async fn second_factor_options(&self) -> Result<SecondFactorOptions> {
        self.client
            .post("/auth/second-factor", &self.request("second-factor"))
            .await
    }

    pub async fn finish(
        &self,
        client_name: &str,
        second: Option<SecondFactor<'_>>,
    ) -> Result<Session> {
        let mut client = self.client.clone();
        let mut req = self.request(client_name);
        match second {
            Some(SecondFactor::Totp(c)) => req.totp = Some(c.trim().to_string()),
            Some(SecondFactor::RecoveryCode(c)) => req.recovery_code = Some(c.trim().to_string()),
            Some(SecondFactor::Passkey(a)) => req.passkey = Some(a.clone()),
            None => {}
        }
        let resp: LoginResponse = client.post("/auth/login", &req).await?;
        let key = PrivateKey::unlock(&resp.locked_private_key.0, &self.kek, &self.username)?;
        // Make sure the server handed us the key that matches our account.
        if key.fingerprint() != resp.account.fingerprint {
            return Err(Error::Other(
                "server returned a private key that does not match the account".into(),
            ));
        }
        client.token = Some(resp.token);
        Ok(Session {
            client,
            account: resp.account,
            key,
        })
    }
}

/// A logged-in session with the unlocked private key.
#[derive(Clone)]
pub struct Session {
    pub client: Client,
    pub account: Account,
    key: PrivateKey,
}

/// Serializable session (the bridge stores this in the OS keychain).
#[derive(Serialize, Deserialize)]
pub struct SavedSession {
    pub server: String,
    pub token: String,
    pub account: Account,
    /// Binary OpenPGP secret key (unencrypted: protect this!).
    pub private_key: B64,
}

/// A decrypted address-book entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ContactEntry {
    pub id: i64,
    pub contact: Contact,
    /// Both cards carry a valid signature by this account's key.
    pub verified: bool,
    pub updated_at: i64,
}

/// A masked address with its decrypted label.
#[derive(Debug, Clone, PartialEq)]
pub struct MaskedEntry {
    pub address: MaskedAddress,
    pub label: MaskedLabel,
}

/// Percent-encode for a URL path segment or query value.
/// `?domain=..&days=..` for the `/admin/dmarc/*` endpoints.
fn dmarc_query(q: &DmarcQuery) -> String {
    let mut parts = Vec::new();
    if let Some(d) = &q.domain {
        parts.push(format!("domain={}", url_escape(d)));
    }
    for (k, v) in [("days", q.days), ("before", q.before), ("limit", q.limit)] {
        if let Some(v) = v {
            parts.push(format!("{k}={v}"));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Where each recipient of an outgoing message goes.
#[derive(Debug, Default)]
pub struct RecipientPlan {
    /// Hosted on this server: delivered end-to-end encrypted.
    pub internal: Vec<(String, PublicKey)>,
    /// External with a known key: PGP/MIME encrypted.
    pub external_encrypted: Vec<(String, PublicKey, KeySource)>,
    /// External without a key: sent in plaintext over (opportunistic) TLS.
    pub external_plain: Vec<String>,
}

impl Session {
    pub fn private_key(&self) -> &PrivateKey {
        &self.key
    }

    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    pub fn save(&self) -> Result<SavedSession> {
        Ok(SavedSession {
            server: self.client.base.clone(),
            token: self.client.token.clone().unwrap_or_default(),
            account: self.account.clone(),
            private_key: B64(self.key.to_bytes()?),
        })
    }

    pub fn restore(saved: &SavedSession) -> Result<Self> {
        let key = PrivateKey::from_bytes(&saved.private_key.0)?;
        Ok(Self {
            client: Client::new(&saved.server).with_token(saved.token.clone()),
            account: saved.account.clone(),
            key,
        })
    }

    pub async fn logout(&self) -> Result<()> {
        let _: serde_json::Value = self
            .client
            .post("/auth/logout", &serde_json::json!({}))
            .await?;
        Ok(())
    }

    pub async fn refresh_account(&mut self) -> Result<&Account> {
        self.account = self.client.get("/account").await?;
        Ok(&self.account)
    }

    /// Save web client preferences; returns the updated account.
    pub async fn set_prefs(&mut self, prefs: &Prefs) -> Result<&Account> {
        self.account = self
            .client
            .send_json(reqwest::Method::PUT, "/account/prefs", prefs)
            .await?;
        Ok(&self.account)
    }

    // ----- two-factor authentication -----

    /// Start enrolment: returns the secret to show as a QR code.
    pub async fn autoreply(&self) -> Result<AutoReply> {
        self.client.get("/account/autoreply").await
    }

    pub async fn set_autoreply(&self, a: &AutoReply) -> Result<AutoReply> {
        self.client
            .send_json(reqwest::Method::PUT, "/account/autoreply", a)
            .await
    }

    /// Storage used and the quota.
    pub async fn usage(&self) -> Result<Usage> {
        self.client.get("/account/usage").await
    }

    pub async fn totp_setup(&self) -> Result<TotpSetupResponse> {
        self.client.post("/auth/totp/setup", &()).await
    }

    /// Confirm enrolment with a first code; returns the recovery codes.
    pub async fn totp_enable(&mut self, code: &str) -> Result<Vec<String>> {
        let r: RecoveryCodes = self
            .client
            .post("/auth/totp/enable", &TotpCodeRequest::from(code))
            .await?;
        self.refresh_account().await?;
        Ok(r.codes)
    }

    /// Turn TOTP off with a current code, a recovery code or a passkey.
    pub async fn totp_disable(&mut self, confirm: impl Into<TotpCodeRequest>) -> Result<()> {
        self.account = self
            .client
            .post("/auth/totp/disable", &confirm.into())
            .await?;
        Ok(())
    }

    /// New recovery codes; confirm with a TOTP code or a passkey.
    pub async fn regenerate_recovery_codes(
        &self,
        confirm: impl Into<TotpCodeRequest>,
    ) -> Result<Vec<String>> {
        let r: RecoveryCodes = self
            .client
            .post("/auth/recovery-codes", &confirm.into())
            .await?;
        Ok(r.codes)
    }

    // ----- passkeys -----

    pub async fn passkeys(&self) -> Result<Vec<Passkey>> {
        self.client.get("/auth/webauthn").await
    }

    /// Options for `navigator.credentials.create`.
    pub async fn passkey_register_start(&self) -> Result<PasskeyCreation> {
        self.client.post("/auth/webauthn/register/start", &()).await
    }

    /// Store the authenticator's answer. Returns recovery codes when this is
    /// the account's first second factor.
    pub async fn passkey_register_finish(
        &mut self,
        req: &PasskeyRegistration,
    ) -> Result<PasskeyRegistered> {
        let r = self
            .client
            .post("/auth/webauthn/register/finish", req)
            .await?;
        self.refresh_account().await?;
        Ok(r)
    }

    pub async fn rename_passkey(&self, id: i64, name: &str) -> Result<Vec<Passkey>> {
        self.client
            .send_json(
                reqwest::Method::PATCH,
                &format!("/auth/webauthn/{id}"),
                &RenamePasskey { name: name.into() },
            )
            .await
    }

    /// Remove a passkey; confirm with a code or a passkey.
    pub async fn remove_passkey(
        &mut self,
        id: i64,
        confirm: impl Into<TotpCodeRequest>,
    ) -> Result<Vec<Passkey>> {
        let r = self
            .client
            .send_json(
                reqwest::Method::DELETE,
                &format!("/auth/webauthn/{id}"),
                &confirm.into(),
            )
            .await?;
        self.refresh_account().await?;
        Ok(r)
    }

    /// A challenge for confirming a change with a passkey.
    pub async fn passkey_challenge(&self) -> Result<PasskeyRequest> {
        self.client.post("/auth/webauthn/challenge", &()).await
    }

    // ----- mailboxes -----

    pub async fn mailboxes(&self) -> Result<Vec<Mailbox>> {
        self.client.get("/mailboxes").await
    }

    pub async fn create_mailbox(&self, name: &str) -> Result<Vec<Mailbox>> {
        self.client
            .post("/mailboxes", &CreateMailboxRequest { name: name.into() })
            .await
    }

    pub async fn rename_mailbox(&self, id: i64, name: &str) -> Result<Vec<Mailbox>> {
        self.client
            .send_json(
                reqwest::Method::PATCH,
                &format!("/mailboxes/{id}"),
                &RenameMailboxRequest { name: name.into() },
            )
            .await
    }

    pub async fn delete_mailbox(&self, id: i64) -> Result<Vec<Mailbox>> {
        Ok(Client::check(
            self.client
                .req(reqwest::Method::DELETE, &format!("/mailboxes/{id}"))
                .send()
                .await?,
        )
        .await?
        .json()
        .await?)
    }

    // ----- messages -----

    pub async fn list_messages(
        &self,
        mailbox_id: i64,
        before_uid: Option<u32>,
        limit: u32,
    ) -> Result<MessageList> {
        let mut path = format!("/mailboxes/{mailbox_id}/messages?limit={limit}");
        if let Some(b) = before_uid {
            path.push_str(&format!("&before_uid={b}"));
        }
        self.client.get(&path).await
    }

    pub async fn message_meta(&self, id: i64) -> Result<MessageMeta> {
        self.client.get(&format!("/messages/{id}")).await
    }

    pub fn decrypt_summary(&self, meta: &MessageMeta) -> Result<Summary> {
        Ok(Summary::decrypt(&self.key, &meta.summary.0)?)
    }

    /// Download and decrypt the raw RFC 5322 message.
    pub async fn fetch_raw(&self, id: i64) -> Result<Vec<u8>> {
        Ok(message::decrypt(&self.key, &self.fetch_sealed(id).await?)?)
    }

    /// The address a message really comes from, or `None` if that is not
    /// certain. For mail from outside this is what the server's DMARC check
    /// says; mail from users of this server is signed by their client.
    pub async fn verified_sender(
        &self,
        meta: &MessageMeta,
        auth_results: Option<&str>,
        raw: &[u8],
    ) -> Result<Option<String>> {
        let from = mime::from_addresses(raw);
        let [from] = from.as_slice() else {
            return Ok(None);
        };
        let from = from.trim().to_lowercase();
        if !meta.flags.iter().any(|f| f == flag::INTERNAL) {
            return Ok((auth_results == Some("pass")).then_some(from));
        }
        let found = self.lookup_key(&from).await?;
        let Some(key) = found.public_key.filter(|_| found.internal) else {
            return Ok(None);
        };
        let key = PublicKey::from_bytes(&key.0)?;
        let sealed = self.fetch_sealed(meta.id).await?;
        let (_, verdict) = message::decrypt_verify(&self.key, &sealed, &[key])?;
        Ok(matches!(verdict, message::Verdict::Valid(_)).then_some(from))
    }

    async fn fetch_sealed(&self, id: i64) -> Result<Vec<u8>> {
        let resp = Client::check(
            self.client
                .req(reqwest::Method::GET, &format!("/messages/{id}/body"))
                .send()
                .await?,
        )
        .await?;
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn update_message(&self, id: i64, req: &UpdateMessageRequest) -> Result<MessageMeta> {
        self.client
            .send_json(reqwest::Method::PATCH, &format!("/messages/{id}"), req)
            .await
    }

    pub async fn copy_message(&self, id: i64, mailbox_id: i64) -> Result<MessageMeta> {
        self.client
            .post(
                &format!("/messages/{id}/copy"),
                &CopyMessageRequest { mailbox_id },
            )
            .await
    }

    pub async fn delete_message(&self, id: i64) -> Result<()> {
        Client::check(
            self.client
                .req(reqwest::Method::DELETE, &format!("/messages/{id}"))
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    /// Encrypt a raw message to ourselves and store it (IMAP APPEND, drafts).
    pub async fn append(
        &self,
        mailbox_id: i64,
        raw: &[u8],
        flags: &[String],
        received_at: Option<i64>,
    ) -> Result<MessageMeta> {
        let raw = mime::to_crlf(raw);
        let copy = self.encrypt_copy(
            &raw,
            &self.public_key(),
            received_at.unwrap_or_else(now_secs),
            None,
        )?;
        self.client
            .post(
                "/messages",
                &AppendRequest {
                    mailbox_id,
                    flags: flags.to_vec(),
                    received_at,
                    body: copy.body,
                    summary: copy.summary,
                },
            )
            .await
    }

    pub async fn changes(&self, since: i64) -> Result<Changes> {
        self.client.get(&format!("/changes?since={since}")).await
    }

    /// URL of the server-sent event stream (token passed as a query parameter).
    pub fn events_url(&self) -> String {
        format!(
            "{}?access_token={}",
            self.client.url("/events"),
            self.client.token.as_deref().unwrap_or("")
        )
    }

    // ----- keys & aliases -----

    pub async fn lookup_key(&self, email: &str) -> Result<KeyLookupResponse> {
        self.client
            .get(&format!("/keys/lookup?email={}", url_escape(email)))
            .await
    }

    // ----- contacts -----

    /// All contacts, decrypted. A contact whose private card cannot be
    /// decrypted is left out.
    pub async fn contacts(&self) -> Result<Vec<ContactEntry>> {
        let stored: Vec<StoredContact> = self.client.get("/contacts").await?;
        Ok(stored
            .iter()
            .filter_map(|c| self.open_contact(c).ok())
            .collect())
    }

    /// The contacts as stored, with a tag for this state of the address
    /// book. `None` if that is still `tag`.
    pub async fn stored_contacts(&self, tag: &str) -> Result<Option<(Vec<StoredContact>, String)>> {
        let mut req = self.client.req(reqwest::Method::GET, "/contacts");
        if !tag.is_empty() {
            req = req.header("if-none-match", tag);
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let resp = Client::check(resp).await?;
        let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok());
        let etag = etag.unwrap_or_default().to_string();
        Ok(Some((resp.json().await?, etag)))
    }

    /// Decrypt and verify one stored contact.
    pub fn open_contact(&self, c: &StoredContact) -> Result<ContactEntry> {
        let sealed = onyx_crypto::contact::SealedContact {
            signed_card: c.signed_card.clone(),
            signed_sig: c.signed_sig.0.clone(),
            encrypted_card: c.encrypted_card.0.clone(),
            encrypted_sig: c.encrypted_sig.0.clone(),
        };
        let o = Contact::open(&self.key, &sealed)?;
        Ok(ContactEntry {
            id: c.id,
            contact: o.contact,
            verified: o.verified,
            updated_at: c.updated_at,
        })
    }

    /// Create (`id` = `None`) or replace a contact. Creating a contact with
    /// the UID of an existing one replaces that one.
    pub async fn save_contact(&self, id: Option<i64>, c: &Contact) -> Result<ContactEntry> {
        let s = c.seal(&self.key)?;
        let req = ContactRequest {
            signed_card: s.signed_card,
            signed_sig: B64(s.signed_sig),
            encrypted_card: B64(s.encrypted_card),
            encrypted_sig: B64(s.encrypted_sig),
        };
        let stored: StoredContact = match id {
            Some(id) => {
                self.client
                    .send_json(reqwest::Method::PUT, &format!("/contacts/{id}"), &req)
                    .await?
            }
            None => self.client.post("/contacts", &req).await?,
        };
        self.open_contact(&stored)
    }

    pub async fn delete_contact(&self, id: i64) -> Result<()> {
        self.delete_path(&format!("/contacts/{id}")).await
    }

    // ----- masked email -----

    fn seal_label(&self, label: &MaskedLabel) -> Result<Option<B64>> {
        if label == &MaskedLabel::default() {
            return Ok(None);
        }
        let json = serde_json::to_vec(label).map_err(|e| Error::Other(e.to_string()))?;
        Ok(Some(B64(message::encrypt(
            &[&self.key.public_key()],
            &json,
        )?)))
    }

    fn open_masked(&self, m: MaskedAddress) -> MaskedEntry {
        let label = m
            .label
            .as_ref()
            .and_then(|l| message::decrypt(&self.key, &l.0).ok())
            .and_then(|j| serde_json::from_slice(&j).ok())
            .unwrap_or_default();
        MaskedEntry { address: m, label }
    }

    /// All masked addresses, with their labels decrypted.
    pub async fn masked(&self) -> Result<Vec<MaskedEntry>> {
        let list: Vec<MaskedAddress> = self.client.get("/masked").await?;
        Ok(list.into_iter().map(|m| self.open_masked(m)).collect())
    }

    /// Make a new masked address. `enabled`: start enabled rather than
    /// pending (a pending address is deleted if unused for a day).
    pub async fn create_masked(&self, label: &MaskedLabel, enabled: bool) -> Result<MaskedEntry> {
        let req = NewMaskedRequest {
            label: self.seal_label(label)?,
            state: Some(
                if enabled {
                    masked_state::ENABLED
                } else {
                    masked_state::PENDING
                }
                .into(),
            ),
        };
        let m: MaskedAddress = self.client.post("/masked", &req).await?;
        Ok(self.open_masked(m))
    }

    /// Change a masked address's state and/or label.
    pub async fn update_masked(
        &self,
        id: i64,
        state: Option<&str>,
        label: Option<&MaskedLabel>,
    ) -> Result<MaskedEntry> {
        let req = UpdateMaskedRequest {
            state: state.map(str::to_string),
            label: match label {
                Some(l) => {
                    let json = serde_json::to_vec(l).map_err(|e| Error::Other(e.to_string()))?;
                    Some(B64(message::encrypt(&[&self.key.public_key()], &json)?))
                }
                None => None,
            },
        };
        let m: MaskedAddress = self
            .client
            .send_json(reqwest::Method::PATCH, &format!("/masked/{id}"), &req)
            .await?;
        Ok(self.open_masked(m))
    }

    /// Senders that are always accepted (`name@example.com` or `@example.com`).
    pub async fn allow_list(&self) -> Result<Vec<String>> {
        self.client.get("/allowlist").await
    }

    pub async fn allow_add(&self, pattern: &str) -> Result<Vec<String>> {
        self.client
            .post(
                "/allowlist",
                &AllowRequest {
                    pattern: pattern.into(),
                },
            )
            .await
    }

    pub async fn allow_delete(&self, pattern: &str) -> Result<Vec<String>> {
        Ok(Client::check(
            self.client
                .req(
                    reqwest::Method::DELETE,
                    &format!("/allowlist/{}", url_escape(pattern)),
                )
                .send()
                .await?,
        )
        .await?
        .json()
        .await?)
    }

    pub async fn aliases(&self) -> Result<Vec<String>> {
        self.client.get("/aliases").await
    }

    pub async fn add_alias(&self, address: &str) -> Result<Vec<String>> {
        self.client
            .post(
                "/aliases",
                &AliasRequest {
                    address: address.into(),
                },
            )
            .await
    }

    pub async fn delete_alias(&self, address: &str) -> Result<Vec<String>> {
        Ok(Client::check(
            self.client
                .req(reqwest::Method::DELETE, &format!("/aliases/{address}"))
                .send()
                .await?,
        )
        .await?
        .json()
        .await?)
    }

    async fn delete_path(&self, path: &str) -> Result<()> {
        Client::check(
            self.client
                .req(reqwest::Method::DELETE, path)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    // --- administration (administrators only) ---

    pub async fn admin_overview(&self) -> Result<AdminOverview> {
        self.client.get("/admin/overview").await
    }

    pub async fn admin_dns(&self) -> Result<Vec<DnsRecord>> {
        self.client.get("/admin/dns").await
    }

    pub async fn admin_users(&self) -> Result<Vec<AdminUser>> {
        self.client.get("/admin/users").await
    }

    pub async fn admin_add_user(&self, address: &str, is_admin: bool) -> Result<InviteResponse> {
        self.client
            .post(
                "/admin/users",
                &NewUserRequest {
                    address: address.into(),
                    is_admin,
                    days: None,
                },
            )
            .await
    }

    /// `action` is `disable`, `enable`, `reset` (wipes mail, returns a link)
    /// or `invite` (new link for a user who has not signed up yet).
    pub async fn admin_user_action(&self, id: i64, action: &str) -> Result<Option<InviteResponse>> {
        self.client
            .post(&format!("/admin/users/{id}/{action}"), &())
            .await
    }

    pub async fn admin_delete_user(&self, id: i64) -> Result<()> {
        self.delete_path(&format!("/admin/users/{id}")).await
    }

    /// Set a user's quota: bytes, 0 for unlimited, None for the default.
    pub async fn admin_set_quota(&self, id: i64, quota: Option<u64>) -> Result<Vec<AdminUser>> {
        self.client
            .send_json(
                reqwest::Method::PUT,
                &format!("/admin/users/{id}/quota"),
                &QuotaRequest { quota },
            )
            .await
    }

    pub async fn admin_catchall(&self) -> Result<Vec<CatchAll>> {
        self.client.get("/admin/catchall").await
    }

    pub async fn admin_set_catchall(&self, domain: &str, user: &str) -> Result<CatchAll> {
        self.client
            .send_json(
                reqwest::Method::PUT,
                "/admin/catchall",
                &CatchAll {
                    domain: domain.into(),
                    user: user.into(),
                },
            )
            .await
    }

    pub async fn admin_clear_catchall(&self, domain: &str) -> Result<()> {
        self.delete_path(&format!("/admin/catchall/{domain}")).await
    }

    pub async fn admin_queue(&self) -> Result<Vec<QueueItem>> {
        self.client.get("/admin/queue").await
    }

    pub async fn admin_queue_retry(&self) -> Result<u64> {
        self.client.post("/admin/queue/retry", &()).await
    }

    pub async fn admin_queue_delete(&self, id: i64) -> Result<()> {
        self.delete_path(&format!("/admin/queue/{id}")).await
    }

    pub async fn admin_dmarc_summary(&self, q: &DmarcQuery) -> Result<DmarcSummary> {
        self.client
            .get(&format!("/admin/dmarc/summary{}", dmarc_query(q)))
            .await
    }

    pub async fn admin_dmarc_reports(&self, q: &DmarcQuery) -> Result<Vec<DmarcReportInfo>> {
        self.client
            .get(&format!("/admin/dmarc/reports{}", dmarc_query(q)))
            .await
    }

    pub async fn admin_dmarc_report(&self, id: i64) -> Result<DmarcReportDetail> {
        self.client.get(&format!("/admin/dmarc/reports/{id}")).await
    }

    pub async fn admin_dmarc_failures(&self, q: &DmarcQuery) -> Result<Vec<DmarcFailure>> {
        self.client
            .get(&format!("/admin/dmarc/failures{}", dmarc_query(q)))
            .await
    }

    pub async fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        let username = self.account.username.clone();
        let pre: PreloginResponse = self
            .client
            .post(
                "/auth/prelogin",
                &PreloginRequest {
                    username: username.clone(),
                },
            )
            .await?;
        let cur = kdf::derive(current, &username, &pre.salt.0, kdf_params(&pre.kdf))?;
        let params = KdfParams::default();
        let salt = kdf::new_salt();
        let keys = kdf::derive(new, &username, &salt, params)?;
        let req = ChangePasswordRequest {
            current_auth_key: B64(cur.auth_key.to_vec()),
            salt: B64(salt.to_vec()),
            kdf: proto_kdf(&params),
            auth_key: B64(keys.auth_key.to_vec()),
            locked_private_key: B64(self.key.lock(&keys.kek, &username)?),
        };
        let _: serde_json::Value = self.client.post("/auth/password", &req).await?;
        Ok(())
    }

    // ----- sending -----

    fn encrypt_copy(
        &self,
        raw: &[u8],
        to: &PublicKey,
        received_at: i64,
        signer: Option<&PrivateKey>,
    ) -> Result<EncryptedCopy> {
        let summary = mime::summarize(raw, received_at);
        let body = match signer {
            Some(k) => message::encrypt_signed(to, k, raw)?,
            None => message::encrypt(&[to], raw)?,
        };
        Ok(EncryptedCopy {
            body: B64(body),
            summary: B64(summary.encrypt(&[to])?),
        })
    }

    /// Decide how each recipient will be reached. Recipients on this
    /// server always use their account's key. For others the key saved on
    /// a contact comes first, then what the server finds (Web Key
    /// Directory, Proton), then a key learned from their mail.
    pub async fn plan_recipients(&self, rcpts: &[String]) -> Result<RecipientPlan> {
        let mut plan = RecipientPlan::default();
        let mut seen = std::collections::HashSet::new();
        for r in rcpts {
            let r = r
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_lowercase();
            if r.is_empty() || !seen.insert(r.clone()) {
                continue;
            }
            let res = self.lookup_key(&r).await?;
            let key = res
                .public_key
                .and_then(|k| PublicKey::from_bytes(&k.0).ok());
            if res.internal {
                let k =
                    key.ok_or_else(|| Error::Other(format!("{r}: no such user on this server")))?;
                plan.internal.push((r, k));
                continue;
            }
            let source = match res.source.as_str() {
                "proton" => KeySource::Proton,
                _ => KeySource::Directory,
            };
            match self.external_key(&r, key.map(|k| (k, source))).await? {
                Some((k, source)) => plan.external_encrypted.push((r, k, source)),
                None => plan.external_plain.push(r),
            }
        }
        Ok(plan)
    }

    /// Send a complete RFC 5322 message (the `Bcc:` header is removed before
    /// delivery). `envelope_rcpts` must include To, Cc and Bcc recipients.
    pub async fn send_raw(
        &self,
        from: &str,
        envelope_rcpts: &[String],
        raw: &[u8],
    ) -> Result<SendResponse> {
        self.send_raw_with(from, envelope_rcpts, raw, &SendOptions::default())
            .await
    }

    /// Whether `from` is one of the account's own addresses. Anything else
    /// it may send from is a masked address, whose mail must not carry the
    /// account's key or signature.
    fn is_own_address(&self, from: &str) -> bool {
        self.account
            .addresses
            .iter()
            .any(|a| a.eq_ignore_ascii_case(from.trim()))
    }

    /// The account's public key as shown to outside recipients of mail
    /// from `from`: naming only that address, and with the algorithms we
    /// prefer (keys made by older versions do not list them).
    fn public_key_as(&self, from: &str) -> Result<PublicKey> {
        Ok(self.key.public_key_for(&from.trim().to_lowercase())?)
    }

    /// [`Self::send_raw`] with options.
    pub async fn send_raw_with(
        &self,
        from: &str,
        envelope_rcpts: &[String],
        raw: &[u8],
        opts: &SendOptions<'_>,
    ) -> Result<SendResponse> {
        let send_at = opts.send_at;
        let mut raw = mime::to_crlf(raw);
        if let Some(t) = send_at {
            raw = mime::set_date(&raw, t);
        }
        let mut plan = self.plan_recipients(envelope_rcpts).await?;
        if opts.no_encrypt {
            let keys = std::mem::take(&mut plan.external_encrypted);
            plan.external_plain.extend(keys.into_iter().map(|k| k.0));
        } else if opts.protect.is_none()
            && let Some(r) = opts.require_encrypted.iter().find(|r| {
                plan.external_plain
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(r))
            })
        {
            return Err(Error::Other(format!(
                "{r}: the key is no longer available, so the message was not sent"
            )));
        }
        if !plan.external_plain.is_empty() && !plan.external_encrypted.is_empty() {
            let info = self.client.info().await?;
            if !info.features.iter().any(|f| f == FEATURE_SPLIT_DELIVERY) {
                return Err(Error::Other(
                    "some recipients can only get this message unencrypted, and the server is too old to send both forms".into(),
                ));
            }
        }
        let public_raw = mime::strip_bcc(&raw);
        let now = send_at.unwrap_or_else(now_secs);

        // Signed, so that the recipient can tell which user wrote it.
        let signer = self.is_own_address(from).then_some(&self.key);
        let mut internal = Vec::new();
        for (rcpt, key) in &plan.internal {
            internal.push(InternalDelivery {
                rcpt: rcpt.clone(),
                copy: self.encrypt_copy(&public_raw, key, now, signer)?,
            });
        }

        let mut external = None;
        let mut external_encrypted = None;
        let mut uploaded: Option<i64> = None;
        let out = match plan.external_plain.is_empty() && plan.external_encrypted.is_empty() {
            true => Vec::new(),
            false => self.outside_form(from, &public_raw)?,
        };
        if !plan.external_encrypted.is_empty() {
            let raw = encrypt_external(&out, &plan.external_encrypted, signer)?;
            external_encrypted = Some(ExternalDelivery {
                rcpts: plan.external_encrypted.into_iter().map(|k| k.0).collect(),
                raw: B64(raw),
            });
        }
        if !plan.external_plain.is_empty() {
            let body = match opts.protect {
                None => out,
                Some(p) => {
                    let created = self.upload_external(from, &public_raw, p, now).await?;
                    let link = format!("{}/#/secure/{}", self.client.base(), created.token);
                    uploaded = Some(created.id);
                    // Our copy remembers the link, so it can be revoked from Sent.
                    raw = mime::add_header(&raw, EXTERNAL_HEADER, &created.id.to_string());
                    protected_notice(&public_raw, &p.notice.replace("{link}", &link))
                }
            };
            external = Some(ExternalDelivery {
                rcpts: plan.external_plain,
                raw: B64(body),
            });
        }
        if external.is_none() {
            // One delivery: every server understands it in this field.
            external = external_encrypted.take();
        }

        // Our Sent copy keeps the Bcc header so we remember who got it.
        let sent_copy = Some(self.encrypt_copy(&raw, &self.public_key(), now, None)?);
        let r = self
            .client
            .post(
                "/send",
                &SendRequest {
                    from: from.to_string(),
                    internal,
                    external,
                    external_encrypted,
                    sent_copy,
                    send_at,
                },
            )
            .await;
        if r.is_err()
            && let Some(id) = uploaded
        {
            let _ = self.revoke_external(id).await;
        }
        r
    }

    /// The message as it leaves this server: with our key in an
    /// `Autocrypt:` header (so that answers can be encrypted) and, if the
    /// user wants that, attached.
    fn outside_form(&self, from: &str, raw: &[u8]) -> Result<Vec<u8>> {
        if !self.is_own_address(from) {
            return Ok(raw.to_vec());
        }
        let key = self.public_key_as(from)?;
        let body = if self.account.prefs.attach_key == Some(true) {
            pgpmime::attach_key(raw, &key)?
        } else {
            raw.to_vec()
        };
        let mut out = mime::select_headers(&body, |k| k != "autocrypt");
        let addr = from.trim().to_lowercase();
        out.extend_from_slice(pgpmail::autocrypt_header(&addr, &key)?.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body[mime::find_header_end(&body)..]);
        Ok(out)
    }

    /// Encrypt `raw` with the password and store it for the link.
    async fn upload_external(
        &self,
        from: &str,
        raw: &[u8],
        p: &Protection<'_>,
        sent_at: i64,
    ) -> Result<ExternalCreated> {
        let days = p.days.clamp(1, EXTERNAL_MAX_DAYS);
        let ciphertext = message::encrypt_with_password(p.password, raw)?;
        self.client
            .post(
                "/external",
                &ExternalUpload {
                    from: from.to_string(),
                    ciphertext: B64(ciphertext),
                    hint: p.hint.map(str::to_string).filter(|h| !h.trim().is_empty()),
                    expires_at: sent_at + days * 86400,
                },
            )
            .await
    }

    /// The account's live password-protected messages.
    pub async fn external_messages(&self) -> Result<Vec<ExternalInfo>> {
        self.client.get("/external").await
    }

    /// Make a password-protected link stop working.
    pub async fn revoke_external(&self, id: i64) -> Result<()> {
        self.delete_path(&format!("/external/{id}")).await
    }

    /// Messages waiting to be sent.
    pub async fn scheduled(&self) -> Result<Vec<ScheduledItem>> {
        self.client.get("/scheduled").await
    }

    /// Take a scheduled message back; returns the decrypted message as it
    /// was written (with its Bcc header), to open it for editing again.
    pub async fn cancel_scheduled(&self, id: i64) -> Result<Vec<u8>> {
        let copy: EncryptedCopy = Client::check(
            self.client
                .req(reqwest::Method::DELETE, &format!("/scheduled/{id}"))
                .send()
                .await?,
        )
        .await?
        .json()
        .await?;
        let raw = message::decrypt(&self.key, &copy.body.0)?;
        // The link of a cancelled message is not needed any more.
        if let Some(id) = external_id(&raw) {
            let _ = self.revoke_external(id).await;
        }
        Ok(raw)
    }

    pub async fn reschedule(&self, id: i64, send_at: i64) -> Result<ScheduledItem> {
        self.client
            .send_json(
                reqwest::Method::PATCH,
                &format!("/scheduled/{id}"),
                &RescheduleRequest { send_at },
            )
            .await
    }

    /// Decrypt the summary of a scheduled message.
    pub fn scheduled_summary(&self, item: &ScheduledItem) -> Result<Summary> {
        Ok(Summary::decrypt(&self.key, &item.summary.0)?)
    }

    /// Build and send a simple text message.
    pub async fn send_simple(
        &self,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<SendResponse> {
        let from = self.account.username.clone();
        self.send_simple_from(&from, to, cc, bcc, subject, body, in_reply_to)
            .await
    }

    /// [`Self::send_simple`] from another of the account's addresses (an
    /// alias or a masked address).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_simple_from(
        &self,
        from: &str,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<SendResponse> {
        let raw = self.build_message_as(
            from,
            self.default_name_for(from).as_deref(),
            to,
            cc,
            bcc,
            subject,
            body,
            None,
            in_reply_to,
            &[],
        );
        let mut all: Vec<String> = to.to_vec();
        all.extend_from_slice(cc);
        all.extend_from_slice(bcc);
        self.send_raw(from, &all, &raw).await
    }

    /// The display name to put on mail from `from`: the account's name for
    /// its own addresses, none for anything else (a masked address must not
    /// give away who is behind it).
    pub fn default_name_for(&self, from: &str) -> Option<String> {
        let from = from.trim().to_lowercase();
        self.account
            .addresses
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&from))
            .then(|| self.account.display_name.clone())
            .flatten()
    }

    /// Build an RFC 5322 message from the account's primary address.
    /// With `html`, the message is `multipart/alternative`: the HTML is
    /// sanitized, and the text part is derived from it when `body` is empty.
    /// `attachments` are `(filename, content-type, data)`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_message(
        &self,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body: &str,
        html: Option<&str>,
        in_reply_to: Option<&str>,
        attachments: &[(String, String, Vec<u8>)],
    ) -> Vec<u8> {
        self.build_message_as(
            &self.account.username,
            self.account.display_name.as_deref(),
            to,
            cc,
            bcc,
            subject,
            body,
            html,
            in_reply_to,
            attachments,
        )
    }

    /// [`Self::build_message`] from `from_addr` with the display name `name`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_message_as(
        &self,
        from_addr: &str,
        name: Option<&str>,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body: &str,
        html: Option<&str>,
        in_reply_to: Option<&str>,
        attachments: &[(String, String, Vec<u8>)],
    ) -> Vec<u8> {
        let from = mail_builder::headers::address::Address::new_address(name, from_addr);
        let list = |v: &[String]| {
            mail_builder::headers::address::Address::new_list(
                v.iter()
                    .map(|a| {
                        mail_builder::headers::address::Address::new_address(
                            None::<&str>,
                            a.clone(),
                        )
                    })
                    .collect(),
            )
        };
        // The Message-ID uses the sender's domain (for a masked address,
        // the masked domain rather than the account's own).
        let domain = from_addr
            .rsplit_once('@')
            .map(|(_, d)| d)
            .unwrap_or("localhost");
        let html = html.map(html::sanitize);
        let text = match &html {
            Some(h) if body.trim().is_empty() => html::to_text(h),
            _ => body.to_string(),
        };
        let mut m = mail_builder::MessageBuilder::new()
            .from(from)
            .subject(subject)
            .message_id(format!("{}@{domain}", random_id()))
            .text_body(text);
        if let Some(h) = html {
            m = m.html_body(h);
        }
        if !to.is_empty() {
            m = m.to(list(to));
        }
        if !cc.is_empty() {
            m = m.cc(list(cc));
        }
        if !bcc.is_empty() {
            m = m.bcc(list(bcc));
        }
        if let Some(r) = in_reply_to {
            let r = r.trim_matches(|c| c == '<' || c == '>').to_string();
            m = m.in_reply_to(r.clone()).references(r);
        }
        for (name, ct, data) in attachments {
            m = m.attachment(ct.clone(), name.clone(), data.clone());
        }
        m.write_to_vec().unwrap_or_default()
    }
}

/// Header in the sender's copy naming the password-protected upload.
pub const EXTERNAL_HEADER: &str = "X-Onyx-External";

/// The password-protected upload a sent message refers to, if any.
pub fn external_id(raw: &[u8]) -> Option<i64> {
    mime::header(raw, EXTERNAL_HEADER)?.trim().parse().ok()
}

/// Encrypt a message for outside recipients. Those not named in To or Cc
/// are hidden from the others.
fn encrypt_external(
    raw: &[u8],
    to: &[(String, PublicKey, KeySource)],
    signer: Option<&PrivateKey>,
) -> Result<Vec<u8>> {
    let visible = mime::visible_recipients(raw);
    let (to, hidden): (Vec<_>, Vec<_>) = to.iter().partition(|(r, ..)| visible.contains(r));
    let keys = |v: &[&'_ (String, PublicKey, KeySource)]| -> Vec<PublicKey> {
        v.iter().map(|k| k.1.clone()).collect()
    };
    let (to, hidden) = (keys(&to), keys(&hidden));
    Ok(pgpmime::encrypt(
        raw,
        &to.iter().collect::<Vec<_>>(),
        &hidden.iter().collect::<Vec<_>>(),
        signer,
    )?)
}

/// How to send a message, for [`Session::send_raw_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SendOptions<'a> {
    /// Held by the server until this time (scheduled sending, or the undo
    /// delay). The message's `Date:` becomes that time.
    pub send_at: Option<i64>,
    /// Recipients outside this server whose keys are not known get a link
    /// to a password-protected page instead of the message.
    pub protect: Option<&'a Protection<'a>>,
    /// Do not encrypt to outside recipients even if their keys are known.
    pub no_encrypt: bool,
    /// Recipients the user was told will get the message encrypted: fail
    /// rather than send it to them in the clear.
    pub require_encrypted: &'a [String],
}

/// Password protection for outside recipients, for
/// [`Session::send_raw_with`].
#[derive(Debug, Clone, Copy)]
pub struct Protection<'a> {
    pub password: &'a str,
    pub hint: Option<&'a str>,
    /// How long the link works, 1 to [`EXTERNAL_MAX_DAYS`] days.
    pub days: i64,
    /// Plain text of the mail the recipients get; `{link}` becomes the link.
    pub notice: &'a str,
}

/// The mail outside recipients get instead of a protected message: the same
/// addressing and subject, and `text` as the body.
fn protected_notice(public_raw: &[u8], text: &str) -> Vec<u8> {
    let part = mail_builder::MessageBuilder::new()
        .text_body(text.to_string())
        .write_to_vec()
        .unwrap_or_default();
    let mut out = mime::envelope_headers(public_raw);
    out.extend_from_slice(&mime::content_headers(&part));
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&part[mime::find_header_end(&part)..]);
    out
}

fn random_id() -> String {
    use rand::Rng;
    let mut r = rand::thread_rng();
    (0..24)
        .map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[r.gen_range(0..36)]))
        .collect()
}

pub fn now_secs() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as i64
    }
}
