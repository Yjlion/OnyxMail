//! OnyxMail HTTP API (`/api/v1`) request and response types.
//!
//! Binary values (ciphertext, salts, keys) travel as standard base64 strings,
//! wrapped in [`B64`]. The server never receives plaintext mail from clients
//! except in [`SendRequest::external`], which must be delivered to non-OnyxMail
//! servers.

use serde::{Deserialize, Serialize};

pub const API_PREFIX: &str = "/api/v1";
pub const SESSION_HEADER: &str = "authorization";

/// Mailbox roles. Every account has exactly one mailbox of each role.
pub mod role {
    pub const INBOX: &str = "inbox";
    pub const SENT: &str = "sent";
    pub const DRAFTS: &str = "drafts";
    pub const TRASH: &str = "trash";
    pub const SPAM: &str = "spam";
    pub const ARCHIVE: &str = "archive";
    pub const ALL: [&str; 6] = [INBOX, SENT, DRAFTS, TRASH, SPAM, ARCHIVE];

    /// Default display name for a role.
    pub fn display_name(role: &str) -> &'static str {
        match role {
            INBOX => "INBOX",
            SENT => "Sent",
            DRAFTS => "Drafts",
            TRASH => "Trash",
            SPAM => "Spam",
            ARCHIVE => "Archive",
            _ => "Folder",
        }
    }
}

/// IMAP-compatible system flags. Arbitrary keywords are also allowed.
pub mod flag {
    pub const SEEN: &str = "\\Seen";
    pub const ANSWERED: &str = "\\Answered";
    pub const FLAGGED: &str = "\\Flagged";
    pub const DELETED: &str = "\\Deleted";
    pub const DRAFT: &str = "\\Draft";
    /// Set by the server on mail from another user of it. Such mail is
    /// encrypted before the server sees it, so nobody checked its `From:`
    /// and the sender wrote its summary.
    pub const INTERNAL: &str = "$OnyxInternal";
}

/// Base64-encoded bytes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct B64(pub Vec<u8>);

impl std::fmt::Debug for B64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "B64({} bytes)", self.0.len())
    }
}

impl From<Vec<u8>> for B64 {
    fn from(v: Vec<u8>) -> Self {
        B64(v)
    }
}

impl Serialize for B64 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use base64::Engine;
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use base64::Engine;
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map(B64)
            .map_err(serde::de::Error::custom)
    }
}

/// Argon2id parameters (mirrors `onyx_crypto::KdfParams`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

// ---------- errors ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

// ---------- auth ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloginRequest {
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloginResponse {
    pub salt: B64,
    pub kdf: Kdf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteInfo {
    pub username: String,
    /// Parameters the client should use for the new account.
    pub kdf: Kdf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignupRequest {
    pub invite_token: String,
    pub username: String,
    pub display_name: Option<String>,
    pub salt: B64,
    pub kdf: Kdf,
    pub auth_key: B64,
    /// ASCII-armored or binary OpenPGP public key with a user ID for `username`.
    pub public_key: B64,
    /// Private key sealed with the client's key-encryption key.
    pub locked_private_key: B64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub auth_key: B64,
    /// Free-form client name shown in the session list, e.g. "onyx-bridge".
    #[serde(default)]
    pub client: Option<String>,
    /// Current code from the authenticator app, if two-factor authentication
    /// is enabled. Without it the server answers 401 [`error::TOTP_REQUIRED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    /// A single-use recovery code instead of `totp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
    /// A passkey assertion instead of `totp`, answering the challenge from
    /// `POST /auth/second-factor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeyAssertion>,
}

/// Machine-readable `ApiError::error` codes clients act on.
pub mod error {
    /// Password was right, but the account needs a second factor.
    pub const TOTP_REQUIRED: &str = "totp_required";
    /// The second factor (TOTP or recovery code) was wrong.
    pub const TOTP_INVALID: &str = "totp_invalid";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    /// Bearer token for `Authorization: Bearer <token>`.
    pub token: String,
    pub account: Account,
    pub locked_private_key: B64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    /// Primary address followed by aliases.
    pub addresses: Vec<String>,
    pub public_key: B64,
    pub fingerprint: String,
    pub is_admin: bool,
    #[serde(default)]
    pub prefs: Prefs,
    /// Two-factor authentication is enabled.
    #[serde(default)]
    pub totp_enabled: bool,
    /// Number of passkeys registered as a second factor.
    #[serde(default)]
    pub passkeys: u32,
}

/// Web client preferences, stored on the server so they follow the user.
/// Every field is optional: `None` means "use the default".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefs {
    /// UI language, one of [`prefs::LANGUAGES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    /// "system", "light" or "dark".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    /// One of [`prefs::ACCENTS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    /// Compose rich text (HTML) instead of plain text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_html: Option<bool>,
    /// Seconds a sent message is held so it can be undone, one of
    /// [`prefs::UNDO_SEND`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_send: Option<u32>,
    /// Attach the account's public key to mail to outside recipients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_key: Option<bool>,
}

pub mod prefs {
    /// UI languages the web client ships (BCP 47 codes). The first is the default.
    pub const LANGUAGES: [&str; 13] = [
        "en", "nl", "de", "fr", "es", "pt", "it", "pl", "sv", "he", "yi", "zh", "ja",
    ];
    pub const THEMES: [&str; 3] = ["system", "light", "dark"];
    /// Undo-send delays in seconds (0: off). The first is the default.
    pub const UNDO_SEND: [u32; 5] = [10, 0, 5, 20, 30];
    /// Accent colour presets. The first is the default.
    pub const ACCENTS: [&str; 8] = [
        "onyx", "blue", "teal", "green", "amber", "orange", "rose", "purple",
    ];

    impl super::Prefs {
        /// Check every set field against the known values.
        pub fn validate(&self) -> Result<(), String> {
            if let Some(l) = &self.lang
                && !LANGUAGES.contains(&l.as_str())
            {
                return Err(format!("unknown language {l:?}"));
            }
            if let Some(t) = &self.theme
                && !THEMES.contains(&t.as_str())
            {
                return Err(format!("unknown theme {t:?}"));
            }
            if let Some(a) = &self.accent
                && !ACCENTS.contains(&a.as_str())
            {
                return Err(format!("unknown accent {a:?}"));
            }
            if let Some(u) = self.undo_send
                && !UNDO_SEND.contains(&u)
            {
                return Err(format!("undo_send must be one of {UNDO_SEND:?}"));
            }
            Ok(())
        }
    }
}

// ---------- two-factor authentication ----------

/// Start enrolment: a new secret, not active until confirmed with a code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSetupResponse {
    /// Base32 secret, for manual entry.
    pub secret: String,
    /// `otpauth://totp/...` URI, for the QR code.
    pub uri: String,
}

/// A second factor confirming a sensitive change: a TOTP code or a
/// recovery code in `code`, or a passkey assertion (then `code` may be
/// empty).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TotpCodeRequest {
    #[serde(default)]
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeyAssertion>,
}

impl From<&str> for TotpCodeRequest {
    fn from(code: &str) -> Self {
        Self {
            code: code.into(),
            passkey: None,
        }
    }
}

impl From<&String> for TotpCodeRequest {
    fn from(code: &String) -> Self {
        code.as_str().into()
    }
}

impl From<PasskeyAssertion> for TotpCodeRequest {
    fn from(a: PasskeyAssertion) -> Self {
        Self {
            code: String::new(),
            passkey: Some(a),
        }
    }
}

/// Fresh single-use recovery codes (shown once).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCodes {
    pub codes: Vec<String>,
}

// ---------- passkeys (WebAuthn) ----------

/// `POST /auth/webauthn/register/start`: what `navigator.credentials.create`
/// needs. Attestation "none", user verification "discouraged".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCreation {
    pub challenge: B64,
    pub rp_id: String,
    pub rp_name: String,
    /// Opaque user handle.
    pub user_id: B64,
    pub user_name: String,
    pub display_name: String,
    /// COSE algorithms, preferred first.
    pub algs: Vec<i64>,
    /// Credentials already registered (`excludeCredentials`).
    pub exclude: Vec<B64>,
}

/// `POST /auth/webauthn/register/finish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRegistration {
    pub name: String,
    pub client_data_json: B64,
    pub attestation_object: B64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRegistered {
    pub passkey: Passkey,
    /// New recovery codes, when this is the account's first second factor.
    #[serde(default)]
    pub recovery_codes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Passkey {
    pub id: i64,
    pub name: String,
    /// COSE algorithm.
    pub alg: i64,
    pub created_at: i64,
    pub last_used: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenamePasskey {
    pub name: String,
}

/// What `navigator.credentials.get` needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRequest {
    pub challenge: B64,
    pub rp_id: String,
    /// The user's credentials (`allowCredentials`).
    pub allow: Vec<B64>,
}

/// A `navigator.credentials.get` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id: B64,
    pub client_data_json: B64,
    pub authenticator_data: B64,
    pub signature: B64,
}

/// `POST /auth/second-factor` (same body as login, password checked): the
/// second factors the account accepts, with a passkey challenge if it has
/// passkeys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecondFactorOptions {
    pub totp: bool,
    #[serde(default)]
    pub passkey: Option<PasskeyRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_auth_key: B64,
    pub salt: B64,
    pub kdf: Kdf,
    pub auth_key: B64,
    pub locked_private_key: B64,
}

// ---------- keys ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyLookupResponse {
    pub email: String,
    /// Binary OpenPGP public key, if one was found.
    pub public_key: Option<B64>,
    /// True if the address is hosted on this server (mail is delivered
    /// end-to-end encrypted, no SMTP hop).
    pub internal: bool,
    /// Where the key came from: "internal", "wkd", "proton" or "none".
    pub source: String,
}

/// A correspondent's key the client learned from their mail. The server
/// cannot tell whose it is: `tag` is a keyed hash of the address and `data`
/// is encrypted to the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKeyItem {
    pub tag: String,
    pub data: B64,
}

// ---------- calendars ----------

/// Text the server may read, signed by the user's key (detached).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCard {
    pub text: String,
    pub signature: B64,
}

/// Text only the calendar's members can read, signed by the author inside
/// the encryption. The packet holding the session key is separate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCard {
    pub key_packet: B64,
    pub data: B64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarMember {
    pub email: String,
    pub permissions: u32,
    /// The passphrase of the calendar key, encrypted to the member.
    pub passphrase: B64,
    /// Signature of the owner over the passphrase and this membership.
    pub signature: B64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarData {
    /// The calendar's OpenPGP key, locked with the passphrase.
    pub key: B64,
    pub members: Vec<CalendarMember>,
    /// Name and colour.
    pub details: SealedCard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCalendar {
    /// 32 hex digits, chosen by the client.
    pub id: String,
    pub data: CalendarData,
}

/// An event, as `VEVENT` components that together make up the whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventData {
    /// When it takes place, and how it recurs.
    pub times: SignedCard,
    /// Title, description, location, organizer and attendees.
    pub details: SealedCard,
    /// Status, and what other programs added.
    pub notes: SealedCard,
    /// When to remind the user.
    pub reminders: SignedCard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEvent {
    pub id: String,
    /// None once deleted (only when asking for changes).
    pub data: Option<EventData>,
    /// Goes up with each change.
    pub modseq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsResponse {
    pub events: Vec<StoredEvent>,
    /// Pass this as `since` to get later changes.
    pub modseq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPut {
    pub id: String,
    pub data: EventData,
}

/// Changes that belong together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsRequest {
    #[serde(default)]
    pub put: Vec<EventPut>,
    #[serde(default)]
    pub delete: Vec<String>,
}

/// Most events in one [`EventsRequest`].
pub const EVENTS_PER_REQUEST: usize = 100;

// ---------- notifications ----------

/// The key a browser needs to subscribe to notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushKeyResponse {
    /// Uncompressed P-256 point, base64url. None when the server does not
    /// offer notifications.
    pub key: Option<String>,
}

/// A browser's push subscription, as `PushSubscription.toJSON()` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscribeRequest {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    /// Put the sender's address in the notification.
    #[serde(default)]
    pub show_sender: bool,
    /// What the user sees in the list of devices.
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDevice {
    pub id: String,
    pub label: String,
    pub show_sender: bool,
    pub created_at: i64,
}

// ---------- mailboxes ----------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Mailbox {
    pub id: i64,
    pub name: String,
    pub role: Option<String>,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub total: u32,
    pub unread: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateMailboxRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameMailboxRequest {
    pub name: String,
}

// ---------- messages ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageMeta {
    pub id: i64,
    pub mailbox_id: i64,
    pub uid: u32,
    pub flags: Vec<String>,
    /// Size in bytes of the *encrypted* blob.
    pub size: u64,
    /// Unix seconds.
    pub received_at: i64,
    /// Encrypted `onyx_crypto::message::Summary`.
    pub summary: B64,
    pub modseq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageList {
    pub messages: Vec<MessageMeta>,
    /// Pass as `before_uid` to fetch the next (older) page; `None` at the end.
    pub next_before_uid: Option<u32>,
}

/// Store a client-encrypted message (IMAP APPEND, drafts, sent copies).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendRequest {
    pub mailbox_id: i64,
    #[serde(default)]
    pub flags: Vec<String>,
    /// Unix seconds; defaults to now.
    #[serde(default)]
    pub received_at: Option<i64>,
    /// OpenPGP-encrypted raw RFC 5322 message.
    pub body: B64,
    /// OpenPGP-encrypted summary.
    pub summary: B64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateMessageRequest {
    /// Replace all flags.
    #[serde(default)]
    pub flags: Option<Vec<String>>,
    #[serde(default)]
    pub add_flags: Vec<String>,
    #[serde(default)]
    pub remove_flags: Vec<String>,
    /// Move to another mailbox (assigns a new UID).
    #[serde(default)]
    pub mailbox_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyMessageRequest {
    pub mailbox_id: i64,
}

// ---------- sync ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Changes {
    /// Current modseq; pass as `since` next time.
    pub modseq: i64,
    /// Messages created or updated since `since`.
    pub updated: Vec<MessageMeta>,
    /// Message ids removed since `since`.
    pub deleted: Vec<DeletedMessage>,
    /// True if any mailbox was created, renamed or deleted.
    pub mailboxes_changed: bool,
    /// True if `since` was too old; the client must do a full resync.
    #[serde(default)]
    pub reset: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeletedMessage {
    pub id: i64,
    pub mailbox_id: i64,
    pub uid: u32,
}

/// Payload of the `/events` server-sent event stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub modseq: i64,
}

// ---------- sending ----------

/// Send a message.
///
/// The client splits recipients itself:
/// * recipients hosted here get a copy encrypted to their key ([`InternalDelivery`]),
/// * everybody else gets `external.raw`, delivered over SMTP. The client
///   may already have PGP/MIME-encrypted it for recipients with WKD keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRequest {
    /// Envelope sender; must be one of the account's addresses.
    pub from: String,
    #[serde(default)]
    pub internal: Vec<InternalDelivery>,
    #[serde(default)]
    pub external: Option<ExternalDelivery>,
    /// The PGP/MIME-encrypted form for the external recipients whose keys
    /// are known, when others need `external` as well. Servers that accept
    /// it list [`FEATURE_SPLIT_DELIVERY`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_encrypted: Option<ExternalDelivery>,
    /// Copy for the sender's Sent mailbox, encrypted to the sender.
    pub sent_copy: Option<EncryptedCopy>,
    /// Hold the message until this time (unix seconds) instead of sending
    /// it now: scheduled sending, or the undo-send delay. Requires
    /// `sent_copy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDelivery {
    pub rcpt: String,
    pub copy: EncryptedCopy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCopy {
    pub body: B64,
    pub summary: B64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalDelivery {
    pub rcpts: Vec<String>,
    /// Raw RFC 5322 message (Bcc header already removed).
    pub raw: B64,
}

// ---------- password-protected mail to outside recipients ----------

/// The longest a password-protected link can live, in days.
pub const EXTERNAL_MAX_DAYS: i64 = 28;

/// `POST /external`: store a password-encrypted message for people outside
/// OnyxMail. The server never sees the password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalUpload {
    /// The sender address shown on the page; one of the account's.
    pub from: String,
    /// An OpenPGP message encrypted with the password (SKESK only).
    pub ciphertext: B64,
    /// A hint for the password, shown in plaintext; never the password.
    #[serde(default)]
    pub hint: Option<String>,
    /// Unix time the link stops working (at most [`EXTERNAL_MAX_DAYS`]
    /// after it is sent).
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCreated {
    pub id: i64,
    /// The secret in the link; the server keeps only its hash.
    pub token: String,
    /// The page to open: `https://<host>/#/secure/<token>`.
    pub url: String,
    pub expires_at: i64,
}

/// A password-protected message, as its sender sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalInfo {
    pub id: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub size: i64,
    pub hint: Option<String>,
    /// When the link was first opened (on this server), if it was.
    pub opened_at: Option<i64>,
}

/// `GET /secure/{token}` (no sign-in): what the recipient's page decrypts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalOpen {
    pub ciphertext: B64,
    pub hint: Option<String>,
    pub sender: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResponse {
    pub queued_external: usize,
    pub delivered_internal: usize,
    pub sent_message: Option<MessageMeta>,
    /// The message was scheduled instead of sent.
    #[serde(default)]
    pub scheduled: Option<ScheduledItem>,
}

/// A message waiting to be sent (`GET /scheduled`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledItem {
    pub id: i64,
    pub send_at: i64,
    pub created_at: i64,
    /// The sender's copy's summary, encrypted to the sender.
    pub summary: B64,
}

/// `PATCH /scheduled/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RescheduleRequest {
    pub send_at: i64,
}

// ---------- aliases ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasRequest {
    pub address: String,
}

// ---------- contacts ----------

/// A contact as stored: see `onyx_crypto::contact`. The server reads only
/// `signed_card` (name and email addresses); the rest is encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredContact {
    pub id: i64,
    /// vCard 4.0 with UID, FN and EMAIL, signed by the owner.
    pub signed_card: String,
    pub signed_sig: B64,
    /// The other fields as a vCard, signed, then encrypted to the owner.
    pub encrypted_card: B64,
    pub encrypted_sig: B64,
    pub updated_at: i64,
}

/// Create or replace a contact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRequest {
    pub signed_card: String,
    pub signed_sig: B64,
    pub encrypted_card: B64,
    pub encrypted_sig: B64,
}

/// A sender pattern that is always accepted: `name@example.com` or `@example.com`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowRequest {
    pub pattern: String,
}

// ---------- masked email ----------

/// States of a masked address.
pub mod masked_state {
    /// Created, not used yet: becomes `enabled` on its first message, and is
    /// deleted automatically if unused for a day.
    pub const PENDING: &str = "pending";
    /// Mail is delivered.
    pub const ENABLED: &str = "enabled";
    /// Mail is accepted and filed in Trash.
    pub const DISABLED: &str = "disabled";
    /// Mail is refused; the address is never reused.
    pub const DELETED: &str = "deleted";
    pub const ALL: [&str; 4] = [PENDING, ENABLED, DISABLED, DELETED];
}

/// A masked address. `label` is an OpenPGP message to the owner holding a
/// JSON [`MaskedLabel`]; the server cannot read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedAddress {
    pub id: i64,
    pub address: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<B64>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_at: Option<i64>,
}

/// What a masked address is for (encrypted into [`MaskedAddress::label`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedLabel {
    /// The website or service, e.g. `shop.example`.
    #[serde(default)]
    pub for_domain: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewMaskedRequest {
    #[serde(default)]
    pub label: Option<B64>,
    /// `pending` (default) or `enabled`.
    #[serde(default)]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateMaskedRequest {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub label: Option<B64>,
}

// ---------- server info ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    pub domains: Vec<String>,
    /// Abilities added after 0.4.0, for clients that need to know.
    #[serde(default)]
    pub features: Vec<String>,
}

/// `POST /send` accepts `external` and `external_encrypted` together.
pub const FEATURE_SPLIT_DELIVERY: &str = "split-delivery";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        let p: PreloginResponse =
            serde_json::from_str(r#"{"salt":"aGk=","kdf":{"m_cost":1,"t_cost":2,"p_cost":3}}"#)
                .unwrap();
        assert_eq!(p.salt.0, b"hi");
        assert!(serde_json::to_string(&p).unwrap().contains("\"aGk=\""));
    }
}

// ---------------------------------------------------------------------------
// Admin API (`/admin/*`, administrators only). None of this exposes message
// content: the server cannot read it either.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminOverview {
    pub version: String,
    pub hostname: String,
    pub domains: Vec<String>,
    pub uptime_secs: i64,
    pub users: i64,
    pub active_users: i64,
    pub messages: i64,
    /// Bytes of encrypted message data.
    pub storage_bytes: i64,
    pub queue_len: i64,
    pub tls: Option<TlsStatus>,
    /// Outbound relay host, if mail is not delivered directly.
    pub relay: Option<String>,
    /// LMTP listen address, if enabled.
    pub lmtp: Option<String>,
    pub smtp_listen: Option<String>,
    pub dkim_selector: Option<String>,
    /// Two-node replication, when configured.
    #[serde(default)]
    pub replication: Option<ReplicationStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationStatus {
    /// This node, "a" or "b".
    pub node_id: String,
    pub peer_url: String,
    /// The peer answered within the last two minutes without error.
    pub connected: bool,
    /// Unix seconds we last reached the peer.
    pub last_contact: Option<i64>,
    /// Unix seconds the peer last fetched our changes.
    pub peer_pulled_at: Option<i64>,
    /// Changes made on the peer not yet applied here.
    pub behind: i64,
    /// Changes made here the peer has not applied yet.
    pub unsent: i64,
    /// Conflicts settled automatically (same name created on both nodes...).
    pub conflicts: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsStatus {
    /// "acme" or "files".
    pub source: String,
    pub names: Vec<String>,
    /// Unix seconds.
    pub expires_at: Option<i64>,
    /// ACME has not issued the first certificate yet (self-signed in use).
    pub pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: String,
    pub value: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: i64,
    pub address: String,
    pub display_name: Option<String>,
    pub is_admin: bool,
    /// "active", "invited" or "disabled".
    pub state: String,
    pub messages: i64,
    pub storage_bytes: i64,
    pub aliases: Vec<String>,
    pub created_at: i64,
    /// Two-factor authentication is enabled.
    #[serde(default)]
    pub totp: bool,
    /// Passkeys registered.
    #[serde(default)]
    pub passkeys: u32,
    /// Storage quota that applies, in bytes; None when unlimited.
    #[serde(default)]
    pub quota: Option<u64>,
    /// The user has a quota of their own (not the server default).
    #[serde(default)]
    pub quota_custom: bool,
}

/// `PUT /admin/users/{id}/quota`: bytes, 0 for unlimited, null for the
/// server default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaRequest {
    pub quota: Option<u64>,
}

/// Parse a size: a number of bytes, optionally followed by K, M, G or T
/// (powers of 1024, an optional trailing "B" or "iB" is ignored).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_uppercase();
    let s = s
        .strip_suffix("IB")
        .or_else(|| s.strip_suffix('B'))
        .unwrap_or(&s);
    let (num, mult) = match s.chars().last()? {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1 << 20),
        'G' => (&s[..s.len() - 1], 1 << 30),
        'T' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let num = num.trim();
    if let Ok(n) = num.parse::<u64>() {
        return n.checked_mul(mult);
    }
    let f: f64 = num.parse().ok()?;
    (f.is_finite() && f >= 0.0).then_some((f * mult as f64) as u64)
}

// ---------- filters ----------

/// A filter rule. Rules whose conditions only look at the envelope run on
/// the server as mail arrives; the others need the decrypted headers and
/// run in the user's client (web client or bridge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Random identifier, kept across edits.
    pub id: String,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// All conditions must match (true) or any one (false).
    #[serde(default = "yes")]
    pub match_all: bool,
    pub conditions: Vec<Condition>,
    pub actions: Vec<Action>,
    /// Do not run later rules on a message this rule matched.
    #[serde(default)]
    pub stop: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    /// One of [`filter::FIELDS`].
    pub field: String,
    /// One of [`filter::OPS`].
    pub op: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// File in the folder with this name.
    Move {
        folder: String,
    },
    MarkRead,
    /// Star it.
    Flag,
    /// Add a label (an IMAP keyword).
    Label {
        label: String,
    },
    /// Move to Trash.
    Trash,
}

/// `GET/PUT /account/client-rules`: the rules that run in the client,
/// encrypted to the user's key (the server cannot read them).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientRules {
    pub data: Option<B64>,
}

/// What the client stores (encrypted) in [`ClientRules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRuleSet {
    pub rules: Vec<Rule>,
    /// Rules run on Inbox messages received from this time on.
    pub since: i64,
}

pub mod filter {
    use super::{Action, Condition, Rule};

    /// The envelope sender (`MAIL FROM`; for mail between users, the
    /// sender's address). Known to the server.
    pub const SENDER: &str = "sender";
    /// The address the message was delivered to, as written.
    pub const RECIPIENT: &str = "recipient";
    /// The `+tag` of that address.
    pub const TAG: &str = "tag";
    /// Header fields: only the client can read them.
    pub const FROM: &str = "from";
    pub const TO_CC: &str = "to_cc";
    pub const SUBJECT: &str = "subject";
    pub const LIST_ID: &str = "list_id";
    /// "yes" or "no".
    pub const HAS_ATTACHMENT: &str = "has_attachment";
    pub const FIELDS: [&str; 8] = [
        SENDER,
        RECIPIENT,
        TAG,
        FROM,
        TO_CC,
        SUBJECT,
        LIST_ID,
        HAS_ATTACHMENT,
    ];
    pub const SERVER_FIELDS: [&str; 3] = [SENDER, RECIPIENT, TAG];

    pub const OPS: [&str; 5] = ["contains", "not_contains", "is", "starts_with", "ends_with"];

    /// Keyword set on a message that a rule with "stop" already handled,
    /// and on messages the client rules have acted on.
    pub const FILTERED: &str = "$Filtered";

    pub const MAX_RULES: usize = 200;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RunsOn {
        Server,
        Client,
    }

    /// What a rule can look at. `None`: not known where the rule runs.
    #[derive(Debug, Clone, Default)]
    pub struct Facts<'a> {
        pub sender: Option<&'a str>,
        pub recipient: Option<&'a str>,
        pub tag: Option<&'a str>,
        pub from: Option<&'a str>,
        pub to_cc: Option<Vec<&'a str>>,
        pub subject: Option<&'a str>,
        pub list_id: Option<&'a str>,
        pub has_attachment: Option<bool>,
    }

    /// What matching rules want done to a message.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Outcome {
        pub folder: Option<String>,
        pub trash: bool,
        pub add_flags: Vec<String>,
        /// A matching rule had "stop".
        pub stopped: bool,
        pub matched: bool,
    }

    fn test(op: &str, have: &str, want: &str) -> bool {
        let have = have.to_lowercase();
        let want = want.trim().to_lowercase();
        match op {
            "is" => have.trim() == want,
            "starts_with" => have.trim_start().starts_with(&want),
            "ends_with" => have.trim_end().ends_with(&want),
            "not_contains" => !have.contains(&want),
            _ => have.contains(&want),
        }
    }

    impl Condition {
        pub fn matches(&self, f: &Facts) -> bool {
            let one = |v: Option<&str>| v.is_some_and(|v| test(&self.op, v, &self.value));
            match self.field.as_str() {
                SENDER => one(f.sender),
                RECIPIENT => one(f.recipient),
                // No tag is the empty tag.
                TAG => f.recipient.is_some() && test(&self.op, f.tag.unwrap_or(""), &self.value),
                FROM => one(f.from),
                SUBJECT => one(f.subject),
                LIST_ID => one(f.list_id),
                TO_CC => match &f.to_cc {
                    // "not_contains" means: none of them contains it.
                    Some(l) if self.op == "not_contains" => {
                        l.iter().all(|v| test(&self.op, v, &self.value))
                    }
                    Some(l) => l.iter().any(|v| test(&self.op, v, &self.value)),
                    None => false,
                },
                HAS_ATTACHMENT => f.has_attachment.is_some_and(|h| {
                    let want = matches!(self.value.trim(), "yes" | "true" | "1");
                    h == want
                }),
                _ => false,
            }
        }
    }

    impl Rule {
        pub fn runs_on(&self) -> RunsOn {
            if !self.conditions.is_empty()
                && self
                    .conditions
                    .iter()
                    .all(|c| SERVER_FIELDS.contains(&c.field.as_str()))
            {
                RunsOn::Server
            } else {
                RunsOn::Client
            }
        }

        pub fn matches(&self, f: &Facts) -> bool {
            if !self.enabled || self.conditions.is_empty() {
                return false;
            }
            if self.match_all {
                self.conditions.iter().all(|c| c.matches(f))
            } else {
                self.conditions.iter().any(|c| c.matches(f))
            }
        }

        pub fn validate(&self) -> Result<(), String> {
            if self.name.chars().count() > 100 {
                return Err("rule name too long".into());
            }
            if self.conditions.is_empty() || self.conditions.len() > 20 {
                return Err(format!("{:?}: 1 to 20 conditions", self.name));
            }
            if self.actions.is_empty() || self.actions.len() > 10 {
                return Err(format!("{:?}: 1 to 10 actions", self.name));
            }
            for c in &self.conditions {
                if !FIELDS.contains(&c.field.as_str()) {
                    return Err(format!("unknown field {:?}", c.field));
                }
                if !OPS.contains(&c.op.as_str()) {
                    return Err(format!("unknown comparison {:?}", c.op));
                }
                if c.value.len() > 500 {
                    return Err("condition value too long".into());
                }
                if c.value.trim().is_empty() && c.field != TAG {
                    return Err(format!("{:?}: a condition has no value", self.name));
                }
            }
            for a in &self.actions {
                match a {
                    Action::Move { folder } if folder.trim().is_empty() || folder.len() > 200 => {
                        return Err("choose a folder".into());
                    }
                    Action::Label { label } if !valid_label(label) => {
                        return Err(format!("invalid label {label:?}"));
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }

    /// Labels are IMAP keywords: printable ASCII without spaces or
    /// special characters, not starting with `\` or `$`.
    pub fn valid_label(l: &str) -> bool {
        !l.is_empty()
            && l.len() <= 64
            && !l.starts_with('$')
            && l.bytes()
                .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
    }

    /// Apply `rules` in order to a message described by `f`.
    pub fn evaluate<'r>(rules: impl IntoIterator<Item = &'r Rule>, f: &Facts) -> Outcome {
        let mut out = Outcome::default();
        for r in rules {
            if !r.matches(f) {
                continue;
            }
            out.matched = true;
            for a in &r.actions {
                match a {
                    Action::Move { folder } => out.folder = Some(folder.clone()),
                    Action::Trash => out.trash = true,
                    Action::MarkRead => out.add_flags.push(super::flag::SEEN.into()),
                    Action::Flag => out.add_flags.push(super::flag::FLAGGED.into()),
                    Action::Label { label } => out.add_flags.push(label.clone()),
                }
            }
            if r.stop {
                out.stopped = true;
                break;
            }
        }
        out.add_flags.sort();
        out.add_flags.dedup();
        out
    }
}

/// Vacation auto-reply (`GET/PUT /account/autoreply`). Stored on the
/// server in plaintext, since the server writes the replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReply {
    pub enabled: bool,
    /// Reply only from this time on (unix seconds).
    #[serde(default)]
    pub start_at: Option<i64>,
    /// ...and until this time.
    #[serde(default)]
    pub end_at: Option<i64>,
    /// Subject of the reply; empty: "Re: " and the original subject.
    #[serde(default)]
    pub subject: String,
    pub body: String,
    /// Reply to the same sender at most once in this many days.
    #[serde(default = "autoreply_interval")]
    pub interval_days: u32,
}

fn autoreply_interval() -> u32 {
    4
}

impl Default for AutoReply {
    fn default() -> Self {
        Self {
            enabled: false,
            start_at: None,
            end_at: None,
            subject: String::new(),
            body: String::new(),
            interval_days: autoreply_interval(),
        }
    }
}

impl AutoReply {
    pub const MAX_SUBJECT: usize = 200;
    pub const MAX_BODY: usize = 10_000;

    pub fn validate(&self) -> Result<(), String> {
        if self.subject.chars().count() > Self::MAX_SUBJECT {
            return Err("the subject is too long".into());
        }
        if self.subject.contains(['\r', '\n']) {
            return Err("the subject must be one line".into());
        }
        if self.body.len() > Self::MAX_BODY {
            return Err("the message is too long".into());
        }
        if self.enabled && self.body.trim().is_empty() {
            return Err("write the message to send".into());
        }
        if !(1..=30).contains(&self.interval_days) {
            return Err("the interval must be 1 to 30 days".into());
        }
        if let (Some(a), Some(b)) = (self.start_at, self.end_at)
            && b <= a
        {
            return Err("the end must be after the start".into());
        }
        Ok(())
    }

    /// Whether replies go out at `now`.
    pub fn active_at(&self, now: i64) -> bool {
        self.enabled
            && self.start_at.is_none_or(|s| now >= s)
            && self.end_at.is_none_or(|e| now < e)
    }
}

/// `GET /account/usage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Bytes of (encrypted) mail stored.
    pub used: u64,
    /// The storage quota in bytes; None when unlimited.
    pub quota: Option<u64>,
}

/// A domain's catch-all: mail for unknown addresses on `domain` goes to `user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchAll {
    pub domain: String,
    /// The receiving user's address.
    pub user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUserRequest {
    pub address: String,
    #[serde(default)]
    pub is_admin: bool,
    /// Days the signup link stays valid (default 7).
    #[serde(default)]
    pub days: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteResponse {
    pub address: String,
    pub url: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueItem {
    pub id: i64,
    pub from: String,
    pub rcpts: Vec<String>,
    pub attempts: i64,
    pub next_attempt: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
}

// ----- DMARC reports (admin) -----

/// Query for the `/admin/dmarc/*` endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DmarcQuery {
    /// Only this domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Look back this many days (summary; default 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days: Option<i64>,
    /// Page: only entries with a smaller id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

/// Totals over the aggregate reports of a period.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcSummary {
    pub days: i64,
    pub domains: Vec<DmarcDomainStats>,
    /// One entry per day with data, oldest first.
    pub daily: Vec<DmarcDay>,
    /// Sources whose mail failed DMARC, most messages first.
    pub top_failing: Vec<DmarcSource>,
    /// Failure (RUF) reports received in the period.
    pub failures: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcDomainStats {
    pub domain: String,
    pub reports: i64,
    pub messages: i64,
    /// Messages with an aligned DKIM or SPF pass.
    pub pass: i64,
    pub fail: i64,
    pub quarantined: i64,
    pub rejected: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcDay {
    /// Unix time of 00:00 UTC.
    pub day: i64,
    pub pass: i64,
    pub fail: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcSource {
    pub source_ip: String,
    pub header_from: String,
    pub messages: i64,
}

/// One aggregate (RUA) report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcReportInfo {
    pub id: i64,
    /// Reporting organisation, e.g. `google.com`.
    pub org: String,
    pub report_id: String,
    pub domain: String,
    pub begin: i64,
    pub end: i64,
    pub messages: i64,
    pub pass: i64,
    pub fail: i64,
}

/// The policy the reporter found published.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcPolicy {
    pub adkim: String,
    pub aspf: String,
    pub p: String,
    pub sp: String,
    pub pct: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcRecord {
    pub source_ip: String,
    pub count: i64,
    /// `none`, `quarantine` or `reject`.
    pub disposition: String,
    /// Policy-evaluated (aligned) results.
    pub dkim: String,
    pub spf: String,
    pub header_from: String,
    /// The raw SPF and DKIM results the reporter saw.
    pub auth: Vec<DmarcAuth>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcAuth {
    /// `dkim` or `spf`.
    pub method: String,
    pub domain: String,
    pub result: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selector: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcReportDetail {
    pub info: DmarcReportInfo,
    /// Reporter's contact address.
    pub email: String,
    pub policy: DmarcPolicy,
    pub records: Vec<DmarcRecord>,
}

/// One failure (RUF) report: a single message that failed authentication.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmarcFailure {
    pub id: i64,
    pub received_at: i64,
    /// Who sent the report.
    pub reporter: String,
    pub domain: String,
    pub source_ip: String,
    /// `dmarc`, `dkim`, `spf`...
    pub auth_failure: String,
    pub arrival: String,
    pub mail_from: String,
    /// The `message/feedback-report` fields.
    pub report: String,
    /// Headers of the failing message (no body).
    pub headers: String,
}
