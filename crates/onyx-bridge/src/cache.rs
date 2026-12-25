//! Per-account mirror of mailbox metadata, kept in sync with the server via
//! the `/changes` API and the `/events` stream. Summaries are decrypted once
//! and kept (sealed) on disk so the bridge starts quickly.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use onyx_client::{Learned, Session};
use onyx_crypto::message::Summary;
use onyx_crypto::pgpmail;
use onyx_proto::{Mailbox, MessageMeta, flag, role};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, MutexGuard, RwLock, watch};

use crate::dav::store::Store;
use crate::vault::Vault;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Msg {
    pub id: i64,
    pub uid: u32,
    pub flags: Vec<String>,
    pub received_at: i64,
    pub summary: Summary,
    /// Raw header block, cached after the first download.
    #[serde(default)]
    pub header: Option<Vec<u8>>,
    /// Exact size of the decrypted message, once known.
    #[serde(default)]
    pub raw_size: Option<u64>,
    /// Size of the encrypted blob (used as an estimate before download).
    pub enc_size: u64,
}

impl Msg {
    pub fn has_flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x.eq_ignore_ascii_case(f))
    }
}

/// Bumped when messages are presented differently, so that sizes and headers
/// remembered from an older version are not used. 1: OpenPGP mail is served
/// decrypted.
const FORM: u32 = 1;

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    /// How `header` and `raw_size` were made; see [`FORM`].
    #[serde(default)]
    pub form: u32,
    pub modseq: i64,
    pub mailboxes: Vec<Mailbox>,
    /// mailbox id -> uid -> message
    pub msgs: HashMap<i64, BTreeMap<u32, Msg>>,
}

impl State {
    pub fn mailbox(&self, id: i64) -> Option<&Mailbox> {
        self.mailboxes.iter().find(|m| m.id == id)
    }

    pub fn mailbox_by_name(&self, name: &str) -> Option<&Mailbox> {
        if name.eq_ignore_ascii_case("INBOX") {
            return self
                .mailboxes
                .iter()
                .find(|m| m.role.as_deref() == Some(onyx_proto::role::INBOX));
        }
        self.mailboxes.iter().find(|m| m.name == name)
    }

    pub fn by_id(&self, id: i64) -> Option<(i64, &Msg)> {
        self.msgs
            .iter()
            .find_map(|(mb, m)| m.values().find(|x| x.id == id).map(|x| (*mb, x)))
    }

    fn upsert(&mut self, mailbox_id: i64, msg: Msg) {
        // A message id lives in exactly one mailbox; drop stale copies.
        for (mb, map) in self.msgs.iter_mut() {
            if *mb != mailbox_id {
                map.retain(|_, m| m.id != msg.id);
            }
        }
        let map = self.msgs.entry(mailbox_id).or_default();
        if let Some(old) = map.get(&msg.uid)
            && old.id == msg.id
        {
            let mut msg = msg;
            msg.header = msg.header.or_else(|| old.header.clone());
            msg.raw_size = msg.raw_size.or(old.raw_size);
            map.insert(msg.uid, msg);
            return;
        }
        map.insert(msg.uid, msg);
    }
}

/// Decrypted message bodies, bounded by total size.
struct BodyCache {
    budget: usize,
    used: usize,
    order: VecDeque<i64>,
    map: HashMap<i64, Arc<Vec<u8>>>,
}

impl BodyCache {
    fn get(&mut self, id: i64) -> Option<Arc<Vec<u8>>> {
        let v = self.map.get(&id).cloned()?;
        self.order.retain(|x| *x != id);
        self.order.push_back(id);
        Some(v)
    }

    fn put(&mut self, id: i64, data: Arc<Vec<u8>>) {
        if data.len() > self.budget / 2 {
            return;
        }
        self.used += data.len();
        if let Some(old) = self.map.insert(id, data) {
            self.used -= old.len();
            self.order.retain(|x| *x != id);
        }
        self.order.push_back(id);
        while self.used > self.budget {
            let Some(victim) = self.order.pop_front() else {
                break;
            };
            if let Some(v) = self.map.remove(&victim) {
                self.used -= v.len();
            }
        }
    }
}

pub struct Account {
    pub session: Session,
    pub bridge_password: String,
    pub state: RwLock<State>,
    /// Bumped after every applied change (IMAP IDLE waits on this).
    pub changed: watch::Sender<u64>,
    bodies: std::sync::Mutex<BodyCache>,
    sync_lock: Mutex<()>,
    vault: Arc<Vault>,
    dirty: std::sync::atomic::AtomicBool,
    /// Contacts and calendars, when apps may ask for them.
    pub dav: RwLock<Store>,
    dav_on: std::sync::atomic::AtomicBool,
    dav_dirty: std::sync::atomic::AtomicBool,
    dav_lock: Mutex<()>,
}

impl Account {
    pub fn new(session: Session, bridge_password: String, vault: Arc<Vault>) -> Arc<Self> {
        let state = Self::load_snapshot(&vault, &session.account.username).unwrap_or_default();
        Arc::new(Self {
            session,
            bridge_password,
            state: RwLock::new(state),
            changed: watch::channel(0).0,
            bodies: std::sync::Mutex::new(BodyCache {
                budget: 64 << 20,
                used: 0,
                order: VecDeque::new(),
                map: HashMap::new(),
            }),
            sync_lock: Mutex::new(()),
            vault,
            dirty: false.into(),
            dav: RwLock::new(Store::new()),
            dav_on: false.into(),
            dav_dirty: false.into(),
            dav_lock: Mutex::new(()),
        })
    }

    pub fn address(&self) -> &str {
        &self.session.account.username
    }

    fn label(addr: &str) -> String {
        format!("cache:{addr}")
    }

    fn load_snapshot(vault: &Vault, addr: &str) -> Option<State> {
        let data = vault
            .read_sealed(&vault.cache_path(addr), &Self::label(addr))
            .ok()?;
        let mut st: State = serde_json::from_slice(&data).ok()?;
        if st.form != FORM {
            st.form = FORM;
            for m in st.msgs.values_mut().flat_map(|m| m.values_mut()) {
                m.header = None;
                m.raw_size = None;
            }
        }
        Some(st)
    }

    pub async fn save_snapshot(&self) {
        self.save_dav().await;
        if !self.dirty.swap(false, SeqCst) {
            return;
        }
        let data = {
            let st = self.state.read().await;
            serde_json::to_vec(&*st)
        };
        if let Ok(data) = data {
            let path = self.vault.cache_path(self.address());
            if let Err(e) = self
                .vault
                .write_sealed(&path, &data, &Self::label(self.address()))
            {
                tracing::warn!("saving cache: {e}");
            }
        }
    }

    fn dav_label(addr: &str) -> String {
        format!("dav:{addr}")
    }

    /// Start keeping contacts and calendars, from the copy on disk if there
    /// is one.
    pub async fn enable_dav(&self) {
        let addr = self.address();
        let old = self
            .vault
            .read_sealed(&self.vault.dav_path(addr), &Self::dav_label(addr))
            .ok()
            .and_then(|d| serde_json::from_slice::<Store>(&d).ok())
            .and_then(Store::resume);
        if let Some(s) = old {
            *self.dav.write().await = s;
        }
        self.dav_on.store(true, SeqCst);
    }

    /// Bring contacts and calendars up to date.
    pub async fn sync_dav(&self) -> onyx_client::Result<()> {
        if !self.dav_on.load(SeqCst) {
            return Ok(());
        }
        self.sync_dav_locked(&self.lock_dav().await).await
    }

    /// Held while contacts or calendars change: a sync works on a copy, and
    /// would undo what happens meanwhile.
    pub async fn lock_dav(&self) -> MutexGuard<'_, ()> {
        self.dav_lock.lock().await
    }

    pub async fn sync_dav_locked(&self, _: &MutexGuard<'_, ()>) -> onyx_client::Result<()> {
        let modseq = self.session.changes(i64::MAX).await?.modseq;
        // Work on a copy, so that apps get answers meanwhile.
        let old = self.dav.read().await;
        // (The keys of the calendars are not in the copy on disk.)
        if old.is_loaded() && old.modseq() == modseq && old.is_open() {
            return Ok(());
        }
        let mut new = old.clone();
        drop(old);
        new.sync(&self.session, modseq).await?;
        *self.dav.write().await = new;
        self.dav_changed();
        Ok(())
    }

    /// Have the copy on disk renewed.
    pub fn dav_changed(&self) {
        self.dav_dirty.store(true, SeqCst);
    }

    async fn save_dav(&self) {
        if !self.dav_dirty.swap(false, SeqCst) {
            return;
        }
        let data = serde_json::to_vec(&*self.dav.read().await);
        let addr = self.address();
        let path = self.vault.dav_path(addr);
        if let Ok(data) = data
            && let Err(e) = self
                .vault
                .write_sealed(&path, &data, &Self::dav_label(addr))
        {
            tracing::warn!("saving contacts and calendars: {e}");
        }
    }

    fn notify(&self) {
        self.dirty.store(true, SeqCst);
        self.changed.send_modify(|v| *v += 1);
    }

    fn to_msg(&self, m: &MessageMeta) -> Msg {
        let summary = self.session.decrypt_summary(m).unwrap_or_else(|e| Summary {
            subject: format!("(cannot decrypt: {e})"),
            ..Default::default()
        });
        Msg {
            id: m.id,
            uid: m.uid,
            flags: m.flags.clone(),
            received_at: m.received_at,
            summary,
            header: None,
            raw_size: None,
            enc_size: m.size,
        }
    }

    /// Bring the local state up to date with the server.
    pub async fn sync(&self) -> onyx_client::Result<()> {
        let _guard = self.sync_lock.lock().await;
        let since = self.state.read().await.modseq;
        let ch = if since > 0 {
            Some(self.session.changes(since).await?)
        } else {
            None
        };
        match ch {
            Some(ch) if !ch.reset => {
                if ch.updated.is_empty()
                    && ch.deleted.is_empty()
                    && !ch.mailboxes_changed
                    && ch.modseq == since
                {
                    return Ok(());
                }
                let mailboxes = if ch.mailboxes_changed {
                    Some(self.session.mailboxes().await?)
                } else {
                    None
                };
                let decrypted: Vec<(i64, Msg)> = ch
                    .updated
                    .iter()
                    .map(|m| (m.mailbox_id, self.to_msg(m)))
                    .collect();
                let mut st = self.state.write().await;
                for d in &ch.deleted {
                    if let Some(map) = st.msgs.get_mut(&d.mailbox_id)
                        && map.get(&d.uid).is_some_and(|m| m.id == d.id)
                    {
                        map.remove(&d.uid);
                    }
                }
                for (mb, msg) in decrypted {
                    st.upsert(mb, msg);
                }
                if let Some(mbs) = mailboxes {
                    st.msgs.retain(|id, _| mbs.iter().any(|m| m.id == *id));
                    st.mailboxes = mbs;
                }
                // uid_next/counters may have moved: refresh cheaply.
                if let Ok(mbs) = self.session.mailboxes().await {
                    st.mailboxes = mbs;
                }
                st.modseq = ch.modseq;
            }
            _ => self.full_sync().await?,
        }
        self.notify();
        Ok(())
    }

    async fn full_sync(&self) -> onyx_client::Result<()> {
        tracing::info!(account = self.address(), "full synchronisation");
        // Learn the current modseq first so no change can slip through.
        let modseq = self.session.changes(i64::MAX).await?.modseq;
        let mailboxes = self.session.mailboxes().await?;
        let old = std::mem::take(&mut *self.state.write().await);
        let mut st = State {
            form: FORM,
            modseq,
            mailboxes: mailboxes.clone(),
            msgs: HashMap::new(),
        };
        for mb in &mailboxes {
            let mut before = None;
            loop {
                let page = self.session.list_messages(mb.id, before, 500).await?;
                for m in &page.messages {
                    // Re-use decrypted data from the previous state where possible.
                    let prev = old
                        .msgs
                        .get(&mb.id)
                        .and_then(|map| map.get(&m.uid))
                        .filter(|p| p.id == m.id);
                    let msg = match prev {
                        Some(p) => Msg {
                            flags: m.flags.clone(),
                            ..p.clone()
                        },
                        None => self.to_msg(m),
                    };
                    st.msgs.entry(mb.id).or_default().insert(m.uid, msg);
                }
                match page.next_before_uid {
                    Some(b) => before = Some(b),
                    None => break,
                }
            }
        }
        *self.state.write().await = st;
        Ok(())
    }

    /// Remember the sender's key for answers, if the message may be trusted
    /// to carry it (see `Session::learn_key`).
    async fn learn(&self, id: i64, raw: &[u8], opened: &pgpmail::Opened) {
        let received_at = {
            let st = self.state.read().await;
            let Some((mb, m)) = st.by_id(id) else { return };
            let role = st.mailbox(mb).and_then(|b| b.role.as_deref());
            if m.summary.auth_results.as_deref() != Some("pass")
                || m.has_flag(flag::INTERNAL)
                || matches!(role, Some(role::SPAM | role::TRASH))
            {
                return;
            }
            m.received_at
        };
        match self.session.learn_key(raw, opened, received_at).await {
            Ok(Some(Learned::Changed(old))) => tracing::warn!(
                account = self.address(),
                "a correspondent uses a new key (the old one was {old})"
            ),
            Ok(_) => {}
            Err(e) => tracing::debug!(account = self.address(), "learning a key: {e}"),
        }
    }

    /// Decrypted raw message, from cache or server. Also records header/size.
    /// Mail the sender encrypted or signed with OpenPGP is served decrypted,
    /// with the result of the signature check in a header.
    pub async fn raw(&self, id: i64) -> onyx_client::Result<Arc<Vec<u8>>> {
        if let Some(b) = self.bodies.lock().unwrap().get(id) {
            return Ok(b);
        }
        let raw = self.session.fetch_raw(id).await?;
        let opened = self.session.open_mail(&raw).await;
        self.learn(id, &raw, &opened).await;
        let raw = Arc::new(pgpmail::plain_form(&raw, &opened));
        self.bodies.lock().unwrap().put(id, raw.clone());
        let header = raw[..onyx_crypto::mime::find_header_end(&raw)].to_vec();
        let mut st = self.state.write().await;
        for map in st.msgs.values_mut() {
            if let Some(m) = map.values_mut().find(|m| m.id == id) {
                if m.header.is_none() {
                    m.header = Some(header);
                    m.raw_size = Some(raw.len() as u64);
                    self.dirty.store(true, SeqCst);
                }
                break;
            }
        }
        Ok(raw)
    }

    /// Run the user's header filter rules on new Inbox mail (the server
    /// cannot read headers, so a client has to).
    async fn apply_rules(&self) {
        match self.session.apply_client_rules(None).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::info!(
                    account = self.address(),
                    "filter rules moved or marked {n} messages"
                );
                if let Err(e) = self.sync().await {
                    tracing::warn!(account = self.address(), "sync failed: {e}");
                }
            }
            Err(e) => tracing::warn!(account = self.address(), "filter rules: {e}"),
        }
    }

    async fn follow_dav(&self) {
        if let Err(e) = self.sync_dav().await {
            tracing::warn!(account = self.address(), "contacts and calendars: {e}");
        }
    }

    /// Background task: follow the server's event stream, syncing on change.
    pub async fn run_sync_loop(self: Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if let Err(e) = me.sync().await {
                    tracing::warn!(account = me.address(), "periodic sync failed: {e}");
                }
                me.apply_rules().await;
                me.follow_dav().await;
                me.save_snapshot().await;
            }
        });
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .build()
            .expect("http client");
        loop {
            match http
                .get(self.session.events_url())
                .header("accept", "text/event-stream")
                .send()
                .await
            {
                Ok(mut resp) if resp.status().is_success() => {
                    let mut buf = Vec::new();
                    // Stop on close, error, or no keep-alive for 90s.
                    while let Ok(Ok(Some(chunk))) =
                        tokio::time::timeout(Duration::from_secs(90), resp.chunk()).await
                    {
                        {
                            buf.extend_from_slice(&chunk);
                            let mut saw_event = false;
                            while let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                                let ev: Vec<u8> = buf.drain(..pos + 2).collect();
                                saw_event |= ev.windows(5).any(|w| w == b"data:");
                            }
                            if saw_event {
                                match self.sync().await {
                                    Ok(()) => {
                                        self.apply_rules().await;
                                        self.follow_dav().await;
                                    }
                                    Err(e) => {
                                        tracing::warn!(account = self.address(), "sync failed: {e}")
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
                    tracing::error!(
                        account = self.address(),
                        "session expired or revoked; run `onyx-bridge login` again"
                    );
                    tokio::time::sleep(Duration::from_secs(300)).await;
                }
                Ok(resp) => tracing::warn!(
                    account = self.address(),
                    "event stream: HTTP {}",
                    resp.status()
                ),
                Err(e) => tracing::warn!(account = self.address(), "event stream: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
