//! Encrypted message content search, done in the browser the way Proton
//! does it: the server cannot read mail, so it cannot search it either.
//!
//! - The index lives in this browser's IndexedDB (`onyx-search-<user>`),
//!   one record per message: `mailbox (i64 LE) || date (i64 LE) ||
//!   XChaCha20-Poly1305(deflate(json Doc))`, with the message id as
//!   associated data. Mailbox and date are left readable (the server knows
//!   them too) so a move rewrites 16 bytes instead of the document.
//! - The 256-bit index key is stored next to it, OpenPGP-encrypted to the
//!   user's own key: reading the index needs the private key, which only
//!   exists after login.
//! - Building is opt-in (Settings). It walks every folder newest first,
//!   decrypts each message and keeps subject, people, body text and
//!   attachment names. It can pause, and resumes where it stopped (indexed
//!   ids are skipped). Afterwards `/changes` keeps it current.
//! - Searching decrypts the whole index into memory once and scans it.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};

use js_sys::{Function, Promise, Uint8Array};
use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_client::Session;
use onyx_proto::MessageMeta;
use serde::{Deserialize, Serialize};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{IdbDatabase, IdbObjectStore, IdbRequest, IdbTransactionMode};

use crate::pure::fold;
use crate::search_core::{self, Doc, Folded, Place};
use crate::state::{Ctx, session};
use crate::util;

const DOCS: &str = "docs";
const META: &str = "meta";
/// Most results listed (the count says how many matched).
const MAX_HITS: usize = 200;

#[derive(Clone, Debug, PartialEq)]
pub enum IndexState {
    /// Not enabled on this device.
    Off,
    /// Opening and decrypting the index.
    Loading,
    Building {
        done: u32,
        total: u32,
        paused: bool,
    },
    Ready {
        count: usize,
    },
    Failed(String),
}

impl IndexState {
    /// Whether searches use the index (also while it is still being built).
    pub fn usable(&self) -> bool {
        matches!(self, Self::Building { .. } | Self::Ready { .. })
    }
}

struct Entry {
    mailbox: i64,
    date: i64,
    doc: Doc,
    folded: Folded,
}

#[derive(Default, Serialize, Deserialize)]
struct Progress {
    /// `/changes` position the index is current with (once complete).
    modseq: Option<i64>,
    /// Every folder has been walked once.
    complete: bool,
}

struct Index {
    db: IdbDatabase,
    key: [u8; 32],
    docs: HashMap<i64, Entry>,
    progress: Progress,
}

thread_local! {
    static INDEX: RefCell<Option<Index>> = const { RefCell::new(None) };
    /// Bumped to cancel whatever is running.
    static GEN: Cell<u64> = const { Cell::new(0) };
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static PAUSED: Cell<bool> = const { Cell::new(false) };
    static AGAIN: Cell<bool> = const { Cell::new(false) };
}

fn generation() -> u64 {
    GEN.with(Cell::get)
}

fn cancel() -> u64 {
    GEN.with(|g| {
        g.set(g.get() + 1);
        g.get()
    })
}

fn stopped(gen_: u64) -> bool {
    generation() != gen_ || PAUSED.with(Cell::get)
}

fn has_index() -> bool {
    INDEX.with(|ix| ix.borrow().is_some())
}

fn with_index<R>(f: impl FnOnce(&mut Index) -> R) -> Option<R> {
    INDEX.with(|ix| ix.borrow_mut().as_mut().map(f))
}

// ----- IndexedDB -----

fn js_err(e: JsValue) -> String {
    e.as_string()
        .or_else(|| {
            e.dyn_ref::<js_sys::Error>()
                .map(|e| String::from(e.message()))
        })
        .unwrap_or_else(|| "IndexedDB error".into())
}

/// Wait for an IndexedDB request.
async fn wait(req: &IdbRequest) -> Result<JsValue, String> {
    let mut fns: Option<(Function, Function)> = None;
    let p = Promise::new(&mut |res, rej| fns = Some((res, rej)));
    let (res, rej) = fns.expect("promise executor runs synchronously");
    let r = req.clone();
    let ok = Closure::<dyn FnMut()>::new(move || {
        let _ = res.call1(&JsValue::NULL, &r.result().unwrap_or(JsValue::UNDEFINED));
    });
    let r = req.clone();
    let bad = Closure::<dyn FnMut()>::new(move || {
        let msg = r
            .error()
            .ok()
            .flatten()
            .map(|e| e.message())
            .unwrap_or_else(|| "IndexedDB error".into());
        let _ = rej.call1(&JsValue::NULL, &msg.into());
    });
    req.set_onsuccess(Some(ok.as_ref().unchecked_ref()));
    req.set_onerror(Some(bad.as_ref().unchecked_ref()));
    let out = JsFuture::from(p).await.map_err(js_err);
    req.set_onsuccess(None);
    req.set_onerror(None);
    out
}

fn db_name(s: &Session) -> String {
    format!("onyx-search-{}", s.account.username)
}

async fn open_db(name: &str) -> Result<IdbDatabase, String> {
    let factory = util::window()
        .indexed_db()
        .map_err(js_err)?
        .ok_or("IndexedDB is not available")?;
    let req = factory.open_with_u32(name, 1).map_err(js_err)?;
    let r = req.clone();
    let upgrade = Closure::<dyn FnMut()>::new(move || {
        if let Ok(db) = r.result().map(JsCast::unchecked_into::<IdbDatabase>) {
            let names = db.object_store_names();
            for s in [DOCS, META] {
                if !names.contains(s) {
                    let _ = db.create_object_store(s);
                }
            }
        }
    });
    req.set_onupgradeneeded(Some(upgrade.as_ref().unchecked_ref()));
    let db = wait(&req).await;
    req.set_onupgradeneeded(None);
    Ok(db?.unchecked_into())
}

fn store(db: &IdbDatabase, name: &str, mode: IdbTransactionMode) -> Result<IdbObjectStore, String> {
    db.transaction_with_str_and_mode(name, mode)
        .and_then(|tx| tx.object_store(name))
        .map_err(js_err)
}

async fn put(db: &IdbDatabase, name: &str, key: &JsValue, val: &JsValue) -> Result<(), String> {
    let s = store(db, name, IdbTransactionMode::Readwrite)?;
    wait(&s.put_with_key(val, key).map_err(js_err)?)
        .await
        .map(drop)
}

async fn get(db: &IdbDatabase, name: &str, key: &JsValue) -> Result<JsValue, String> {
    let s = store(db, name, IdbTransactionMode::Readonly)?;
    wait(&s.get(key).map_err(js_err)?).await
}

async fn delete_key(db: &IdbDatabase, name: &str, key: &JsValue) -> Result<(), String> {
    let s = store(db, name, IdbTransactionMode::Readwrite)?;
    wait(&s.delete(key).map_err(js_err)?).await.map(drop)
}

async fn clear(db: &IdbDatabase, name: &str) -> Result<(), String> {
    let s = store(db, name, IdbTransactionMode::Readwrite)?;
    wait(&s.clear().map_err(js_err)?).await.map(drop)
}

fn bytes(v: &[u8]) -> JsValue {
    Uint8Array::from(v).into()
}

// ----- records -----

fn aad(id: i64) -> Vec<u8> {
    format!("onyx-search:{id}").into_bytes()
}

fn seal(key: &[u8; 32], id: i64, mailbox: i64, date: i64, doc: &Doc) -> Vec<u8> {
    let json = serde_json::to_vec(doc).unwrap_or_default();
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = z.write_all(&json);
    let packed = z.finish().unwrap_or_default();
    let mut out = Vec::with_capacity(16 + packed.len() + 64);
    out.extend_from_slice(&mailbox.to_le_bytes());
    out.extend_from_slice(&date.to_le_bytes());
    out.extend_from_slice(&onyx_crypto::lock::seal(key, &packed, &aad(id)));
    out
}

fn open(key: &[u8; 32], id: i64, rec: &[u8]) -> Option<Entry> {
    let mailbox = i64::from_le_bytes(rec.get(..8)?.try_into().ok()?);
    let date = i64::from_le_bytes(rec.get(8..16)?.try_into().ok()?);
    let packed = onyx_crypto::lock::open(key, &rec[16..], &aad(id)).ok()?;
    let mut json = Vec::new();
    flate2::read::DeflateDecoder::new(&packed[..])
        .read_to_end(&mut json)
        .ok()?;
    let doc: Doc = serde_json::from_slice(&json).ok()?;
    Some(Entry {
        mailbox,
        date,
        folded: Folded::new(&doc),
        doc,
    })
}

fn random_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    util::window()
        .crypto()
        .and_then(|c| c.get_random_values_with_u8_array(&mut key))
        .map_err(js_err)?;
    Ok(key)
}

async fn save_progress(db: &IdbDatabase, p: &Progress) -> Result<(), String> {
    let json = serde_json::to_string(p).unwrap_or_default();
    put(db, META, &"progress".into(), &json.into()).await
}

/// Open this user's index, if they enabled it on this device.
async fn load(s: &Session) -> Result<Option<Index>, String> {
    let db = open_db(&db_name(s)).await?;
    let wrapped = get(&db, META, &"key".into()).await?;
    if wrapped.is_undefined() {
        db.close();
        return Ok(None);
    }
    let wrapped = Uint8Array::new(&wrapped).to_vec();
    let key: [u8; 32] = onyx_crypto::message::decrypt(s.private_key(), &wrapped)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("the search index key cannot be decrypted")?;
    let progress = get(&db, META, &"progress".into())
        .await?
        .as_string()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    // Keys and values in one transaction, so they line up.
    let st = store(&db, DOCS, IdbTransactionMode::Readonly)?;
    let keys = st.get_all_keys().map_err(js_err)?;
    let vals = st.get_all().map_err(js_err)?;
    let (keys, vals) = (wait(&keys).await?, wait(&vals).await?);
    let (keys, vals) = (js_sys::Array::from(&keys), js_sys::Array::from(&vals));
    let mut docs = HashMap::with_capacity(keys.length() as usize);
    for (k, v) in keys.iter().zip(vals.iter()) {
        let Some(id) = k.as_f64().map(|f| f as i64) else {
            continue;
        };
        if let Some(e) = open(&key, id, &Uint8Array::new(&v).to_vec()) {
            docs.insert(id, e);
        }
    }
    Ok(Some(Index {
        db,
        key,
        docs,
        progress,
    }))
}

// ----- building and keeping current -----

async fn build_doc(s: &Session, meta: &MessageMeta) -> Option<Doc> {
    let raw = s.fetch_raw(meta.id).await.ok()?;
    let decrypt = |ct: &[u8]| onyx_crypto::message::decrypt(s.private_key(), ct).ok();
    let p = crate::message::parse(raw, meta.received_at, &decrypt);
    let text = if p.text.trim().is_empty() {
        p.html
            .as_deref()
            .map(onyx_client::html::to_text)
            .unwrap_or_default()
    } else {
        p.text.clone()
    };
    Some(Doc {
        subject: p.subject,
        from: p.from,
        to: p.to,
        cc: p.cc,
        body: search_core::clean_body(&text),
        attachments: p.attachments.iter().map(|a| a.name.clone()).collect(),
    })
}

async fn index_one(ctx: Ctx, s: &Session, meta: &MessageMeta) -> Result<(), String> {
    let Some(doc) = build_doc(s, meta).await else {
        return Ok(()); // deleted meanwhile, or unreadable: skip
    };
    let Some((db, rec)) = with_index(|ix| {
        (
            ix.db.clone(),
            seal(&ix.key, meta.id, meta.mailbox_id, meta.received_at, &doc),
        )
    }) else {
        return Ok(());
    };
    put(&db, DOCS, &(meta.id as f64).into(), &bytes(&rec)).await?;
    with_index(|ix| {
        ix.docs.insert(
            meta.id,
            Entry {
                mailbox: meta.mailbox_id,
                date: meta.received_at,
                folded: Folded::new(&doc),
                doc,
            },
        )
    });
    ctx.search_rev.update(|r| *r += 1);
    Ok(())
}

/// A message moved: rewrite only the readable mailbox prefix.
async fn move_one(ctx: Ctx, id: i64, mailbox: i64) -> Result<(), String> {
    let Some(db) = with_index(|ix| ix.db.clone()) else {
        return Ok(());
    };
    let rec = get(&db, DOCS, &(id as f64).into()).await?;
    if rec.is_undefined() {
        return Ok(());
    }
    let mut rec = Uint8Array::new(&rec).to_vec();
    if rec.len() < 16 {
        return Ok(());
    }
    rec[..8].copy_from_slice(&mailbox.to_le_bytes());
    put(&db, DOCS, &(id as f64).into(), &bytes(&rec)).await?;
    with_index(|ix| {
        if let Some(e) = ix.docs.get_mut(&id) {
            e.mailbox = mailbox;
        }
    });
    ctx.search_rev.update(|r| *r += 1);
    Ok(())
}

async fn remove_one(ctx: Ctx, id: i64) -> Result<(), String> {
    let Some(db) = with_index(|ix| ix.db.clone()) else {
        return Ok(());
    };
    delete_key(&db, DOCS, &(id as f64).into()).await?;
    with_index(|ix| ix.docs.remove(&id));
    ctx.search_rev.update(|r| *r += 1);
    Ok(())
}

/// Bring one message's record in line with its metadata.
async fn apply(ctx: Ctx, s: &Session, meta: &MessageMeta) -> Result<bool, String> {
    match with_index(|ix| ix.docs.get(&meta.id).map(|e| e.mailbox)).flatten() {
        Some(mb) if mb == meta.mailbox_id => Ok(false),
        Some(_) => move_one(ctx, meta.id, meta.mailbox_id).await.map(|_| false),
        None => index_one(ctx, s, meta).await.map(|_| true),
    }
}

fn publish(ctx: Ctx) {
    let state = INDEX.with(|ix| {
        ix.borrow().as_ref().map(|ix| {
            if ix.progress.complete {
                IndexState::Ready {
                    count: ix.docs.len(),
                }
            } else {
                IndexState::Building {
                    done: ix.docs.len() as u32,
                    total: 0,
                    paused: PAUSED.with(Cell::get),
                }
            }
        })
    });
    match state {
        // Keep the walk's total while paused.
        Some(IndexState::Building { done, paused, .. }) => {
            let total = match ctx.search_state.get_untracked() {
                IndexState::Building { total, .. } => total.max(done),
                _ => done,
            };
            ctx.search_state.set(IndexState::Building {
                done,
                total,
                paused,
            });
        }
        Some(s) => ctx.search_state.set(s),
        None => ctx.search_state.set(IndexState::Off),
    }
}

/// Visit every message once: index what is missing, fix moves, drop what
/// is gone. Returns false if it was stopped before the end.
async fn walk(ctx: Ctx, s: &Session, gen_: u64) -> Result<bool, String> {
    let api = |e: onyx_client::Error| e.to_string();
    let start = s.changes(i64::MAX).await.map_err(api)?.modseq;
    let boxes = s.mailboxes().await.map_err(api)?;
    let total: u32 = boxes.iter().map(|b| b.total).sum();
    let mut seen = HashSet::new();
    let mut done = 0u32;
    let mut fresh = 0u32;
    for b in &boxes {
        let mut before = None;
        loop {
            let page = s.list_messages(b.id, before, 100).await.map_err(api)?;
            for meta in &page.messages {
                if stopped(gen_) {
                    return Ok(false);
                }
                seen.insert(meta.id);
                done += 1;
                if apply(ctx, s, meta).await? {
                    fresh += 1;
                    // Leave the page responsive while decrypting.
                    util::sleep(if fresh.is_multiple_of(10) { 60 } else { 5 }).await;
                }
                if done.is_multiple_of(5) || done == total {
                    ctx.search_state.set(IndexState::Building {
                        done,
                        total: total.max(done),
                        paused: false,
                    });
                }
            }
            match page.next_before_uid {
                Some(uid) => before = Some(uid),
                None => break,
            }
        }
    }
    let stale: Vec<i64> = with_index(|ix| {
        ix.docs
            .keys()
            .filter(|k| !seen.contains(k))
            .copied()
            .collect()
    })
    .unwrap_or_default();
    for id in stale {
        remove_one(ctx, id).await?;
    }
    let Some(db) = with_index(|ix| {
        ix.progress = Progress {
            modseq: Some(start),
            complete: true,
        };
        ix.db.clone()
    }) else {
        return Ok(false);
    };
    save_progress(
        &db,
        &Progress {
            modseq: Some(start),
            complete: true,
        },
    )
    .await?;
    Ok(true)
}

/// Apply what changed since the index was last current.
async fn sync(ctx: Ctx, s: &Session, gen_: u64) -> Result<(), String> {
    let Some(Some(since)) = with_index(|ix| ix.progress.modseq) else {
        return Ok(());
    };
    let ch = s.changes(since).await.map_err(|e| e.to_string())?;
    if ch.reset {
        // Too far behind for /changes: walk everything again.
        with_index(|ix| ix.progress.complete = false);
        AGAIN.with(|a| a.set(true));
        return Ok(());
    }
    for meta in &ch.updated {
        if stopped(gen_) {
            return Ok(());
        }
        apply(ctx, s, meta).await?;
    }
    for d in &ch.deleted {
        remove_one(ctx, d.id).await?;
    }
    if let Some(db) = with_index(|ix| {
        ix.progress.modseq = Some(ch.modseq);
        ix.db.clone()
    }) {
        let p = Progress {
            modseq: Some(ch.modseq),
            complete: true,
        };
        save_progress(&db, &p).await?;
    }
    Ok(())
}

async fn run(ctx: Ctx) {
    if RUNNING.with(|r| r.replace(true)) {
        AGAIN.with(|a| a.set(true));
        return;
    }
    let gen_ = generation();
    loop {
        let Some(s) = session() else { break };
        let complete = with_index(|ix| ix.progress.complete).unwrap_or(true);
        let res = if complete {
            sync(ctx, &s, gen_).await
        } else {
            // A full walk is followed by a sync for what arrived meanwhile.
            walk(ctx, &s, gen_)
                .await
                .map(|full| AGAIN.with(|a| a.set(a.get() || full)))
        };
        if let Err(e) = res {
            if generation() == gen_ {
                ctx.search_state.set(IndexState::Failed(e));
            }
            AGAIN.with(|a| a.set(false));
            RUNNING.with(|r| r.set(false));
            return;
        }
        if stopped(gen_) || !AGAIN.with(|a| a.replace(false)) {
            break;
        }
    }
    RUNNING.with(|r| r.set(false));
    if generation() == gen_ {
        publish(ctx);
    }
}

// ----- public interface -----

/// After login: pick up this device's index, if enabled.
pub fn start(ctx: Ctx) {
    let Some(s) = session() else { return };
    let gen_ = cancel();
    PAUSED.with(|p| p.set(false));
    ctx.search_state.set(IndexState::Loading);
    spawn_local(async move {
        match load(&s).await {
            _ if generation() != gen_ => {}
            Ok(Some(ix)) => {
                INDEX.with(|cell| *cell.borrow_mut() = Some(ix));
                publish(ctx);
                ctx.search_rev.update(|r| *r += 1);
                run(ctx).await;
            }
            Ok(None) => ctx.search_state.set(IndexState::Off),
            Err(e) => ctx.search_state.set(IndexState::Failed(e)),
        }
    });
}

/// Turn content search on for this device and start building.
pub fn enable(ctx: Ctx) {
    let Some(s) = session() else { return };
    cancel();
    PAUSED.with(|p| p.set(false));
    ctx.search_state.set(IndexState::Building {
        done: 0,
        total: 0,
        paused: false,
    });
    spawn_local(async move {
        let res: Result<(), String> = async {
            let key = random_key()?;
            let wrapped = onyx_crypto::message::encrypt(&[&s.public_key()], &key)
                .map_err(|e| e.to_string())?;
            let db = open_db(&db_name(&s)).await?;
            clear(&db, DOCS).await?;
            clear(&db, META).await?;
            put(&db, META, &"key".into(), &bytes(&wrapped)).await?;
            save_progress(&db, &Progress::default()).await?;
            INDEX.with(|cell| {
                *cell.borrow_mut() = Some(Index {
                    db,
                    key,
                    docs: HashMap::new(),
                    progress: Progress::default(),
                })
            });
            Ok(())
        }
        .await;
        match res {
            Ok(()) => run(ctx).await,
            Err(e) => ctx.search_state.set(IndexState::Failed(e)),
        }
    });
}

pub fn pause(ctx: Ctx) {
    PAUSED.with(|p| p.set(true));
    if let IndexState::Building { done, total, .. } = ctx.search_state.get_untracked() {
        ctx.search_state.set(IndexState::Building {
            done,
            total,
            paused: true,
        });
    }
}

pub fn resume(ctx: Ctx) {
    PAUSED.with(|p| p.set(false));
    if has_index() {
        spawn_local(run(ctx));
    }
}

/// Delete this device's index and turn content search off.
pub fn delete(ctx: Ctx) {
    cancel();
    let Some(s) = session() else { return };
    if let Some(ix) = INDEX.with(|cell| cell.borrow_mut().take()) {
        ix.db.close();
    }
    ctx.search_state.set(IndexState::Off);
    ctx.search_rev.update(|r| *r += 1);
    if let Some(f) = util::window().indexed_db().ok().flatten() {
        let _ = f.delete_database(&db_name(&s));
    }
}

/// Logout: forget the key and the decrypted index (the encrypted copy stays).
pub fn stop(ctx: Ctx) {
    cancel();
    PAUSED.with(|p| p.set(false));
    if let Some(ix) = INDEX.with(|cell| cell.borrow_mut().take()) {
        ix.db.close();
    }
    ctx.search_state.set(IndexState::Off);
}

/// The account changed on the server.
pub fn sync_soon(ctx: Ctx) {
    if has_index() && !PAUSED.with(Cell::get) {
        spawn_local(run(ctx));
    }
}

#[derive(Clone, PartialEq)]
pub struct Hit {
    pub id: i64,
    pub mailbox: i64,
    pub date: i64,
    pub subject: String,
    pub from: String,
    pub has_attachments: bool,
    pub snippet: Vec<(String, bool)>,
}

/// Matching messages, newest first, and how many matched in all.
pub fn search(ctx: &Ctx, text: &str) -> (Vec<Hit>, usize) {
    let q = search_core::parse_query(text);
    if q.is_empty() {
        return (Vec::new(), 0);
    }
    let folders: HashMap<i64, Vec<String>> = ctx.mailboxes.with_untracked(|m| {
        m.iter()
            .map(|b| {
                let mut names = vec![fold(&b.name)];
                names.extend(b.role.as_deref().map(fold));
                (b.id, names)
            })
            .collect()
    });
    let words = q.highlights();
    INDEX.with(|ix| {
        let ix = ix.borrow();
        let Some(ix) = ix.as_ref() else {
            return (Vec::new(), 0);
        };
        let mut hits: Vec<(&i64, &Entry)> = ix
            .docs
            .iter()
            .filter(|(_, e)| {
                let place = Place {
                    date: e.date,
                    folder: folders.get(&e.mailbox).map_or(&[], Vec::as_slice),
                };
                search_core::matches(&q, &e.folded, !e.doc.attachments.is_empty(), &place)
            })
            .collect();
        hits.sort_by_key(|(id, e)| (std::cmp::Reverse(e.date), std::cmp::Reverse(**id)));
        let total = hits.len();
        let list = hits
            .into_iter()
            .take(MAX_HITS)
            .map(|(id, e)| Hit {
                id: *id,
                mailbox: e.mailbox,
                date: e.date,
                subject: e.doc.subject.clone(),
                from: e.doc.from.clone(),
                has_attachments: !e.doc.attachments.is_empty(),
                snippet: search_core::snippet(&e.doc.body, &words, 160),
            })
            .collect();
        (list, total)
    })
}
