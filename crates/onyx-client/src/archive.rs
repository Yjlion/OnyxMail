//! Export and import of a whole account: for backups, and for moving to or
//! from another server.
//!
//! An export is one or more zip files ("volumes"), each complete in itself:
//!
//! ```text
//! manifest.json      what is inside: folders, and dates and flags for .eml
//! mail/Inbox.mbox    one mbox per folder (mboxrd), or
//! mail/Inbox/1.eml   one file per message
//! contacts.vcf
//! calendars/*.ics
//! ```
//!
//! With a password each volume is an OpenPGP message (`.zip.pgp`). Import
//! takes these files, but also mbox, .eml, .vcf and zip files made by other
//! programs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read, Seek, Write};

use futures_util::StreamExt;
use onyx_calendar::Event;
use onyx_calendar::event::{name_and_color, to_ics_named};
use onyx_crypto::message::{self, Summary};
use onyx_crypto::mime;
use onyx_proto::{Mailbox, flag, role};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;

use crate::calendar::CalendarInfo;
use crate::{Contact, Error, Result, Session};

/// Messages fetched or stored at the same time.
const PARALLEL: usize = 6;
/// Largest single file read from an archive into memory (not mbox files,
/// which are read in pieces).
const MAX_ENTRY: u64 = 256 * 1024 * 1024;

// ---------- mbox ----------

/// Headers that carry flags in an mbox file. They are written on export,
/// and taken out again (never trusted from the message itself).
fn is_flag_header(name: &str) -> bool {
    matches!(
        name,
        "status" | "x-status" | "x-keywords" | "x-gmail-labels"
    )
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The reverse of [`civil`].
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let (m, d) = (i64::from(m), i64::from(d));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// `2026-12-25` (UTC).
pub fn iso_day(ts: i64) -> String {
    let (y, m, d) = civil(ts.div_euclid(86400));
    format!("{y:04}-{m:02}-{d:02}")
}

fn asctime(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let s = ts.rem_euclid(86400);
    let (y, m, d) = civil(days);
    format!(
        "{} {} {d:2} {:02}:{:02}:{:02} {y}",
        WEEKDAYS[days.rem_euclid(7) as usize],
        MONTHS[m as usize - 1],
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// The date in an mbox `From ` line; `None` if the line is not one (some
/// text that happens to start with "From ").
fn from_line_date(line: &str) -> Option<i64> {
    let words: Vec<&str> = line.strip_prefix("From ")?.split_whitespace().collect();
    let at = words.iter().position(|w| MONTHS.contains(w))?;
    let month = MONTHS.iter().position(|m| m == &words[at])? as u32 + 1;
    let day: u32 = words.get(at + 1)?.parse().ok()?;
    let mut time = words.get(at + 2)?.split(':');
    let h: i64 = time.next()?.parse().ok()?;
    let mi: i64 = time.next()?.parse().ok()?;
    let s: i64 = time.next().unwrap_or("0").parse().ok()?;
    let mut year = None;
    let mut offset = 0;
    for w in &words[at + 3..] {
        if let Some(z) = w.strip_prefix(['+', '-'])
            && let Ok(n) = z.parse::<i64>()
        {
            offset = (n / 100 * 3600 + n % 100 * 60) * if w.starts_with('-') { -1 } else { 1 };
        } else if w.len() == 4
            && let Ok(y) = w.parse::<i64>()
        {
            year = Some(y);
        }
    }
    Some(days_from_civil(year?, month, day) * 86400 + h * 3600 + mi * 60 + s - offset)
}

/// Append a message to an mbox (mboxrd quoting, LF line ends).
pub fn write_mbox(out: &mut Vec<u8>, raw: &[u8], received_at: i64, flags: &[String]) {
    let from = mime::from_addresses(raw).into_iter().next();
    let from = from
        .filter(|f| !f.contains(char::is_whitespace))
        .unwrap_or_else(|| "MAILER-DAEMON".into());
    out.extend_from_slice(format!("From {from} {}\n", asctime(received_at)).as_bytes());
    let has = |f: &str| flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    let mut head = mime::select_headers(raw, |k| !is_flag_header(k));
    head.extend_from_slice(if has(flag::SEEN) {
        b"Status: RO\n"
    } else {
        b"Status: O\n"
    });
    let x: String = [
        (flag::ANSWERED, 'A'),
        (flag::FLAGGED, 'F'),
        (flag::DRAFT, 'T'),
    ]
    .iter()
    .filter(|(f, _)| has(f))
    .map(|(_, c)| *c)
    .collect();
    if !x.is_empty() {
        head.extend_from_slice(format!("X-Status: {x}\n").as_bytes());
    }
    let words: Vec<&str> = flags
        .iter()
        .map(String::as_str)
        .filter(|f| !f.starts_with('\\') && !f.is_empty())
        .collect();
    if !words.is_empty() {
        head.extend_from_slice(format!("X-Keywords: {}\n", words.join(" ")).as_bytes());
    }
    head.push(b'\n');
    let body = &raw[mime::find_header_end(raw)..];
    for part in [&head[..], body] {
        for line in part.split_inclusive(|&b| b == b'\n') {
            let text = line.strip_suffix(b"\n").unwrap_or(line);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            let quotes = text.iter().take_while(|&&b| b == b'>').count();
            if text[quotes..].starts_with(b"From ") {
                out.push(b'>');
            }
            out.extend_from_slice(text);
            out.push(b'\n');
        }
    }
    out.push(b'\n');
}

/// A message read from a file, with what the file says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loose {
    pub raw: Vec<u8>,
    pub flags: Vec<String>,
    /// When it was received, if known.
    pub date: Option<i64>,
    /// The folder it says it belongs in (Gmail labels).
    pub folder: Option<FolderRef>,
}

/// Where a message goes: a system folder or one by name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FolderRef {
    Role(String),
    Name(String),
}

/// Reads an mbox given in pieces of any size, so that big files need not
/// fit in memory.
#[derive(Default)]
pub struct MboxReader {
    /// Bytes of an unfinished line.
    line: Vec<u8>,
    msg: Option<(Vec<u8>, Option<i64>)>,
    /// The last line was empty (or this is the start), so a `From ` line
    /// may follow.
    gap: bool,
    started: bool,
}

impl MboxReader {
    /// Feed the next piece; returns the messages it completed.
    pub fn push(&mut self, data: &[u8]) -> Vec<Loose> {
        let mut out = Vec::new();
        for piece in data.split_inclusive(|&b| b == b'\n') {
            self.line.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                out.extend(self.take_line(&line));
            }
        }
        out
    }

    /// The end of the file; returns the last message.
    pub fn finish(mut self) -> Option<Loose> {
        let line = std::mem::take(&mut self.line);
        let done = if line.is_empty() {
            None
        } else {
            self.take_line(&line)
        };
        done.or_else(|| self.close())
    }

    fn take_line(&mut self, line: &[u8]) -> Option<Loose> {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        if (self.gap || !self.started)
            && text.starts_with(b"From ")
            && let Some(date) = from_line_date(&String::from_utf8_lossy(text))
        {
            let done = self.close();
            self.started = true;
            self.gap = false;
            self.msg = Some((Vec::new(), Some(date)));
            return done;
        }
        self.gap = text.is_empty();
        if let Some((raw, _)) = &mut self.msg {
            let quotes = text.iter().take_while(|&&b| b == b'>').count();
            let quoted = quotes > 0 && text[quotes..].starts_with(b"From ");
            raw.extend_from_slice(if quoted { &text[1..] } else { text });
            raw.extend_from_slice(b"\r\n");
        }
        None
    }

    fn close(&mut self) -> Option<Loose> {
        let (mut raw, date) = self.msg.take()?;
        // The empty line before the next message is not part of this one.
        if raw.ends_with(b"\r\n\r\n") {
            raw.truncate(raw.len() - 2);
        }
        Some(from_file(&raw, date))
    }
}

/// Take the flag headers out of a message read from a file.
fn from_file(raw: &[u8], date: Option<i64>) -> Loose {
    let mut flags: Vec<String> = Vec::new();
    let mut folder = None;
    let status = mime::header(raw, "status").unwrap_or_default();
    let xstatus = mime::header(raw, "x-status").unwrap_or_default();
    for (c, f) in [
        ('R', flag::SEEN),
        ('A', flag::ANSWERED),
        ('F', flag::FLAGGED),
        ('T', flag::DRAFT),
    ] {
        if status.contains(c) || xstatus.contains(c) {
            flags.push(f.to_string());
        }
    }
    for w in mime::header(raw, "x-keywords")
        .unwrap_or_default()
        .split_whitespace()
    {
        if w.is_ascii() && w.len() <= 64 && !w.contains(['\\', '(', ')', '{', '"', '*', '%']) {
            flags.push(w.to_string());
        }
    }
    if let Some(l) = mime::header(raw, "x-gmail-labels") {
        let labels = gmail_labels(&l);
        let has = |n: &str| labels.iter().any(|l| l == n);
        if !has("Unread") {
            flags.push(flag::SEEN.into());
        }
        if has("Starred") {
            flags.push(flag::FLAGGED.into());
        }
        folder = Some(gmail_folder(&labels));
    }
    flags.dedup();
    let mut out = mime::select_headers(raw, |k| !is_flag_header(k));
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&raw[mime::find_header_end(raw)..]);
    Loose {
        raw: out,
        flags,
        date,
        folder,
    }
}

fn gmail_labels(value: &str) -> Vec<String> {
    // The header may hold encoded words; a subject is decoded the same way.
    let line = format!("Subject: {value}\r\n\r\n");
    let text = mime::summarize(line.as_bytes(), 0).subject;
    text.split(',')
        .map(|l| l.trim().trim_matches('"').to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// A Gmail message has any number of labels; ours live in one folder. The
/// user's own label wins over Inbox and Archive, but not over Trash, Spam,
/// Sent and Drafts.
fn gmail_folder(labels: &[String]) -> FolderRef {
    let has = |n: &str| labels.iter().any(|l| l == n);
    for (l, r) in [
        ("Trash", role::TRASH),
        ("Spam", role::SPAM),
        ("Drafts", role::DRAFTS),
        ("Sent", role::SENT),
    ] {
        if has(l) {
            return FolderRef::Role(r.into());
        }
    }
    let system = |l: &str| {
        matches!(
            l,
            "Inbox" | "Archived" | "Starred" | "Unread" | "Opened" | "Important" | "Chat"
        ) || l.starts_with("Category ")
            || l.starts_with("IMAP_")
    };
    match labels.iter().find(|l| !system(l)) {
        Some(l) => FolderRef::Name(l.clone()),
        None if has("Inbox") => FolderRef::Role(role::INBOX.into()),
        None => FolderRef::Role(role::ARCHIVE.into()),
    }
}

// ---------- archives ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One mbox file per folder.
    Mbox,
    /// One .eml file per message.
    Eml,
}

const FORMAT_NAME: &str = "onyxmail-archive";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Manifest {
    format: String,
    version: u32,
    account: String,
    created: i64,
    volume: u32,
    /// By the path of the folder's mbox file or directory.
    folders: BTreeMap<String, ManifestFolder>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ManifestFolder {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    /// For .eml files, by file name (an mbox carries these itself).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    messages: BTreeMap<String, ManifestMessage>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ManifestMessage {
    received_at: i64,
    #[serde(default)]
    flags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub format: Format,
    /// Only these folders; all when `None`.
    pub folders: Option<Vec<i64>>,
    pub contacts: bool,
    pub calendars: bool,
    /// Encrypt the files with this password.
    pub password: Option<String>,
    /// Start a new file after about this many bytes of mail.
    pub volume_size: usize,
}

/// A finished file of an export.
pub struct Volume {
    pub name: String,
    pub data: Vec<u8>,
}

/// How far an export or import is. The callback returns false to stop.
pub type Progress<'a> = &'a dyn Fn(u64, u64) -> bool;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub messages: u64,
    pub contacts: u64,
    pub events: u64,
    /// Messages that could not be read, with the reason.
    pub failed: Vec<String>,
    /// Stopped by the user before the end.
    pub cancelled: bool,
}

/// A folder name as a file name.
fn file_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let s = s.trim().trim_matches('.').to_string();
    if s.is_empty() { "folder".into() } else { s }
}

fn zip_err(e: impl std::fmt::Display) -> Error {
    Error::Other(format!("zip file: {e}"))
}

/// The volume being filled.
struct Building {
    manifest: Manifest,
    mbox: BTreeMap<String, Vec<u8>>,
    zip: zip::ZipWriter<Cursor<Vec<u8>>>,
    size: usize,
}

impl Building {
    fn new(account: &str, volume: u32) -> Self {
        Self {
            manifest: Manifest {
                format: FORMAT_NAME.into(),
                version: 1,
                account: account.into(),
                created: crate::now_secs(),
                volume,
                folders: BTreeMap::new(),
            },
            mbox: BTreeMap::new(),
            zip: zip::ZipWriter::new(Cursor::new(Vec::new())),
            size: 0,
        }
    }

    fn file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(zip::DateTime::default());
        self.zip.start_file(path, opts).map_err(zip_err)?;
        self.zip.write_all(data).map_err(zip_err)
    }

    fn finish(mut self, password: Option<&str>, stem: &str) -> Result<Volume> {
        for (path, data) in std::mem::take(&mut self.mbox) {
            self.file(&path, &data)?;
        }
        let json = serde_json::to_vec_pretty(&self.manifest).map_err(zip_err)?;
        self.file("manifest.json", &json)?;
        let name = format!("{stem}-{}.zip", self.manifest.volume);
        let data = self.zip.finish().map_err(zip_err)?.into_inner();
        Ok(match password {
            Some(p) => Volume {
                name: format!("{name}.pgp"),
                data: message::encrypt_with_password(p, &data)?,
            },
            None => Volume { name, data },
        })
    }
}

impl Session {
    /// Write the account's mail and contacts to files, handing each to
    /// `sink` when it is complete.
    pub async fn export(
        &self,
        opts: &ExportOptions,
        progress: Progress<'_>,
        mut sink: impl FnMut(Volume) -> Result<()>,
    ) -> Result<ExportReport> {
        let mut report = ExportReport::default();
        let mailboxes: Vec<Mailbox> = self
            .mailboxes()
            .await?
            .into_iter()
            .filter(|m| opts.folders.as_ref().is_none_or(|f| f.contains(&m.id)))
            .collect();
        let total: u64 = mailboxes.iter().map(|m| u64::from(m.total)).sum();
        let account = self.account.username.clone();
        let stem = format!(
            "onyxmail-{}-{}",
            file_name(&account.replace('@', "-at-")),
            iso_day(crate::now_secs())
        );
        let mut vol = Building::new(&account, 1);
        if opts.calendars {
            let mut names = HashSet::new();
            for c in self.calendars().await?.list {
                let events = self.all_events(&c).await?;
                report.events += events.list.len() as u64;
                let base = file_name(&c.info.name);
                let mut name = base.clone();
                let mut n = 1;
                while !names.insert(name.to_lowercase()) {
                    n += 1;
                    name = format!("{base} ({n})");
                }
                let text = to_ics_named(&events.list, &c.info.name, &c.info.color);
                vol.file(&format!("calendars/{name}.ics"), text.as_bytes())?;
                for _ in 0..events.refused {
                    report.failed.push(format!("{}: an event", c.info.name));
                }
            }
        }
        if opts.contacts {
            let all = self.contacts().await?;
            let cards: String = all.iter().map(|c| c.contact.to_vcf()).collect();
            if !all.is_empty() {
                vol.file("contacts.vcf", cards.as_bytes())?;
            }
            report.contacts = all.len() as u64;
        }

        let mut names = HashSet::new();
        let mut done = 0u64;
        'folders: for mb in &mailboxes {
            let base = file_name(&mb.name);
            let mut name = base.clone();
            let mut n = 1;
            while !names.insert(name.to_lowercase()) {
                n += 1;
                name = format!("{base} ({n})");
            }
            let path = match opts.format {
                Format::Mbox => format!("mail/{name}.mbox"),
                Format::Eml => format!("mail/{name}"),
            };
            let folder = ManifestFolder {
                name: mb.name.clone(),
                role: mb.role.clone(),
                messages: BTreeMap::new(),
            };
            vol.manifest.folders.insert(path.clone(), folder.clone());

            let mut metas = Vec::new();
            let mut before = None;
            loop {
                let page = self.list_messages(mb.id, before, 500).await?;
                metas.extend(page.messages);
                before = page.next_before_uid;
                if before.is_none() {
                    break;
                }
            }
            metas.sort_by_key(|m| m.uid);
            let mut fetched = futures_util::stream::iter(metas)
                .map(|m| async move {
                    let r = self.fetch_retry(m.id).await;
                    (m, r)
                })
                .buffered(PARALLEL);
            while let Some((m, raw)) = fetched.next().await {
                if !progress(done, total) {
                    report.cancelled = true;
                    break 'folders;
                }
                done += 1;
                let raw = match raw {
                    Ok(r) => r,
                    // Deleted since we listed it.
                    Err(Error::Api { status: 404, .. }) => continue,
                    // One damaged message must not stop the backup.
                    Err(Error::Crypto(e)) => {
                        report.failed.push(format!("{}, #{}: {e}", mb.name, m.uid));
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if vol.size > 0 && vol.size + raw.len() > opts.volume_size {
                    let next = Building::new(&account, vol.manifest.volume + 1);
                    let full = std::mem::replace(&mut vol, next);
                    sink(full.finish(opts.password.as_deref(), &stem)?)?;
                    vol.manifest.folders.insert(path.clone(), folder.clone());
                }
                vol.size += raw.len();
                match opts.format {
                    Format::Mbox => write_mbox(
                        vol.mbox.entry(path.clone()).or_default(),
                        &raw,
                        m.received_at,
                        &m.flags,
                    ),
                    Format::Eml => {
                        let file = format!("{}.eml", m.uid);
                        vol.file(&format!("{path}/{file}"), &raw)?;
                        if let Some(f) = vol.manifest.folders.get_mut(&path) {
                            f.messages.insert(
                                file,
                                ManifestMessage {
                                    received_at: m.received_at,
                                    flags: m.flags.clone(),
                                },
                            );
                        }
                    }
                }
                report.messages += 1;
            }
        }
        progress(done, total);
        if !report.cancelled {
            sink(vol.finish(opts.password.as_deref(), &stem)?)?;
        }
        Ok(report)
    }

    /// Fetch a message, trying again when the connection fails.
    async fn fetch_retry(&self, id: i64) -> Result<Vec<u8>> {
        for _ in 0..2 {
            match self.fetch_raw(id).await {
                Err(Error::Http(_)) => continue,
                r => return r,
            }
        }
        self.fetch_raw(id).await
    }
}

// ---------- import ----------

/// What kind of file this is, from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// An encrypted export: decrypt it first.
    Encrypted,
    Zip,
    Mbox,
    Eml,
    Contacts,
    Calendar,
    Unknown,
}

/// Look at the start of a file (a few hundred bytes are enough).
pub fn detect(start: &[u8]) -> FileKind {
    let text = start.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(start);
    let upper = |n: usize| String::from_utf8_lossy(&text[..text.len().min(n)]).to_uppercase();
    if start.starts_with(b"PK\x03\x04") {
        FileKind::Zip
    } else if start.starts_with(b"-----BEGIN PGP MESSAGE")
        // A binary OpenPGP packet that carries a passphrase-encrypted key.
        || matches!(start.first(), Some(0xC3 | 0x8C | 0x8D))
    {
        FileKind::Encrypted
    } else if text.starts_with(b"From ") {
        FileKind::Mbox
    } else if upper(11) == "BEGIN:VCARD" {
        FileKind::Contacts
    } else if upper(15) == "BEGIN:VCALENDAR" {
        FileKind::Calendar
    } else {
        let first = text.split(|&b| b == b'\n').next().unwrap_or_default();
        let name = first.split(|&b| b == b':').next().unwrap_or_default();
        let header =
            first.contains(&b':') && !name.is_empty() && name.iter().all(|b| b.is_ascii_graphic());
        if header {
            FileKind::Eml
        } else {
            FileKind::Unknown
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub messages: u64,
    /// Already in the folder.
    pub duplicates: u64,
    pub contacts: u64,
    pub events: u64,
    pub failed: Vec<String>,
    /// Why the import ended early: storage is full. Importing the same
    /// files again continues where it stopped.
    pub stopped: Option<String>,
    pub cancelled: bool,
}

/// The same message always gives the same value; used to skip what is
/// already there.
fn identity(s: &Summary) -> String {
    let id = s.message_id.as_deref().unwrap_or_default();
    // Without a Message-ID the text has to tell messages apart.
    let snippet = if id.is_empty() { &s.snippet } else { "" };
    format!(
        "{id}\n{}\n{}\n{}\n{snippet}",
        s.date,
        s.from.to_lowercase(),
        s.subject
    )
}

/// How far apart, in seconds, the two dates of a stored message without a
/// `Date:` header can be: the one in its summary, and when it was received.
const CLOCK_SLACK: i64 = 5;

/// What a folder holds, as [`identity`].
#[derive(Default)]
struct Known {
    /// Was there before the import, and how many times.
    stored: HashMap<String, usize>,
    /// Came along in this import.
    seen: HashSet<String>,
}

impl Known {
    /// Note a message from a file. Returns whether it is already there.
    fn note(&mut self, s: &Summary, dated: bool) -> bool {
        let id = identity(s);
        let there = self.seen.contains(&id)
            || if dated {
                self.stored.contains_key(&id)
            } else {
                // Each stored message answers for one in the file, so that
                // equal messages sent shortly after each other are all kept.
                (0..=CLOCK_SLACK).flat_map(|d| [d, -d]).any(|d| {
                    let mut s = s.clone();
                    s.date += d;
                    self.take(&identity(&s))
                })
            };
        self.seen.insert(id);
        there
    }

    fn take(&mut self, id: &str) -> bool {
        match self.stored.get_mut(id) {
            Some(n) if *n > 1 => {
                *n -= 1;
                true
            }
            Some(_) => self.stored.remove(id).is_some(),
            None => false,
        }
    }
}

/// Stores messages from files in the account.
pub struct Importer<'a> {
    session: &'a Session,
    mailboxes: Vec<Mailbox>,
    /// Put everything here, whatever the files say.
    target: Option<i64>,
    known: HashMap<i64, Known>,
    batch: Vec<(i64, Loose)>,
    pub report: ImportReport,
}

impl<'a> Importer<'a> {
    pub async fn new(session: &'a Session, target: Option<i64>) -> Result<Importer<'a>> {
        Ok(Self {
            session,
            mailboxes: session.mailboxes().await?,
            target,
            known: HashMap::new(),
            batch: Vec::new(),
            report: ImportReport::default(),
        })
    }

    /// Whether to stop reading files.
    pub fn is_over(&self) -> bool {
        self.report.stopped.is_some() || self.report.cancelled
    }

    async fn folder(&mut self, f: &FolderRef) -> Result<i64> {
        if let Some(t) = self.target {
            return Ok(t);
        }
        let found = self.mailboxes.iter().find(|m| match f {
            FolderRef::Role(r) => m.role.as_deref() == Some(r),
            FolderRef::Name(n) => m.name.eq_ignore_ascii_case(n.trim()),
        });
        if let Some(m) = found {
            return Ok(m.id);
        }
        let name = match f {
            FolderRef::Role(r) => r.trim(),
            FolderRef::Name(n) => n.trim(),
        };
        self.mailboxes = self.session.create_mailbox(name).await?;
        self.mailboxes
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(name))
            .map(|m| m.id)
            .ok_or_else(|| Error::Other(format!("could not create the folder {name}")))
    }

    async fn load_known(&mut self, folder: i64) -> Result<()> {
        if self.known.contains_key(&folder) {
            return Ok(());
        }
        let mut known = Known::default();
        let mut before = None;
        loop {
            let page = self.session.list_messages(folder, before, 500).await?;
            for m in &page.messages {
                if let Ok(s) = self.session.decrypt_summary(m) {
                    *known.stored.entry(identity(&s)).or_default() += 1;
                }
            }
            before = page.next_before_uid;
            if before.is_none() {
                break;
            }
        }
        self.known.insert(folder, known);
        Ok(())
    }

    /// Add one message to `folder` (unless the message names its own).
    pub async fn add(&mut self, folder: &FolderRef, mut m: Loose) -> Result<()> {
        if self.is_over() {
            return Ok(());
        }
        let place = m.folder.take().unwrap_or_else(|| folder.clone());
        let id = self.folder(&place).await?;
        self.load_known(id).await?;
        m.raw = mime::to_crlf(&m.raw);
        let sum = mime::summarize(&m.raw, m.date.unwrap_or(0));
        // Without a (readable) date of its own, it has the one we gave.
        let given = m.date.unwrap_or(0);
        let dated = sum.date != given || mime::summarize(&m.raw, given - 1).date == given;
        if self.known.entry(id).or_default().note(&sum, dated) {
            self.report.duplicates += 1;
            return Ok(());
        }
        // Without a received date, the message's own is the best guess.
        m.date = m.date.or(Some(sum.date)).filter(|d| *d > 0);
        m.flags
            .retain(|f| f != flag::DELETED && !f.eq_ignore_ascii_case("\\Recent"));
        self.batch.push((id, m));
        if self.batch.len() >= PARALLEL {
            self.flush().await?;
        }
        Ok(())
    }

    /// Store what is still waiting. Call once at the end.
    pub async fn flush(&mut self) -> Result<()> {
        let batch = std::mem::take(&mut self.batch);
        let session = self.session;
        let results = futures_util::future::join_all(batch.iter().map(|(id, m)| async move {
            let mut r = session.append(*id, &m.raw, &m.flags, m.date).await;
            for _ in 0..2 {
                if !matches!(r, Err(Error::Http(_))) {
                    break;
                }
                r = session.append(*id, &m.raw, &m.flags, m.date).await;
            }
            r
        }))
        .await;
        for ((_, m), r) in batch.iter().zip(results) {
            match r {
                Ok(_) => self.report.messages += 1,
                Err(Error::Api {
                    status: 507,
                    message,
                    ..
                }) => self.report.stopped = Some(message),
                // Too large, or refused for another reason: note it, go on.
                Err(Error::Api {
                    status: 400..=499,
                    message,
                    code,
                }) if code != "unauthorized" => {
                    let subject = mime::summarize(&m.raw, 0).subject;
                    self.report.failed.push(format!("{subject}: {message}"));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Add the events of an iCalendar file to the calendar of that name,
    /// which is made if there is none.
    pub async fn add_calendar(&mut self, file: &str, text: &str) -> Result<()> {
        let (events, bad) = match Event::from_ics(text) {
            Ok(r) => r,
            Err(e) => {
                self.report.failed.push(format!("{file}: {e}"));
                return Ok(());
            }
        };
        for _ in 0..bad {
            self.report
                .failed
                .push(format!("{file}: an event that cannot be read"));
        }
        let (name, color) = name_and_color(text);
        let stem = file.rsplit('/').next().unwrap_or(file);
        let name = name.unwrap_or_else(|| {
            let s = stem.rsplit_once('.').map_or(stem, |(s, _)| s);
            if s.is_empty() { "Calendar" } else { s }.to_string()
        });
        let all = self.session.calendars().await?.list;
        let cal = match all.into_iter().find(|c| c.info.name == name) {
            Some(c) => c,
            None => {
                let info = CalendarInfo {
                    name,
                    color: color.unwrap_or_else(|| "#5b4bdb".into()),
                };
                self.session.create_calendar(&info).await?
            }
        };
        self.report.events += self.session.import_events(&cal, events).await? as u64;
        Ok(())
    }

    /// Import vCards.
    pub async fn add_contacts(&mut self, text: &str) -> Result<()> {
        for c in Contact::from_vcf(text) {
            match self.session.save_contact(None, &c).await {
                Ok(_) => self.report.contacts += 1,
                Err(e @ Error::Api { status: 401, .. }) => return Err(e),
                Err(e) => self.report.failed.push(format!("{}: {e}", c.name)),
            }
        }
        Ok(())
    }

    /// Import a file that is in memory. `name` says what folder its mail
    /// goes to if nothing better is known. Encrypted files must have been
    /// decrypted (see [`open_backup`]).
    pub async fn add_file(
        &mut self,
        name: &str,
        data: &[u8],
        progress: Progress<'_>,
    ) -> Result<()> {
        match detect(data) {
            FileKind::Zip => self.add_zip(Cursor::new(data), progress).await,
            FileKind::Mbox => {
                let size = data.len() as u64;
                self.add_mbox(&folder_of(name), Cursor::new(data), size, progress)
                    .await
            }
            FileKind::Contacts => self.add_contacts(&String::from_utf8_lossy(data)).await,
            FileKind::Calendar => {
                self.add_calendar(name, &String::from_utf8_lossy(data))
                    .await
            }
            FileKind::Eml => {
                let inbox = FolderRef::Role(role::INBOX.into());
                self.add(&inbox, from_file(&mime::to_crlf(data), None))
                    .await
            }
            FileKind::Encrypted => Err(Error::Other(format!("{name} is encrypted"))),
            FileKind::Unknown => Err(Error::Other(format!(
                "{name} is not a mail archive this can read"
            ))),
        }
    }

    /// Import an mbox from a reader of `size` bytes.
    pub async fn add_mbox(
        &mut self,
        folder: &FolderRef,
        mut from: impl Read,
        size: u64,
        progress: Progress<'_>,
    ) -> Result<()> {
        let mut reader = MboxReader::default();
        let mut buf = vec![0u8; 256 * 1024];
        let mut done = 0u64;
        loop {
            let n = from
                .read(&mut buf)
                .map_err(|e| Error::Other(e.to_string()))?;
            if n == 0 {
                break;
            }
            for m in reader.push(&buf[..n]) {
                self.add(folder, m).await?;
            }
            done += n as u64;
            if !progress(done, size) {
                self.report.cancelled = true;
            }
            if self.is_over() {
                return Ok(());
            }
        }
        if let Some(m) = reader.finish() {
            self.add(folder, m).await?;
        }
        Ok(())
    }

    /// Import a zip: one of our exports, or any with mbox, .eml, .vcf and
    /// .ics files in it (such as Google Takeout).
    pub async fn add_zip<R: Read + Seek>(&mut self, from: R, progress: Progress<'_>) -> Result<()> {
        let mut zip = zip::ZipArchive::new(from).map_err(zip_err)?;
        let manifest: Manifest = match zip.by_name("manifest.json") {
            Ok(f) => serde_json::from_reader(f.take(64 * 1024 * 1024)).unwrap_or_default(),
            Err(_) => Manifest::default(),
        };
        let ours = manifest.format == FORMAT_NAME;
        if ours && manifest.version > 1 {
            return Err(Error::Other(
                "this archive was made by a newer version of OnyxMail".into(),
            ));
        }
        let total: u64 = zip.len() as u64;
        for i in 0..zip.len() {
            if !progress(i as u64, total) {
                self.report.cancelled = true;
            }
            if self.is_over() {
                return Ok(());
            }
            let mut f = zip.by_index(i).map_err(zip_err)?;
            if f.is_dir() {
                continue;
            }
            let path = f.name().map_err(zip_err)?.into_owned();
            let known = |p: &str| {
                manifest.folders.get(p).map(|m| match &m.role {
                    Some(r) => FolderRef::Role(r.clone()),
                    None => FolderRef::Name(m.name.clone()),
                })
            };
            let ext = path.rsplit('.').next().unwrap_or_default().to_lowercase();
            if ext == "mbox" {
                let folder = known(&path).unwrap_or_else(|| folder_of(&path));
                let size = f.size();
                // Progress inside a file counts as a fraction of the archive.
                let inner = |a: u64, b: u64| {
                    let part = (a * 1000).checked_div(b).unwrap_or(0).min(1000);
                    progress(i as u64 * 1000 + part, total * 1000)
                };
                self.add_mbox(&folder, &mut f, size, &inner).await?;
                continue;
            }
            if !matches!(ext.as_str(), "eml" | "vcf" | "ics") {
                continue;
            }
            let mut data = Vec::new();
            (&mut f)
                .take(MAX_ENTRY)
                .read_to_end(&mut data)
                .map_err(zip_err)?;
            drop(f);
            match ext.as_str() {
                "vcf" => self.add_contacts(&String::from_utf8_lossy(&data)).await?,
                "ics" => {
                    self.add_calendar(&path, &String::from_utf8_lossy(&data))
                        .await?
                }
                _ => {
                    let (dir, file) = path.rsplit_once('/').unwrap_or(("", &path));
                    let meta = manifest.folders.get(dir).and_then(|m| m.messages.get(file));
                    let m = match meta {
                        Some(m) => Loose {
                            raw: data,
                            flags: m.flags.clone(),
                            date: Some(m.received_at),
                            folder: None,
                        },
                        None => from_file(&mime::to_crlf(&data), None),
                    };
                    let folder = known(dir).unwrap_or_else(|| folder_of(dir));
                    self.add(&folder, m).await?;
                }
            }
        }
        Ok(())
    }
}

/// The folder for a file or directory nobody described: its own name, or
/// the Inbox for one without a telling name.
pub fn folder_of(path: &str) -> FolderRef {
    let last = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = last
        .strip_suffix(".mbox")
        .or_else(|| last.strip_suffix(".mbx"))
        .unwrap_or(last)
        .trim();
    let r = match stem.to_lowercase().as_str() {
        "" | "inbox" | "mail" | "mbox" => role::INBOX,
        "sent" | "sent mail" | "sent messages" | "sent items" => role::SENT,
        "drafts" => role::DRAFTS,
        "trash" | "deleted items" | "deleted messages" => role::TRASH,
        "spam" | "junk" | "junk e-mail" => role::SPAM,
        "archive" | "archives" => role::ARCHIVE,
        _ => return FolderRef::Name(stem.into()),
    };
    FolderRef::Role(r.into())
}

/// Decrypt a volume of an encrypted export (or any OpenPGP message
/// encrypted with a password, binary or armored).
pub fn open_backup(password: &str, data: &[u8]) -> Result<Vec<u8>> {
    message::decrypt_with_password(password, data)
        .map_err(|_| Error::Other("wrong password, or the file is damaged".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        for ts in [0, 951_782_400, 1_797_325_200, 4_102_444_799] {
            let line = format!("From a@b {}", asctime(ts));
            assert_eq!(from_line_date(&line), Some(ts), "{line}");
        }
        assert_eq!(asctime(0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(iso_day(1_798_156_800), "2026-12-25");
        // Gmail, with an offset.
        let g = from_line_date("From 17@xxx Thu Jan 01 02:00:00 +0200 1970");
        assert_eq!(g, Some(0));
        for text in ["From here on", "From me May 5", "From x Jan 1 noon 1970"] {
            assert_eq!(from_line_date(text), None, "{text}");
        }
    }

    fn read(data: &[u8], chunk: usize) -> Vec<Loose> {
        let mut r = MboxReader::default();
        let mut v: Vec<Loose> = data.chunks(chunk).flat_map(|c| r.push(c)).collect();
        v.extend(r.finish());
        v
    }

    #[test]
    fn mbox_roundtrip() {
        let a = b"From: a@b.c\r\nSubject: one\r\n\r\nFrom the start\r\n>From quoted\r\n\r\nFrom x Thu Jan  1 00:00:00 1970\r\nend\r\n\r\n";
        let b = b"Subject: two\r\nStatus: RO\r\nX-Keywords: forged\r\n\r\nno sender";
        let flags = vec![flag::SEEN.to_string(), flag::FLAGGED.into(), "work".into()];
        let mut out = Vec::new();
        write_mbox(&mut out, a, 1_797_325_200, &flags);
        write_mbox(&mut out, b, 5, &[]);
        for chunk in [1, 7, 4096] {
            let v = read(&out, chunk);
            assert_eq!(v.len(), 2);
            assert_eq!(v[0].raw, a);
            assert_eq!(v[0].flags, flags);
            assert_eq!(v[0].date, Some(1_797_325_200));
            assert_eq!(v[1].raw, b"Subject: two\r\n\r\nno sender\r\n");
            assert!(v[1].flags.is_empty(), "{:?}", v[1].flags);
        }
    }

    #[test]
    fn gmail() {
        let m = |l: &str| {
            let raw = format!("X-Gmail-Labels: {l}\r\nSubject: x\r\n\r\nhi\r\n");
            from_file(raw.as_bytes(), None)
        };
        let r = |r: &str| Some(FolderRef::Role(r.into()));
        let a = m("Inbox,Important,Starred,Unread,Category Updates");
        assert_eq!(a.folder, r(role::INBOX));
        assert_eq!(a.flags, [flag::FLAGGED]);
        assert!(!String::from_utf8(a.raw).unwrap().contains("Labels"));
        let b = m("Inbox,Opened,=?UTF-8?Q?Caf=C3=A9?=");
        assert_eq!(b.folder, Some(FolderRef::Name("Café".into())));
        assert_eq!(b.flags, [flag::SEEN]);
        assert_eq!(m("Trash,Work").folder, r(role::TRASH));
        assert_eq!(m("Archived,Opened").folder, r(role::ARCHIVE));
    }

    #[test]
    fn kinds() {
        use FileKind::*;
        for (d, k) in [
            (&b"PK\x03\x04.."[..], Zip),
            (b"From x@y Thu Jan  1 00:00:00 1970\n", Mbox),
            (b"\xEF\xBB\xBFBEGIN:VCARD\r\n", Contacts),
            (b"begin:vcalendar\n", Calendar),
            (b"Received: from x\r\n", Eml),
            (b"hello world\n", Unknown),
            (b"", Unknown),
        ] {
            assert_eq!(detect(d), k);
        }
        let ct = message::encrypt_with_password("long password", b"x").unwrap();
        assert_eq!(detect(&ct), Encrypted);
        assert_eq!(open_backup("long password", &ct).unwrap(), b"x");
        assert!(open_backup("other", &ct).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(file_name("a/b:c"), "a_b_c");
        assert_eq!(file_name(".."), "folder");
        assert_eq!(
            folder_of("Takeout/Mail/Work.mbox"),
            FolderRef::Name("Work".into())
        );
        assert_eq!(folder_of("x/Sent.mbox"), FolderRef::Role("sent".into()));
    }
}
