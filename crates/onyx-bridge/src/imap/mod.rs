//! Local IMAP4rev1 server backed by the decrypted account cache.

pub mod fetch;
pub mod proto;
pub mod search;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use onyx_proto::{Mailbox, UpdateMessageRequest, role};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::cache::{Account, Msg};
use crate::vault::ct_eq;
use fetch::Attr;
use proto::{SeqSet, Token, internal_date, mutf7_decode, mutf7_encode, qstr};

const CAPS: &str = "IMAP4rev1 LITERAL+ SASL-IR IDLE UIDPLUS MOVE UNSELECT ID NAMESPACE SPECIAL-USE CHILDREN ENABLE AUTH=PLAIN";
const MAX_LITERAL: usize = 64 * 1024 * 1024;
const SYSTEM_FLAGS: &str = "\\Answered \\Flagged \\Deleted \\Seen \\Draft";

pub async fn run(listener: TcpListener, accounts: Arc<Vec<Arc<Account>>>) {
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let accounts = accounts.clone();
        tokio::spawn(async move {
            let (r, w) = sock.into_split();
            let mut s = Session {
                r: BufReader::new(r),
                w,
                accounts,
                account: None,
                sel: None,
            };
            if let Err(e) = s.run().await {
                tracing::debug!(%peer, "imap session ended: {e}");
            }
        });
    }
}

struct Selected {
    mailbox_id: i64,
    read_only: bool,
    /// UIDs in sequence-number order.
    uids: Vec<u32>,
    /// Flags as last reported to the client.
    flags: HashMap<u32, Vec<String>>,
}

type Res = std::io::Result<()>;

struct Session<R, W> {
    r: BufReader<R>,
    w: W,
    accounts: Arc<Vec<Arc<Account>>>,
    account: Option<Arc<Account>>,
    sel: Option<Selected>,
}

fn flags_str(f: &[String]) -> String {
    format!("({})", f.join(" "))
}

fn role_attr(r: Option<&str>) -> Option<&'static str> {
    match r? {
        role::SENT => Some("\\Sent"),
        role::DRAFTS => Some("\\Drafts"),
        role::TRASH => Some("\\Trash"),
        role::SPAM => Some("\\Junk"),
        role::ARCHIVE => Some("\\Archive"),
        _ => None,
    }
}

fn imap_name(m: &Mailbox) -> String {
    if m.role.as_deref() == Some(role::INBOX) {
        "INBOX".into()
    } else {
        m.name.clone()
    }
}

impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> Session<R, W> {
    async fn send(&mut self, s: &str) -> Res {
        self.w.write_all(s.as_bytes()).await
    }

    async fn send_bytes(&mut self, b: &[u8]) -> Res {
        self.w.write_all(b).await
    }

    async fn ok(&mut self, tag: &str, text: &str) -> Res {
        self.send(&format!("{tag} OK {text}\r\n")).await?;
        self.w.flush().await
    }

    async fn no(&mut self, tag: &str, text: &str) -> Res {
        self.send(&format!("{tag} NO {text}\r\n")).await?;
        self.w.flush().await
    }

    async fn bad(&mut self, tag: &str, text: &str) -> Res {
        self.send(&format!("{tag} BAD {text}\r\n")).await?;
        self.w.flush().await
    }

    /// Read a full command, inlining literals.
    async fn read_command(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = tokio::time::timeout(
                Duration::from_secs(30 * 60),
                (&mut self.r).take(64 * 1024).read_until(b'\n', &mut line),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout"))??;
            if n == 0 {
                return Ok(None);
            }
            out.extend_from_slice(&line);
            let trimmed = line
                .strip_suffix(b"\r\n")
                .or_else(|| line.strip_suffix(b"\n"))
                .unwrap_or(&line);
            // Literal at the end of the line: {123} or {123+}
            if trimmed.ends_with(b"}")
                && let Some(open) = trimmed.iter().rposition(|&b| b == b'{')
            {
                let spec =
                    String::from_utf8_lossy(&trimmed[open + 1..trimmed.len() - 1]).into_owned();
                let nonsync = spec.ends_with('+');
                if let Ok(len) = spec.trim_end_matches('+').parse::<usize>() {
                    if len > MAX_LITERAL {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "literal too large",
                        ));
                    }
                    if !nonsync {
                        self.send("+ Ready for literal data\r\n").await?;
                        self.w.flush().await?;
                    }
                    let mut buf = vec![0u8; len];
                    self.r.read_exact(&mut buf).await?;
                    out.extend_from_slice(&buf);
                    continue;
                }
            }
            return Ok(Some(out));
        }
    }

    async fn run(&mut self) -> Res {
        self.send(&format!(
            "* OK [CAPABILITY {CAPS}] OnyxMail Bridge ready\r\n"
        ))
        .await?;
        self.w.flush().await?;
        while let Some(cmd) = self.read_command().await? {
            let tokens = match proto::tokenize(&cmd) {
                Ok(t) => t,
                Err(e) => {
                    self.send(&format!("* BAD {e}\r\n")).await?;
                    continue;
                }
            };
            let Some(tag) = tokens.first().and_then(|t| t.as_str()) else {
                continue;
            };
            let Some(name) = tokens.get(1).and_then(|t| t.as_str()) else {
                self.bad(&tag, "missing command").await?;
                continue;
            };
            let mut name = name.to_ascii_uppercase();
            let mut args = &tokens[2..];
            let uid = name == "UID";
            if uid {
                name = args
                    .first()
                    .and_then(|t| t.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                args = &args[args.len().min(1)..];
            }
            match self.dispatch(&tag, &name, args, uid).await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Returns Ok(false) to close the connection.
    async fn dispatch(
        &mut self,
        tag: &str,
        name: &str,
        args: &[Token],
        uid: bool,
    ) -> std::io::Result<bool> {
        match name {
            "CAPABILITY" => {
                self.send(&format!("* CAPABILITY {CAPS}\r\n")).await?;
                self.ok(tag, "CAPABILITY completed").await?;
            }
            "NOOP" | "CHECK" => {
                self.sync_and_update(true).await?;
                self.ok(tag, &format!("{name} completed")).await?;
            }
            "LOGOUT" => {
                self.send("* BYE OnyxMail Bridge logging out\r\n").await?;
                self.ok(tag, "LOGOUT completed").await?;
                return Ok(false);
            }
            "ID" => {
                self.send(&format!(
                    "* ID (\"name\" \"OnyxMail Bridge\" \"version\" \"{}\")\r\n",
                    env!("CARGO_PKG_VERSION")
                ))
                .await?;
                self.ok(tag, "ID completed").await?;
            }
            "ENABLE" => self.ok(tag, "ENABLE completed").await?,
            "STARTTLS" => self.bad(tag, "TLS is not needed on 127.0.0.1").await?,
            "LOGIN" => {
                let (Some(u), Some(p)) = (
                    args.first().and_then(|t| t.as_str()),
                    args.get(1).and_then(|t| t.as_str()),
                ) else {
                    self.bad(tag, "LOGIN user password").await?;
                    return Ok(true);
                };
                self.login(tag, &u, &p).await?;
            }
            "AUTHENTICATE" => {
                let mech = args.first().and_then(|t| t.as_str()).unwrap_or_default();
                if !mech.eq_ignore_ascii_case("PLAIN") {
                    self.no(tag, "unsupported mechanism").await?;
                    return Ok(true);
                }
                let resp = match args.get(1).and_then(|t| t.as_str()) {
                    Some(r) => r,
                    None => {
                        self.send("+ \r\n").await?;
                        self.w.flush().await?;
                        let mut l = String::new();
                        self.r.read_line(&mut l).await?;
                        l.trim().to_string()
                    }
                };
                use base64::Engine;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(resp.trim())
                    .unwrap_or_default();
                let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                if parts.len() != 3 {
                    self.no(tag, "[AUTHENTICATIONFAILED] invalid credentials")
                        .await?;
                } else {
                    let (u, p) = (
                        String::from_utf8_lossy(parts[1]).into_owned(),
                        String::from_utf8_lossy(parts[2]).into_owned(),
                    );
                    self.login(tag, &u, &p).await?;
                }
            }
            _ if self.account.is_none() => self.no(tag, "please log in first").await?,
            "NAMESPACE" => {
                self.send("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n").await?;
                self.ok(tag, "NAMESPACE completed").await?;
            }
            "LIST" | "LSUB" | "XLIST" => self.list(tag, name, args).await?,
            "STATUS" => self.status(tag, args).await?,
            "SELECT" | "EXAMINE" => self.select(tag, args, name == "EXAMINE").await?,
            "CREATE" | "DELETE" | "RENAME" | "SUBSCRIBE" | "UNSUBSCRIBE" => {
                self.manage(tag, name, args).await?
            }
            "APPEND" => self.append(tag, args).await?,
            "IDLE" => self.idle(tag).await?,
            _ if self.sel.is_none() => self.no(tag, "no mailbox selected").await?,
            "CLOSE" | "UNSELECT" => {
                if name == "CLOSE" && !self.sel.as_ref().unwrap().read_only {
                    self.expunge(None, false).await?;
                }
                self.sel = None;
                self.ok(tag, &format!("{name} completed")).await?;
            }
            "EXPUNGE" => {
                if self.sel.as_ref().unwrap().read_only {
                    self.no(tag, "mailbox is read-only").await?;
                } else {
                    let set = if uid {
                        args.first().and_then(|t| t.as_str())
                    } else {
                        None
                    };
                    self.expunge(set.as_deref(), true).await?;
                    self.ok(tag, "EXPUNGE completed").await?;
                }
            }
            "FETCH" => self.fetch(tag, args, uid).await?,
            "STORE" => self.store(tag, args, uid).await?,
            "COPY" | "MOVE" => self.copy_move(tag, args, uid, name == "MOVE").await?,
            "SEARCH" => self.search(tag, args, uid).await?,
            _ => self.bad(tag, "unknown command").await?,
        }
        Ok(true)
    }

    fn acct(&self) -> Arc<Account> {
        self.account.clone().expect("authenticated")
    }

    async fn login(&mut self, tag: &str, user: &str, pass: &str) -> Res {
        let acct = self
            .accounts
            .iter()
            .find(|a| {
                a.address().eq_ignore_ascii_case(user.trim()) && ct_eq(&a.bridge_password, pass)
            })
            .cloned();
        match acct {
            Some(a) => {
                self.account = Some(a);
                self.ok(tag, &format!("[CAPABILITY {CAPS}] LOGIN completed"))
                    .await
            }
            None => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                self.no(tag, "[AUTHENTICATIONFAILED] Invalid credentials (use the bridge password shown by `onyx-bridge password`)").await
            }
        }
    }

    // ---------- mailbox commands ----------

    async fn find_mailbox(&self, name: &str) -> Option<Mailbox> {
        let name = mutf7_decode(name.trim_end_matches('/'));
        self.acct()
            .state
            .read()
            .await
            .mailbox_by_name(&name)
            .cloned()
    }

    async fn list(&mut self, tag: &str, cmd: &str, args: &[Token]) -> Res {
        let (Some(reference), Some(pattern)) = (
            args.first().and_then(|t| t.as_str()),
            args.last().and_then(|t| t.as_str()),
        ) else {
            return self.bad(tag, "LIST reference pattern").await;
        };
        let resp = if cmd == "LSUB" { "LSUB" } else { "LIST" };
        if pattern.is_empty() {
            self.send(&format!("* {resp} (\\Noselect) \"/\" \"\"\r\n"))
                .await?;
            return self.ok(tag, &format!("{cmd} completed")).await;
        }
        let pattern = mutf7_decode(&format!("{reference}{pattern}"));
        let mailboxes = self.acct().state.read().await.mailboxes.clone();
        let names: Vec<String> = mailboxes.iter().map(imap_name).collect();
        // Parents implied by hierarchical names (e.g. "Projects" for "Projects/2027").
        let mut entries: BTreeMap<String, (bool, Option<&'static str>)> = BTreeMap::new();
        for m in &mailboxes {
            let n = imap_name(m);
            let mut acc = String::new();
            let parts: Vec<&str> = n.split('/').collect();
            for p in &parts[..parts.len() - 1] {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(p);
                entries.entry(acc.clone()).or_insert((false, None));
            }
            entries.insert(n, (true, role_attr(m.role.as_deref())));
        }
        let mut out = String::new();
        for (n, (selectable, special)) in &entries {
            if !proto::list_match(&pattern, n) {
                continue;
            }
            let children = names.iter().any(|x| x.starts_with(&format!("{n}/")));
            let mut attrs = vec![if children {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            }];
            if !selectable {
                attrs.push("\\Noselect");
            }
            if let Some(s) = special {
                attrs.push(s);
            }
            out.push_str(&format!(
                "* {resp} ({}) \"/\" {}\r\n",
                attrs.join(" "),
                qstr(&mutf7_encode(n))
            ));
        }
        self.send(&out).await?;
        self.ok(tag, &format!("{cmd} completed")).await
    }

    async fn status(&mut self, tag: &str, args: &[Token]) -> Res {
        let Some(name) = args.first().and_then(|t| t.as_str()) else {
            return self.bad(tag, "STATUS mailbox (items)").await;
        };
        let _ = self.acct().sync().await;
        let Some(mb) = self.find_mailbox(&name).await else {
            return self.no(tag, "[NONEXISTENT] no such mailbox").await;
        };
        let acct = self.acct();
        let st = acct.state.read().await;
        let msgs = st.msgs.get(&mb.id);
        let total = msgs.map_or(0, |m| m.len());
        let unseen = msgs.map_or(0, |m| m.values().filter(|x| !x.has_flag("\\Seen")).count());
        let uid_next = msgs
            .and_then(|m| m.keys().last())
            .map_or(mb.uid_next, |u| mb.uid_next.max(u + 1));
        let items: Vec<String> = match args.get(1) {
            Some(Token::List(l)) => l.iter().filter_map(|t| t.as_str()).collect(),
            _ => vec![],
        };
        let mut parts = Vec::new();
        for i in items {
            match i.to_ascii_uppercase().as_str() {
                "MESSAGES" => parts.push(format!("MESSAGES {total}")),
                "RECENT" => parts.push("RECENT 0".into()),
                "UIDNEXT" => parts.push(format!("UIDNEXT {uid_next}")),
                "UIDVALIDITY" => parts.push(format!("UIDVALIDITY {}", mb.uid_validity)),
                "UNSEEN" => parts.push(format!("UNSEEN {unseen}")),
                _ => {}
            }
        }
        drop(st);
        self.send(&format!(
            "* STATUS {} ({})\r\n",
            qstr(&mutf7_encode(&imap_name(&mb))),
            parts.join(" ")
        ))
        .await?;
        self.ok(tag, "STATUS completed").await
    }

    async fn select(&mut self, tag: &str, args: &[Token], read_only: bool) -> Res {
        self.sel = None;
        let Some(name) = args.first().and_then(|t| t.as_str()) else {
            return self.bad(tag, "SELECT mailbox").await;
        };
        let _ = self.acct().sync().await;
        let Some(mb) = self.find_mailbox(&name).await else {
            return self.no(tag, "[NONEXISTENT] no such mailbox").await;
        };
        let acct = self.acct();
        let st = acct.state.read().await;
        let empty = BTreeMap::new();
        let msgs = st.msgs.get(&mb.id).unwrap_or(&empty);
        let uids: Vec<u32> = msgs.keys().copied().collect();
        let flags: HashMap<u32, Vec<String>> =
            msgs.iter().map(|(u, m)| (*u, m.flags.clone())).collect();
        let first_unseen = msgs.values().position(|m| !m.has_flag("\\Seen"));
        let uid_next = uids.last().map_or(mb.uid_next, |u| mb.uid_next.max(u + 1));
        drop(st);
        let mut out = format!(
            "* FLAGS ({SYSTEM_FLAGS})\r\n* OK [PERMANENTFLAGS ({SYSTEM_FLAGS} \\*)] Flags permitted\r\n* {} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] Predicted next UID\r\n",
            uids.len(),
            mb.uid_validity,
            uid_next
        );
        if let Some(i) = first_unseen {
            out.push_str(&format!("* OK [UNSEEN {}] First unseen\r\n", i + 1));
        }
        self.send(&out).await?;
        self.sel = Some(Selected {
            mailbox_id: mb.id,
            read_only,
            uids,
            flags,
        });
        self.ok(
            tag,
            &format!(
                "[{}] {} completed",
                if read_only { "READ-ONLY" } else { "READ-WRITE" },
                if read_only { "EXAMINE" } else { "SELECT" }
            ),
        )
        .await
    }

    async fn manage(&mut self, tag: &str, cmd: &str, args: &[Token]) -> Res {
        let Some(name) = args.first().and_then(|t| t.as_str()) else {
            return self.bad(tag, "mailbox name required").await;
        };
        let decoded = mutf7_decode(name.trim_end_matches('/'));
        let acct = self.acct();
        let result = match cmd {
            "SUBSCRIBE" | "UNSUBSCRIBE" => Ok(()),
            "CREATE" => acct.session.create_mailbox(&decoded).await.map(|_| ()),
            "DELETE" => match self.find_mailbox(&name).await {
                Some(mb) if mb.role.is_some() => {
                    return self.no(tag, "cannot delete a system mailbox").await;
                }
                Some(mb) => acct.session.delete_mailbox(mb.id).await.map(|_| ()),
                None => return self.no(tag, "[NONEXISTENT] no such mailbox").await,
            },
            "RENAME" => {
                let Some(new) = args.get(1).and_then(|t| t.as_str()) else {
                    return self.bad(tag, "RENAME old new").await;
                };
                match self.find_mailbox(&name).await {
                    Some(mb) => acct
                        .session
                        .rename_mailbox(mb.id, &mutf7_decode(new.trim_end_matches('/')))
                        .await
                        .map(|_| ()),
                    None => return self.no(tag, "[NONEXISTENT] no such mailbox").await,
                }
            }
            _ => unreachable!(),
        };
        match result {
            Ok(()) => {
                let _ = acct.sync().await;
                self.ok(tag, &format!("{cmd} completed")).await
            }
            Err(e) => self.no(tag, &e.to_string()).await,
        }
    }

    async fn append(&mut self, tag: &str, args: &[Token]) -> Res {
        let Some(name) = args.first().and_then(|t| t.as_str()) else {
            return self.bad(tag, "APPEND mailbox [flags] [date] literal").await;
        };
        let Some(Token::Str(raw)) = args.last() else {
            return self.bad(tag, "message literal required").await;
        };
        let mut flags = Vec::new();
        let mut date = None;
        for t in &args[1..args.len() - 1] {
            match t {
                Token::List(l) => flags = l.iter().filter_map(|x| x.as_str()).collect(),
                Token::Str(s) => date = proto::parse_datetime(&String::from_utf8_lossy(s)),
                _ => {}
            }
        }
        let Some(mb) = self.find_mailbox(&name).await else {
            return self.no(tag, "[TRYCREATE] no such mailbox").await;
        };
        let acct = self.acct();
        // Mail clients upload their own copy of sent mail; we already stored one.
        if mb.role.as_deref() == Some(role::SENT) {
            let summary = onyx_crypto::mime::summarize(raw, 0);
            if let Some(mid) = summary.message_id.as_deref() {
                let _ = acct.sync().await;
                let st = acct.state.read().await;
                if let Some(existing) = st.msgs.get(&mb.id).and_then(|m| {
                    m.values()
                        .find(|x| x.summary.message_id.as_deref() == Some(mid))
                }) {
                    let uid = existing.uid;
                    drop(st);
                    return self
                        .ok(
                            tag,
                            &format!(
                                "[APPENDUID {} {uid}] APPEND completed (already stored)",
                                mb.uid_validity
                            ),
                        )
                        .await;
                }
            }
        }
        match acct.session.append(mb.id, raw, &flags, date).await {
            Ok(meta) => {
                let _ = acct.sync().await;
                self.update(false).await?;
                self.ok(
                    tag,
                    &format!(
                        "[APPENDUID {} {}] APPEND completed",
                        mb.uid_validity, meta.uid
                    ),
                )
                .await
            }
            Err(e) => self.no(tag, &e.to_string()).await,
        }
    }

    // ---------- selected state ----------

    /// Send untagged EXISTS / EXPUNGE / FETCH for changes since the client last looked.
    async fn update(&mut self, expunge_ok: bool) -> Res {
        let Some(sel) = self.sel.as_mut() else {
            return Ok(());
        };
        let acct = self.account.clone().unwrap();
        let st = acct.state.read().await;
        let empty = BTreeMap::new();
        let cur = st.msgs.get(&sel.mailbox_id).unwrap_or(&empty);
        let mut out = String::new();
        if expunge_ok {
            let mut i = sel.uids.len();
            while i > 0 {
                i -= 1;
                let u = sel.uids[i];
                if !cur.contains_key(&u) {
                    out.push_str(&format!("* {} EXPUNGE\r\n", i + 1));
                    sel.uids.remove(i);
                    sel.flags.remove(&u);
                }
            }
        }
        let max = sel.uids.last().copied().unwrap_or(0);
        let new: Vec<u32> = cur.keys().copied().filter(|u| *u > max).collect();
        if !new.is_empty() {
            for u in &new {
                sel.flags.insert(*u, cur[u].flags.clone());
            }
            sel.uids.extend(new);
            out.push_str(&format!("* {} EXISTS\r\n", sel.uids.len()));
        }
        for (i, u) in sel.uids.iter().enumerate() {
            if let Some(m) = cur.get(u)
                && sel.flags.get(u) != Some(&m.flags)
            {
                out.push_str(&format!(
                    "* {} FETCH (UID {} FLAGS {})\r\n",
                    i + 1,
                    u,
                    flags_str(&m.flags)
                ));
                sel.flags.insert(*u, m.flags.clone());
            }
        }
        drop(st);
        if !out.is_empty() {
            self.send(&out).await?;
        }
        Ok(())
    }

    async fn sync_and_update(&mut self, expunge_ok: bool) -> Res {
        if let Some(a) = &self.account {
            let _ = a.sync().await;
        }
        self.update(expunge_ok).await
    }

    /// Resolve a sequence set (or UID set) to (seq, uid) pairs in the current view.
    fn resolve(&self, set: &str, uid: bool) -> Option<Vec<(u32, u32)>> {
        let sel = self.sel.as_ref()?;
        let max = if uid {
            sel.uids.last().copied().unwrap_or(0)
        } else {
            sel.uids.len() as u32
        };
        // With an empty mailbox "*" has no value; nothing matches.
        let set = SeqSet::parse(set, max.max(if sel.uids.is_empty() { 0 } else { 1 }))?;
        Some(
            sel.uids
                .iter()
                .enumerate()
                .filter(|(i, u)| {
                    if uid {
                        set.contains(**u)
                    } else {
                        set.contains(*i as u32 + 1)
                    }
                })
                .map(|(i, u)| (i as u32 + 1, *u))
                .collect(),
        )
    }

    async fn messages(&self, pairs: &[(u32, u32)]) -> Vec<(u32, Msg)> {
        let sel = self.sel.as_ref().unwrap();
        let acct = self.acct();
        let st = acct.state.read().await;
        let Some(map) = st.msgs.get(&sel.mailbox_id) else {
            return vec![];
        };
        pairs
            .iter()
            .filter_map(|(s, u)| map.get(u).map(|m| (*s, m.clone())))
            .collect()
    }

    async fn fetch(&mut self, tag: &str, args: &[Token], uid: bool) -> Res {
        let (Some(set), Some(attr_tok)) = (args.first().and_then(|t| t.as_str()), args.get(1))
        else {
            return self.bad(tag, "FETCH set attributes").await;
        };
        let mut attrs = match fetch::parse_attrs(attr_tok) {
            Ok(a) => a,
            Err(e) => return self.bad(tag, &e).await,
        };
        if uid && !attrs.iter().any(|a| matches!(a, Attr::Uid)) {
            attrs.insert(0, Attr::Uid);
        }
        let Some(pairs) = self.resolve(&set, uid) else {
            return self.bad(tag, "invalid sequence set").await;
        };
        let msgs = self.messages(&pairs).await;
        let acct = self.acct();
        let read_only = self.sel.as_ref().unwrap().read_only;
        let sets_seen = !read_only && attrs.iter().any(|a| a.sets_seen());

        let needs_raw = |m: &Msg| {
            attrs.iter().any(|a| {
                a.needs_raw() || (a.needs_header() && (m.header.is_none() || m.raw_size.is_none()))
            })
        };
        // Download (and decrypt) bodies concurrently, keeping order.
        let jobs: Vec<(u32, Msg, bool)> = msgs
            .into_iter()
            .map(|(s, m)| {
                let n = needs_raw(&m);
                (s, m, n)
            })
            .collect();
        let acct2 = acct.clone();
        let mut stream = futures::stream::iter(jobs.into_iter().map(move |(s, m, need)| {
            let acct = acct2.clone();
            async move {
                let raw = if need {
                    Some(acct.raw(m.id).await)
                } else {
                    None
                };
                (s, m, raw)
            }
        }))
        .buffered(6);

        while let Some((seq, mut m, raw)) = stream.next().await {
            let raw = match raw {
                Some(Ok(r)) => Some(r),
                Some(Err(e)) => {
                    tracing::warn!("fetching message {}: {e}", m.id);
                    self.send(&format!("* NO cannot fetch message {seq}: {e}\r\n"))
                        .await?;
                    continue;
                }
                None => None,
            };
            if let Some(r) = &raw {
                m.raw_size = Some(r.len() as u64);
                m.header = Some(r[..onyx_crypto::mime::find_header_end(r)].to_vec());
            }
            if sets_seen && !m.has_flag("\\Seen") {
                let req = UpdateMessageRequest {
                    add_flags: vec!["\\Seen".into()],
                    ..Default::default()
                };
                if let Ok(meta) = acct.session.update_message(m.id, &req).await {
                    m.flags = meta.flags.clone();
                    self.apply_flags(m.uid, &meta.flags).await;
                }
            }
            let mut items: Vec<Vec<u8>> = Vec::new();
            let mut sent_flags = false;
            for a in &attrs {
                match a {
                    Attr::Uid => items.push(format!("UID {}", m.uid).into_bytes()),
                    Attr::Flags => {
                        items.push(format!("FLAGS {}", flags_str(&m.flags)).into_bytes());
                        sent_flags = true;
                    }
                    Attr::InternalDate => items.push(
                        format!("INTERNALDATE {}", internal_date(m.received_at)).into_bytes(),
                    ),
                    Attr::Rfc822Size => items.push(
                        format!("RFC822.SIZE {}", m.raw_size.unwrap_or(m.enc_size)).into_bytes(),
                    ),
                    Attr::ModSeq => {}
                    Attr::Envelope => {
                        let mut v = b"ENVELOPE ".to_vec();
                        v.extend(fetch::envelope(m.header.as_deref().unwrap_or_default()));
                        items.push(v);
                    }
                    Attr::Body | Attr::BodyStructure => {
                        let ext = matches!(a, Attr::BodyStructure);
                        let bs = fetch::bodystructure(
                            raw.as_deref().map(|v| v.as_slice()).unwrap_or_default(),
                            ext,
                        );
                        items.push(
                            format!("{} {bs}", if ext { "BODYSTRUCTURE" } else { "BODY" })
                                .into_bytes(),
                        );
                    }
                    Attr::Rfc822 => items.push(fetch::render_bytes_item(
                        "RFC822",
                        raw.as_deref().map(|v| v.as_slice()).unwrap_or_default(),
                    )),
                    Attr::Rfc822Header => items.push(fetch::render_bytes_item(
                        "RFC822.HEADER",
                        m.header.as_deref().unwrap_or_default(),
                    )),
                    Attr::Rfc822Text => {
                        let r = raw.as_deref().map(|v| v.as_slice()).unwrap_or_default();
                        items.push(fetch::render_bytes_item(
                            "RFC822.TEXT",
                            &r[onyx_crypto::mime::find_header_end(r)..],
                        ));
                    }
                    Attr::Section(sec) => {
                        let data = match &raw {
                            Some(r) => fetch::section_bytes(r, m.header.as_deref(), sec),
                            None => fetch::section_bytes(
                                m.header.as_deref().unwrap_or_default(),
                                m.header.as_deref(),
                                sec,
                            ),
                        };
                        items.push(fetch::render_section(sec, &data));
                    }
                }
            }
            if sets_seen && !sent_flags {
                items.push(format!("FLAGS {}", flags_str(&m.flags)).into_bytes());
            }
            let mut line = format!("* {seq} FETCH (").into_bytes();
            line.extend(items.join(&b' '));
            line.extend_from_slice(b")\r\n");
            self.send_bytes(&line).await?;
        }
        drop(stream);
        acct.save_snapshot().await;
        self.update(uid).await?;
        self.ok(
            tag,
            if uid {
                "UID FETCH completed"
            } else {
                "FETCH completed"
            },
        )
        .await
    }

    /// Record flags we changed ourselves (so no duplicate untagged FETCH is sent).
    async fn apply_flags(&mut self, uid: u32, flags: &[String]) {
        let Some(sel) = self.sel.as_mut() else { return };
        sel.flags.insert(uid, flags.to_vec());
        let acct = self.account.clone().unwrap();
        let mut st = acct.state.write().await;
        if let Some(m) = st
            .msgs
            .get_mut(&sel.mailbox_id)
            .and_then(|m| m.get_mut(&uid))
        {
            m.flags = flags.to_vec();
        }
    }

    async fn store(&mut self, tag: &str, args: &[Token], uid: bool) -> Res {
        if self.sel.as_ref().unwrap().read_only {
            return self.no(tag, "mailbox is read-only").await;
        }
        let (Some(set), Some(op)) = (
            args.first().and_then(|t| t.as_str()),
            args.get(1).and_then(|t| t.as_str()),
        ) else {
            return self.bad(tag, "STORE set op flags").await;
        };
        let flags: Vec<String> = match args.get(2) {
            Some(Token::List(l)) => l.iter().filter_map(|t| t.as_str()).collect(),
            Some(_) => args[2..].iter().filter_map(|x| x.as_str()).collect(),
            None => vec![],
        };
        let op_u = op.to_ascii_uppercase();
        let silent = op_u.ends_with(".SILENT");
        let mode = op_u.trim_end_matches(".SILENT");
        let req = match mode {
            "FLAGS" => UpdateMessageRequest {
                flags: Some(flags),
                ..Default::default()
            },
            "+FLAGS" => UpdateMessageRequest {
                add_flags: flags,
                ..Default::default()
            },
            "-FLAGS" => UpdateMessageRequest {
                remove_flags: flags,
                ..Default::default()
            },
            _ => return self.bad(tag, "bad STORE operation").await,
        };
        let Some(pairs) = self.resolve(&set, uid) else {
            return self.bad(tag, "invalid sequence set").await;
        };
        let msgs = self.messages(&pairs).await;
        let acct = self.acct();
        let mut out = String::new();
        for (seq, m) in msgs {
            match acct.session.update_message(m.id, &req).await {
                Ok(meta) => {
                    self.apply_flags(m.uid, &meta.flags).await;
                    if !silent {
                        let uid_part = if uid {
                            format!("UID {} ", m.uid)
                        } else {
                            String::new()
                        };
                        out.push_str(&format!(
                            "* {seq} FETCH ({uid_part}FLAGS {})\r\n",
                            flags_str(&meta.flags)
                        ));
                    }
                }
                Err(e) => return self.no(tag, &e.to_string()).await,
            }
        }
        self.send(&out).await?;
        self.ok(tag, "STORE completed").await
    }

    async fn copy_move(&mut self, tag: &str, args: &[Token], uid: bool, is_move: bool) -> Res {
        let (Some(set), Some(dest)) = (
            args.first().and_then(|t| t.as_str()),
            args.get(1).and_then(|t| t.as_str()),
        ) else {
            return self.bad(tag, "COPY set mailbox").await;
        };
        let Some(target) = self.find_mailbox(&dest).await else {
            return self.no(tag, "[TRYCREATE] no such mailbox").await;
        };
        if is_move && self.sel.as_ref().unwrap().read_only {
            return self.no(tag, "mailbox is read-only").await;
        }
        let Some(pairs) = self.resolve(&set, uid) else {
            return self.bad(tag, "invalid sequence set").await;
        };
        let msgs = self.messages(&pairs).await;
        let acct = self.acct();
        let (mut src, mut dst) = (Vec::new(), Vec::new());
        for (_, m) in &msgs {
            let r = if is_move {
                acct.session
                    .update_message(
                        m.id,
                        &UpdateMessageRequest {
                            mailbox_id: Some(target.id),
                            ..Default::default()
                        },
                    )
                    .await
            } else {
                acct.session.copy_message(m.id, target.id).await
            };
            match r {
                Ok(meta) => {
                    src.push(m.uid.to_string());
                    dst.push(meta.uid.to_string());
                }
                Err(e) => return self.no(tag, &e.to_string()).await,
            }
        }
        let _ = acct.sync().await;
        let code = if src.is_empty() {
            String::new()
        } else {
            format!(
                "[COPYUID {} {} {}] ",
                target.uid_validity,
                src.join(","),
                dst.join(",")
            )
        };
        if is_move {
            if !code.is_empty() {
                self.send(&format!("* OK {code}Moved\r\n")).await?;
            }
            self.update(true).await?;
            self.ok(tag, "MOVE completed").await
        } else {
            self.update(false).await?;
            self.ok(tag, &format!("{code}COPY completed")).await
        }
    }

    async fn expunge(&mut self, uid_set: Option<&str>, report: bool) -> Res {
        let sel = self.sel.as_ref().unwrap();
        let pairs: Vec<(u32, u32)> = match uid_set {
            Some(s) => self.resolve(s, true).unwrap_or_default(),
            None => sel
                .uids
                .iter()
                .enumerate()
                .map(|(i, u)| (i as u32 + 1, *u))
                .collect(),
        };
        let msgs = self.messages(&pairs).await;
        let acct = self.acct();
        for (_, m) in msgs.iter().filter(|(_, m)| m.has_flag("\\Deleted")) {
            if let Err(e) = acct.session.delete_message(m.id).await {
                tracing::warn!("expunge {}: {e}", m.id);
            }
        }
        let _ = acct.sync().await;
        if report {
            self.update(true).await?;
        } else if let Some(sel) = self.sel.as_mut() {
            // CLOSE: silently drop expunged messages from the view.
            let st = acct.state.read().await;
            let cur = st.msgs.get(&sel.mailbox_id);
            sel.uids.retain(|u| cur.is_some_and(|c| c.contains_key(u)));
        }
        Ok(())
    }

    async fn search(&mut self, tag: &str, args: &[Token], uid: bool) -> Res {
        let key = match search::parse(args) {
            Ok(k) => k,
            Err(e) => return self.bad(tag, &e).await,
        };
        let sel = self.sel.as_ref().unwrap();
        let all: Vec<(u32, u32)> = sel
            .uids
            .iter()
            .enumerate()
            .map(|(i, u)| (i as u32 + 1, *u))
            .collect();
        let max_seq = all.len() as u32;
        let max_uid = sel.uids.last().copied().unwrap_or(0);
        let msgs = self.messages(&all).await;
        let acct = self.acct();
        let mut hits = Vec::new();
        for (seq, m) in &msgs {
            let raw = if key.needs_raw() {
                acct.raw(m.id).await.ok()
            } else {
                None
            };
            let ctx = search::Ctx {
                seq: *seq,
                max_seq,
                max_uid,
                msg: m,
                raw: raw.as_deref().map(|v| v.as_slice()),
            };
            if search::eval(&key, &ctx) {
                hits.push(if uid { m.uid } else { *seq });
            }
        }
        let list: Vec<String> = hits.iter().map(|n| n.to_string()).collect();
        self.send(&format!(
            "* SEARCH{}{}\r\n",
            if list.is_empty() { "" } else { " " },
            list.join(" ")
        ))
        .await?;
        self.ok(tag, "SEARCH completed").await
    }

    async fn idle(&mut self, tag: &str) -> Res {
        let acct = self.acct();
        let mut rx = acct.changed.subscribe();
        self.send("+ idling\r\n").await?;
        self.w.flush().await?;
        self.update(true).await?;
        self.w.flush().await?;
        let mut buf = Vec::new();
        let deadline = tokio::time::sleep(Duration::from_secs(29 * 60));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                r = self.r.read_until(b'\n', &mut buf) => {
                    let n = r?;
                    if n == 0 {
                        return Ok(());
                    }
                    if String::from_utf8_lossy(&buf).trim().eq_ignore_ascii_case("DONE") {
                        break;
                    }
                    buf.clear();
                }
                c = rx.changed() => {
                    if c.is_err() { break; }
                    self.update(true).await?;
                    self.w.flush().await?;
                }
                _ = &mut deadline => break,
            }
        }
        self.ok(tag, "IDLE terminated").await
    }
}
