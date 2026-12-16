//! A small, strict SMTP server engine.
//!
//! Supports EHLO/HELO, STARTTLS, AUTH PLAIN/LOGIN (only after TLS unless
//! explicitly allowed, e.g. on loopback), MAIL/RCPT with SIZE, 8BITMIME,
//! SMTPUTF8, PIPELINING, DATA, RSET, NOOP, QUIT. Policy decisions are
//! delegated to a [`Handler`].

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsAcceptor;

/// An SMTP reply: code + text (may contain multiple lines separated by `\n`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

impl Reply {
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
    pub fn ok() -> Self {
        Self::new(250, "2.0.0 OK")
    }
    pub fn temp_fail(text: impl Into<String>) -> Self {
        Self::new(451, text)
    }
    pub fn perm_fail(text: impl Into<String>) -> Self {
        Self::new(550, text)
    }
    fn render(&self) -> String {
        let lines: Vec<&str> = self.text.split('\n').collect();
        let mut out = String::new();
        for (i, l) in lines.iter().enumerate() {
            let sep = if i + 1 == lines.len() { ' ' } else { '-' };
            out.push_str(&format!("{}{}{}\r\n", self.code, sep, l.trim_end()));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Name announced in the greeting and EHLO response.
    pub hostname: String,
    /// Maximum accepted message size in bytes.
    pub max_message_size: usize,
    pub max_recipients: usize,
    /// Offer AUTH at all.
    pub enable_auth: bool,
    /// Require AUTH before MAIL FROM (submission).
    pub require_auth: bool,
    /// Allow AUTH over an unencrypted connection (only sensible on loopback).
    pub allow_plaintext_auth: bool,
    /// Idle timeout per command.
    pub timeout: Duration,
    /// Speak LMTP (RFC 2033) instead of SMTP: `LHLO` replaces `EHLO`/`HELO`
    /// and DATA gets one reply per accepted recipient.
    pub lmtp: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostname: "localhost".into(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            enable_auth: false,
            require_auth: false,
            allow_plaintext_auth: false,
            timeout: Duration::from_secs(300),
            lmtp: false,
        }
    }
}

/// Information about the current connection, passed to the handler.
#[derive(Debug, Clone)]
pub struct Session {
    pub peer: SocketAddr,
    pub helo: String,
    pub tls: bool,
    /// Set after a successful AUTH.
    pub authenticated_as: Option<String>,
}

/// One message transaction.
#[derive(Debug, Clone, Default)]
pub struct Envelope {
    /// Reverse path; empty for bounces (`MAIL FROM:<>`).
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
}

/// Policy and delivery callbacks.
pub trait Handler: Send + Sync + 'static {
    /// Called once per connection before the greeting. Return `Err` to refuse.
    fn connect(&self, _session: &Session) -> impl Future<Output = Result<(), Reply>> + Send {
        async { Ok(()) }
    }

    /// Verify credentials. Returns the identity on success.
    fn auth(
        &self,
        _session: &Session,
        _user: &str,
        _pass: &str,
    ) -> impl Future<Output = Option<String>> + Send {
        async { None }
    }

    fn mail_from(
        &self,
        _session: &Session,
        _from: &str,
    ) -> impl Future<Output = Result<(), Reply>> + Send {
        async { Ok(()) }
    }

    fn rcpt_to(
        &self,
        session: &Session,
        env: &Envelope,
        rcpt: &str,
    ) -> impl Future<Output = Result<(), Reply>> + Send;

    /// Deliver a complete message. `data` is the raw message with CRLF line
    /// endings, dot-unstuffed, without the terminating `.`.
    fn data(
        &self,
        session: &Session,
        env: &Envelope,
        data: Vec<u8>,
    ) -> impl Future<Output = Result<(), Reply>> + Send;

    /// LMTP delivery: return one reply per recipient in `env.rcpt_to`, in order.
    /// The default delivers once with [`Handler::data`] and repeats its reply.
    fn data_lmtp(
        &self,
        session: &Session,
        env: &Envelope,
        data: Vec<u8>,
    ) -> impl Future<Output = Vec<Reply>> + Send {
        async move {
            let r = match self.data(session, env, data).await {
                Ok(()) => Reply::new(250, "2.0.0 Message accepted"),
                Err(r) => r,
            };
            vec![r; env.rcpt_to.len()]
        }
    }
}

const MAX_LINE: usize = 4096;

enum Outcome {
    Quit,
    StartTls,
}

/// Serve one connection. `tls` enables STARTTLS.
pub async fn serve<S, H>(
    stream: S,
    peer: SocketAddr,
    cfg: Arc<Config>,
    tls: Option<TlsAcceptor>,
    handler: Arc<H>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler,
{
    let mut session = Session {
        peer,
        helo: String::new(),
        tls: false,
        authenticated_as: None,
    };
    if let Err(r) = handler.connect(&session).await {
        let mut stream = stream;
        stream.write_all(r.render().as_bytes()).await?;
        return Ok(());
    }
    let mut reader = BufReader::new(stream);
    write(&mut reader, &greeting(&cfg)).await?;
    match session_loop(&mut reader, &mut session, &cfg, tls.is_some(), &*handler).await? {
        Outcome::Quit => Ok(()),
        Outcome::StartTls => {
            // Refuse if the client pipelined data after STARTTLS (command injection).
            if !reader.buffer().is_empty() {
                return Ok(());
            }
            let inner = reader.into_inner();
            let tls_stream = tls
                .expect("STARTTLS only offered with acceptor")
                .accept(inner)
                .await?;
            session.tls = true;
            session.helo.clear();
            let mut reader = BufReader::new(tls_stream);
            session_loop(&mut reader, &mut session, &cfg, false, &*handler).await?;
            Ok(())
        }
    }
}

/// Serve a connection that is already TLS (implicit TLS, e.g. port 465).
pub async fn serve_tls<S, H>(
    stream: S,
    peer: SocketAddr,
    cfg: Arc<Config>,
    handler: Arc<H>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler,
{
    let mut session = Session {
        peer,
        helo: String::new(),
        tls: true,
        authenticated_as: None,
    };
    let mut reader = BufReader::new(stream);
    write(&mut reader, &greeting(&cfg)).await?;
    session_loop(&mut reader, &mut session, &cfg, false, &*handler).await?;
    Ok(())
}

fn greeting(cfg: &Config) -> Reply {
    let proto = if cfg.lmtp { "LMTP" } else { "ESMTP" };
    Reply::new(220, format!("{} {proto} OnyxMail", cfg.hostname))
}

async fn write<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut BufReader<S>,
    r: &Reply,
) -> std::io::Result<()> {
    let w = s.get_mut();
    w.write_all(r.render().as_bytes()).await?;
    w.flush().await
}

/// Read one CRLF (or LF) terminated line, bounded in length.
async fn read_line<S: AsyncRead + Unpin>(
    s: &mut BufReader<S>,
    max: usize,
    timeout: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let fut = async {
        loop {
            let avail = s.fill_buf().await?;
            if avail.is_empty() {
                return Ok::<_, std::io::Error>(if buf.is_empty() { None } else { Some(()) });
            }
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&avail[..=pos]);
                s.consume(pos + 1);
                return Ok(Some(()));
            }
            let n = avail.len();
            buf.extend_from_slice(avail);
            s.consume(n);
            if buf.len() > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
        Ok(Err(e)) => Err(e),
        Ok(Ok(None)) => Ok(None),
        Ok(Ok(Some(()))) => {
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            Ok(Some(buf))
        }
    }
}

/// Parse `<addr> [PARAMS]` after `FROM:` / `TO:`.
fn parse_path(arg: &str) -> Option<(String, Vec<(String, String)>)> {
    let arg = arg.trim_start();
    let (addr, rest) = if let Some(stripped) = arg.strip_prefix('<') {
        let end = stripped.find('>')?;
        (&stripped[..end], &stripped[end + 1..])
    } else {
        // Be lenient with clients that omit the brackets.
        match arg.find(' ') {
            Some(i) => (&arg[..i], &arg[i..]),
            None => (arg, ""),
        }
    };
    // Strip source routes (@a,@b:user@host).
    let addr = addr.rsplit(':').next().unwrap_or(addr).trim();
    if addr.len() > 320 || addr.contains(|c: char| c.is_whitespace() || c == '<' || c == '>') {
        return None;
    }
    let params = rest
        .split_whitespace()
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_ascii_uppercase(), v.to_string()),
            None => (p.to_ascii_uppercase(), String::new()),
        })
        .collect();
    Some((addr.to_string(), params))
}

/// Very small address sanity check: `local@domain` with a dot-less domain allowed.
pub fn valid_address(addr: &str) -> bool {
    match addr.rsplit_once('@') {
        Some((l, d)) => {
            !l.is_empty()
                && !d.is_empty()
                && !d.starts_with('.')
                && !d.ends_with('.')
                && !d.contains("..")
                && l.len() <= 64
        }
        None => false,
    }
}

fn b64d(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

fn b64e(s: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

async fn session_loop<S, H>(
    s: &mut BufReader<S>,
    session: &mut Session,
    cfg: &Config,
    offer_starttls: bool,
    handler: &H,
) -> std::io::Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler,
{
    let mut env: Option<Envelope> = None;
    let mut errors = 0u32;
    let auth_allowed =
        |session: &Session| cfg.enable_auth && (session.tls || cfg.allow_plaintext_auth);

    loop {
        if errors > 10 {
            write(s, &Reply::new(421, "4.7.0 Too many errors")).await?;
            return Ok(Outcome::Quit);
        }
        let Some(line) = read_line(s, MAX_LINE, cfg.timeout).await? else {
            return Ok(Outcome::Quit);
        };
        let line = String::from_utf8_lossy(&line).into_owned();
        let (verb, arg) = match line.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
            None => (line.trim().to_ascii_uppercase(), String::new()),
        };

        let reply = match verb.as_str() {
            "EHLO" | "HELO" if cfg.lmtp => {
                errors += 1;
                Reply::new(500, "5.5.1 This is an LMTP server, use LHLO")
            }
            "LHLO" if !cfg.lmtp => {
                errors += 1;
                Reply::new(502, "5.5.2 Command not implemented")
            }
            "EHLO" | "HELO" | "LHLO" => {
                if arg.is_empty() {
                    Reply::new(501, "5.5.4 Hostname required")
                } else {
                    session.helo = arg.clone();
                    env = None;
                    if verb == "HELO" {
                        Reply::new(250, format!("{} Hello {}", cfg.hostname, arg))
                    } else {
                        let mut caps = vec![
                            format!("{} Hello {}", cfg.hostname, arg),
                            "PIPELINING".into(),
                            format!("SIZE {}", cfg.max_message_size),
                            "8BITMIME".into(),
                            "SMTPUTF8".into(),
                            "ENHANCEDSTATUSCODES".into(),
                        ];
                        if offer_starttls && !session.tls {
                            caps.push("STARTTLS".into());
                        }
                        if auth_allowed(session) {
                            caps.push("AUTH PLAIN LOGIN".into());
                        }
                        Reply::new(250, caps.join("\n"))
                    }
                }
            }
            "STARTTLS" => {
                if !offer_starttls || session.tls {
                    Reply::new(502, "5.5.1 STARTTLS not available")
                } else {
                    write(s, &Reply::new(220, "2.0.0 Ready to start TLS")).await?;
                    return Ok(Outcome::StartTls);
                }
            }
            "AUTH" => {
                if !auth_allowed(session) {
                    Reply::new(
                        538,
                        "5.7.11 Encryption required for requested authentication mechanism",
                    )
                } else if session.authenticated_as.is_some() {
                    Reply::new(503, "5.5.1 Already authenticated")
                } else {
                    let mut parts = arg.splitn(2, ' ');
                    let mech = parts.next().unwrap_or("").to_ascii_uppercase();
                    let initial = parts.next().map(str::to_string);
                    let creds: Option<(String, String)> = match mech.as_str() {
                        "PLAIN" => {
                            let resp = match initial {
                                Some(r) => Some(r),
                                None => {
                                    write(s, &Reply::new(334, "")).await?;
                                    read_line(s, MAX_LINE, cfg.timeout)
                                        .await?
                                        .map(|l| String::from_utf8_lossy(&l).into_owned())
                                }
                            };
                            resp.and_then(|r| b64d(&r)).and_then(|raw| {
                                let mut it = raw.split(|&b| b == 0);
                                let _authz = it.next()?;
                                let u = String::from_utf8(it.next()?.to_vec()).ok()?;
                                let p = String::from_utf8(it.next()?.to_vec()).ok()?;
                                Some((u, p))
                            })
                        }
                        "LOGIN" => {
                            let user = match initial.and_then(|i| b64d(&i)) {
                                Some(u) => Some(u),
                                None => {
                                    write(s, &Reply::new(334, b64e(b"Username:"))).await?;
                                    read_line(s, MAX_LINE, cfg.timeout)
                                        .await?
                                        .and_then(|l| b64d(&String::from_utf8_lossy(&l)))
                                }
                            };
                            match user {
                                Some(u) => {
                                    write(s, &Reply::new(334, b64e(b"Password:"))).await?;
                                    let p = read_line(s, MAX_LINE, cfg.timeout)
                                        .await?
                                        .and_then(|l| b64d(&String::from_utf8_lossy(&l)));
                                    p.and_then(|p| {
                                        Some((
                                            String::from_utf8(u).ok()?,
                                            String::from_utf8(p).ok()?,
                                        ))
                                    })
                                }
                                None => None,
                            }
                        }
                        _ => {
                            write(
                                s,
                                &Reply::new(504, "5.5.4 Unrecognized authentication type"),
                            )
                            .await?;
                            continue;
                        }
                    };
                    match creds {
                        None => Reply::new(501, "5.5.2 Cannot decode response"),
                        Some((u, p)) => match handler.auth(session, &u, &p).await {
                            Some(id) => {
                                session.authenticated_as = Some(id);
                                Reply::new(235, "2.7.0 Authentication successful")
                            }
                            None => {
                                errors += 3;
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                Reply::new(535, "5.7.8 Authentication credentials invalid")
                            }
                        },
                    }
                }
            }
            "MAIL" => {
                if session.helo.is_empty() {
                    Reply::new(503, "5.5.1 Say EHLO first")
                } else if env.is_some() {
                    Reply::new(503, "5.5.1 Nested MAIL command")
                } else if cfg.require_auth && session.authenticated_as.is_none() {
                    Reply::new(530, "5.7.0 Authentication required")
                } else if !arg.to_ascii_uppercase().starts_with("FROM:") {
                    Reply::new(501, "5.5.4 Syntax: MAIL FROM:<address>")
                } else {
                    match parse_path(&arg[5..]) {
                        None => Reply::new(501, "5.1.7 Bad sender address syntax"),
                        Some((from, params)) => {
                            let size: usize = params
                                .iter()
                                .find(|(k, _)| k == "SIZE")
                                .and_then(|(_, v)| v.parse().ok())
                                .unwrap_or(0);
                            if size > cfg.max_message_size {
                                Reply::new(
                                    552,
                                    "5.3.4 Message size exceeds fixed maximum message size",
                                )
                            } else if !from.is_empty() && !valid_address(&from) {
                                Reply::new(501, "5.1.7 Bad sender address syntax")
                            } else {
                                match handler.mail_from(session, &from).await {
                                    Ok(()) => {
                                        env = Some(Envelope {
                                            mail_from: from,
                                            rcpt_to: vec![],
                                        });
                                        Reply::new(250, "2.1.0 Sender OK")
                                    }
                                    Err(r) => r,
                                }
                            }
                        }
                    }
                }
            }
            "RCPT" => match env.as_mut() {
                None => Reply::new(503, "5.5.1 Need MAIL command"),
                Some(e) => {
                    if !arg.to_ascii_uppercase().starts_with("TO:") {
                        Reply::new(501, "5.5.4 Syntax: RCPT TO:<address>")
                    } else if e.rcpt_to.len() >= cfg.max_recipients {
                        Reply::new(452, "4.5.3 Too many recipients")
                    } else {
                        match parse_path(&arg[3..]) {
                            Some((rcpt, _)) if valid_address(&rcpt) => {
                                if e.rcpt_to.iter().any(|r| r.eq_ignore_ascii_case(&rcpt)) {
                                    Reply::new(250, "2.1.5 Recipient OK")
                                } else {
                                    match handler.rcpt_to(session, e, &rcpt).await {
                                        Ok(()) => {
                                            e.rcpt_to.push(rcpt);
                                            Reply::new(250, "2.1.5 Recipient OK")
                                        }
                                        Err(r) => {
                                            errors += 1;
                                            r
                                        }
                                    }
                                }
                            }
                            _ => Reply::new(501, "5.1.3 Bad recipient address syntax"),
                        }
                    }
                }
            },
            "DATA" => match env.take() {
                None => Reply::new(503, "5.5.1 Need MAIL command"),
                Some(e) if e.rcpt_to.is_empty() => {
                    env = Some(e);
                    Reply::new(554, "5.5.1 No valid recipients")
                }
                Some(e) => {
                    write(
                        s,
                        &Reply::new(354, "Start mail input; end with <CRLF>.<CRLF>"),
                    )
                    .await?;
                    let data = read_data(s, cfg).await?;
                    if cfg.lmtp {
                        let replies = match data {
                            DataResult::Eof => return Ok(Outcome::Quit),
                            DataResult::TooBig => {
                                vec![Reply::new(552, "5.3.4 Message too big"); e.rcpt_to.len()]
                            }
                            DataResult::Ok(data) => {
                                let mut r = handler.data_lmtp(session, &e, data).await;
                                r.resize(e.rcpt_to.len(), Reply::temp_fail("4.3.0 No status"));
                                r
                            }
                        };
                        for r in &replies {
                            write(s, r).await?;
                        }
                        continue;
                    }
                    match data {
                        DataResult::TooBig => Reply::new(552, "5.3.4 Message too big"),
                        DataResult::Eof => return Ok(Outcome::Quit),
                        DataResult::Ok(data) => match handler.data(session, &e, data).await {
                            Ok(()) => Reply::new(250, "2.0.0 Message accepted"),
                            Err(r) => r,
                        },
                    }
                }
            },
            "BDAT" => Reply::new(502, "5.5.1 BDAT not supported"),
            "RSET" => {
                env = None;
                Reply::ok()
            }
            "NOOP" => Reply::ok(),
            "VRFY" => Reply::new(252, "2.5.2 Cannot VRFY user"),
            "QUIT" => {
                write(s, &Reply::new(221, "2.0.0 Bye")).await?;
                return Ok(Outcome::Quit);
            }
            "" => {
                errors += 1;
                Reply::new(500, "5.5.2 Syntax error")
            }
            _ => {
                errors += 1;
                Reply::new(502, "5.5.2 Command not implemented")
            }
        };
        write(s, &reply).await?;
    }
}

enum DataResult {
    Ok(Vec<u8>),
    TooBig,
    Eof,
}

async fn read_data<S: AsyncRead + Unpin>(
    s: &mut BufReader<S>,
    cfg: &Config,
) -> std::io::Result<DataResult> {
    let mut out = Vec::new();
    let mut too_big = false;
    loop {
        // DATA lines may be up to 998 chars by RFC, but be lenient.
        let mut line = Vec::new();
        let n = tokio::time::timeout(
            cfg.timeout,
            s.take(1024 * 1024).read_until(b'\n', &mut line),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))??;
        if n == 0 {
            return Ok(DataResult::Eof);
        }
        let content = line.strip_suffix(b"\n").unwrap_or(&line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content == b"." {
            break;
        }
        let content = content.strip_prefix(b".").unwrap_or(content);
        if !too_big {
            if out.len() + content.len() + 2 > cfg.max_message_size {
                too_big = true;
                out = Vec::new();
            } else {
                out.extend_from_slice(content);
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    Ok(if too_big {
        DataResult::TooBig
    } else {
        DataResult::Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct H(Mutex<Vec<(Envelope, Vec<u8>)>>);

    impl Handler for H {
        async fn auth(&self, _s: &Session, u: &str, p: &str) -> Option<String> {
            (u == "u" && p == "p").then(|| u.to_string())
        }
        async fn rcpt_to(&self, _s: &Session, _e: &Envelope, rcpt: &str) -> Result<(), Reply> {
            if rcpt.ends_with("@ok.test") {
                Ok(())
            } else {
                Err(Reply::perm_fail("5.1.1 No such user"))
            }
        }
        async fn data(&self, _s: &Session, e: &Envelope, d: Vec<u8>) -> Result<(), Reply> {
            self.0.lock().unwrap().push((e.clone(), d));
            Ok(())
        }
    }

    async fn run(script: &[&str], cfg: Config) -> (Vec<String>, Arc<H>) {
        let (client, server) = tokio::io::duplex(1 << 16);
        let h = Arc::new(H::default());
        let h2 = h.clone();
        let srv = tokio::spawn(async move {
            serve(
                server,
                "127.0.0.1:1".parse().unwrap(),
                Arc::new(cfg),
                None,
                h2,
            )
            .await
        });
        let (r, mut w) = tokio::io::split(client);
        let mut r = tokio::io::BufReader::new(r);
        let mut replies = vec![];
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        replies.push(l.trim_end().to_string());
        for cmd in script {
            w.write_all(cmd.as_bytes()).await.unwrap();
            w.write_all(b"\r\n").await.unwrap();
            if cmd.starts_with("Subject") || cmd.is_empty() || *cmd == "..dot" || *cmd == "body" {
                continue;
            }
            loop {
                l.clear();
                if r.read_line(&mut l).await.unwrap() == 0 {
                    break;
                }
                let done = l.as_bytes().get(3) == Some(&b' ');
                if done {
                    replies.push(l.trim_end().to_string());
                    break;
                }
            }
        }
        drop(w);
        drop(r);
        let _ = srv.await;
        (replies, h)
    }

    #[tokio::test]
    async fn basic_transaction() {
        let (rep, h) = run(
            &[
                "EHLO c.test",
                "MAIL FROM:<a@b.test> SIZE=10",
                "RCPT TO:<x@nope.test>",
                "RCPT TO:<x@ok.test>",
                "DATA",
                "Subject: t",
                "",
                "body",
                "..dot",
                ".",
                "QUIT",
            ],
            Config::default(),
        )
        .await;
        let codes: Vec<&str> = rep.iter().map(|r| &r[..3]).collect();
        assert_eq!(
            codes,
            ["220", "250", "250", "550", "250", "354", "250", "221"]
        );
        let got = h.0.lock().unwrap();
        assert_eq!(got[0].0.rcpt_to, vec!["x@ok.test"]);
        assert_eq!(got[0].1, b"Subject: t\r\n\r\nbody\r\n.dot\r\n");
    }

    #[tokio::test]
    async fn auth_rules() {
        let cfg = Config {
            enable_auth: true,
            require_auth: true,
            ..Default::default()
        };
        let (rep, _) = run(
            &["EHLO c", "AUTH PLAIN AHUAcA==", "MAIL FROM:<a@b.c>"],
            cfg.clone(),
        )
        .await;
        assert!(rep[2].starts_with("538"), "{rep:?}");
        assert!(rep[3].starts_with("530"));

        let cfg = Config {
            allow_plaintext_auth: true,
            ..cfg
        };
        let (rep, _) = run(&["EHLO c", "AUTH PLAIN AHUAcA==", "MAIL FROM:<a@b.c>"], cfg).await;
        assert!(rep[2].starts_with("235"), "{rep:?}");
        assert!(rep[3].starts_with("250"));
    }

    #[tokio::test]
    async fn lmtp_per_recipient_replies() {
        struct L;
        impl Handler for L {
            async fn rcpt_to(&self, _s: &Session, _e: &Envelope, r: &str) -> Result<(), Reply> {
                if r.ends_with("@ok.test") {
                    Ok(())
                } else {
                    Err(Reply::perm_fail("5.1.1 No such user"))
                }
            }
            async fn data(&self, _s: &Session, _e: &Envelope, _d: Vec<u8>) -> Result<(), Reply> {
                unreachable!("LMTP uses data_lmtp")
            }
            async fn data_lmtp(&self, _s: &Session, e: &Envelope, _d: Vec<u8>) -> Vec<Reply> {
                e.rcpt_to
                    .iter()
                    .map(|r| {
                        if r.starts_with("full") {
                            Reply::temp_fail("4.2.2 Mailbox full")
                        } else {
                            Reply::new(250, format!("2.0.0 <{r}> delivered"))
                        }
                    })
                    .collect()
            }
        }
        let (client, server) = tokio::io::duplex(1 << 16);
        let cfg = Config {
            lmtp: true,
            ..Default::default()
        };
        let srv = tokio::spawn(async move {
            serve(
                server,
                "127.0.0.1:1".parse().unwrap(),
                Arc::new(cfg),
                None,
                Arc::new(L),
            )
            .await
        });
        let (r, mut w) = tokio::io::split(client);
        w.write_all(
            b"EHLO c\r\nLHLO c\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<a@ok.test>\r\n\
              RCPT TO:<no@x.test>\r\nRCPT TO:<full@ok.test>\r\nDATA\r\n\
              Subject: t\r\n\r\nhi\r\n.\r\nQUIT\r\n",
        )
        .await
        .unwrap();
        let mut r = tokio::io::BufReader::new(r);
        let mut codes = vec![];
        let mut l = String::new();
        while r.read_line(&mut l).await.unwrap() > 0 {
            if l.as_bytes().get(3) == Some(&b' ') {
                codes.push(l[..3].to_string());
            }
            l.clear();
        }
        let _ = srv.await;
        assert_eq!(
            codes,
            [
                "220", "500", "250", "250", "250", "550", "250", "354", "250", "451", "221"
            ]
        );
    }

    #[test]
    fn paths() {
        assert_eq!(parse_path("<a@b.c> SIZE=5").unwrap().0, "a@b.c");
        assert_eq!(parse_path("<>").unwrap().0, "");
        assert_eq!(parse_path("<@x,@y:a@b.c>").unwrap().0, "a@b.c");
        assert!(parse_path("<a b@c>").is_none());
    }
}
