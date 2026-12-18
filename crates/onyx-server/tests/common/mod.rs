//! Shared harness for the integration tests: a server with HTTP, MX and
//! LMTP listeners on random ports, signup of test users, and raw SMTP.
#![allow(dead_code)]

use onyx_client::{Client, Session};
use onyx_server::config::Config;
use onyx_server::state::State;
use onyx_server::{server, smtp, store};
use tokio::net::TcpListener;

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub st: State,
    pub base: String,
    pub mx_port: u16,
    pub lmtp_port: u16,
}

/// Start a server for `onyx.test` (and `extra_domains`), with `extra`
/// appended to its configuration.
pub async fn start(extra_domains: &[&str], extra: &str) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut domains = vec!["\"onyx.test\"".to_string()];
    domains.extend(extra_domains.iter().map(|d| format!("\"{d}\"")));
    let cfg_text = format!(
        "hostname = \"mail.onyx.test\"\ndomains = [{}]\ndata_dir = \"{}\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\ntls = false\n[smtp]\nverify_auth = false\n\
         [lmtp]\nlisten = \"127.0.0.1:0\"\n{extra}\n",
        domains.join(", "),
        dir.path().display()
    );
    let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
    cfg.normalize();
    cfg.validate().unwrap();
    let st = server::build_state(cfg, false).await.unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", http.local_addr().unwrap());
    tokio::spawn(server::serve_http(st.clone(), http, None));
    let lmtp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lmtp_port = lmtp.local_addr().unwrap().port();
    tokio::spawn(smtp::lmtp::run(st.clone(), lmtp));
    let mx = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mx_port = mx.local_addr().unwrap().port();
    tokio::spawn(smtp::inbound::run(st.clone(), mx, None));
    Harness {
        dir,
        st,
        base,
        mx_port,
        lmtp_port,
    }
}

impl Harness {
    /// Create `addr` and sign it up; returns its logged-in client.
    pub async fn user(&self, addr: &str, admin: bool) -> Session {
        let id = store::create_user(&self.st.db, addr, admin).await.unwrap();
        let token = onyx_server::util::new_token();
        sqlx::query("INSERT INTO invites (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
            .bind(onyx_server::util::sha256_hex(token.as_bytes()))
            .bind(id)
            .bind(onyx_server::util::now() + 3600)
            .execute(&self.st.db)
            .await
            .unwrap();
        Client::new(&self.base)
            .signup(&token, &format!("{addr}'s long passphrase"), None)
            .await
            .unwrap()
    }

    /// Hand a message to the MX listener; returns the reply codes.
    pub async fn smtp(&self, from: &str, to: &[&str], body: &str) -> Vec<String> {
        let mut s = format!("EHLO ext.test\r\nMAIL FROM:<{from}>\r\n");
        for t in to {
            s.push_str(&format!("RCPT TO:<{t}>\r\n"));
        }
        s.push_str(&format!("DATA\r\n{body}\r\n.\r\nQUIT\r\n"));
        codes(&session(self.mx_port, &s).await)
    }

    /// Same over LMTP.
    pub async fn lmtp(&self, from: &str, to: &[&str], body: &str) -> Vec<String> {
        let mut s = format!("LHLO front.test\r\nMAIL FROM:<{from}>\r\n");
        for t in to {
            s.push_str(&format!("RCPT TO:<{t}>\r\n"));
        }
        s.push_str(&format!("DATA\r\n{body}\r\n.\r\nQUIT\r\n"));
        codes(&session(self.lmtp_port, &s).await)
    }
}

/// A simple message.
pub fn mail(from: &str, to: &str, subject: &str) -> String {
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@ext.test>\r\n\r\nhello\r\n"
    )
}

/// Id of the user's folder with `role`.
pub async fn mailbox(c: &Session, role: &str) -> i64 {
    c.mailboxes()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some(role))
        .unwrap()
        .id
}

/// Number of messages in the user's folder with `role`.
pub async fn count(c: &Session, role: &str) -> usize {
    let id = mailbox(c, role).await;
    c.list_messages(id, None, 200).await.unwrap().messages.len()
}

/// Speak raw SMTP/LMTP and return the final line of every reply.
pub async fn session(port: u16, script: &str) -> Vec<String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, mut w) = s.into_split();
    w.write_all(script.as_bytes()).await.unwrap();
    let mut r = BufReader::new(r);
    let mut out = vec![];
    let mut l = String::new();
    while r.read_line(&mut l).await.unwrap() > 0 {
        if l.as_bytes().get(3) == Some(&b' ') {
            out.push(l.trim_end().to_string());
        }
        l.clear();
    }
    out
}

pub fn codes(r: &[String]) -> Vec<String> {
    r.iter().map(|l| l[..3].to_string()).collect()
}
