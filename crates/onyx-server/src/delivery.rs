//! Local delivery: encrypt a plaintext message to the recipient's public key
//! and store it. Plaintext never touches the disk.

use onyx_crypto::{PublicKey, message, mime};
use onyx_proto::{MessageMeta, role};

use crate::error::{Error, Result};
use crate::state::AppState;
use crate::store::{self, Resolved, User};
use crate::util::now;

pub struct Encrypted {
    pub body: Vec<u8>,
    pub summary: Vec<u8>,
}

/// Encrypt `raw` (and its summary) to `user`. CPU-bound; runs on the blocking pool.
pub async fn encrypt_for(
    user: &User,
    raw: Vec<u8>,
    auth_results: Option<String>,
) -> Result<Encrypted> {
    let pk_bytes = user
        .public_key
        .clone()
        .ok_or_else(|| Error::BadRequest("recipient has no key".into()))?;
    tokio::task::spawn_blocking(move || -> Result<Encrypted> {
        let pk = PublicKey::from_bytes(&pk_bytes).map_err(|e| Error::Internal(e.into()))?;
        let mut summary = mime::summarize(&raw, now());
        summary.auth_results = auth_results;
        let body = message::encrypt(&[&pk], &raw).map_err(|e| Error::Internal(e.into()))?;
        let summary = summary
            .encrypt(&[&pk])
            .map_err(|e| Error::Internal(e.into()))?;
        Ok(Encrypted { body, summary })
    })
    .await
    .map_err(|e| Error::Internal(e.into()))?
}

/// Deliver a plaintext message (from SMTP, or a server-generated bounce) to a local user.
pub async fn deliver_plaintext(
    st: &AppState,
    user: &User,
    raw: Vec<u8>,
    auth_results: Option<String>,
    spam: bool,
) -> Result<MessageMeta> {
    let from = mime::from_addresses(&raw).into_iter().next();
    let enc = encrypt_for(user, raw, auth_results).await?;
    let role = if spam { role::SPAM } else { role::INBOX };
    let mailbox = store::mailbox_by_role(&st.db, user.id, role).await?;
    let m =
        store::insert_message(st, user.id, mailbox, &[], now(), &enc.body, &enc.summary).await?;
    if let Some(p) = &st.push {
        p.new_mail(user.id, role, &m, &from.unwrap_or_default());
    }
    Ok(m)
}

/// Deliver mail that arrived for `rcpt`: the folder follows the verdict
/// and, for a masked address, its state (a disabled masked address files
/// mail in Trash).
pub async fn deliver_for_address(
    st: &AppState,
    rcpt: &Resolved,
    mail_from: Option<&str>,
    raw: Vec<u8>,
    auth_results: Option<String>,
    spam: bool,
) -> Result<MessageMeta> {
    let user = &rcpt.user;
    let role = match crate::masked::record_delivery(&st.db, &rcpt.address)
        .await?
        .as_deref()
    {
        Some(onyx_proto::masked_state::DISABLED) => role::TRASH,
        _ if spam => role::SPAM,
        _ => role::INBOX,
    };
    // Server filter rules decide where Inbox mail goes.
    let (folder, role, flags) = if role == role::INBOX {
        crate::filters::place(&st.db, mail_from, rcpt).await?
    } else {
        (None, role, Vec::new())
    };
    let verdict = auth_results.clone();
    let enc = encrypt_for(user, raw.clone(), auth_results).await?;
    let mailbox = match folder {
        Some(id) => id,
        None => store::mailbox_by_role(&st.db, user.id, role).await?,
    };
    let m =
        store::insert_message(st, user.id, mailbox, &flags, now(), &enc.body, &enc.summary).await?;
    if let Some(p) = &st.push {
        let from = mime::from_addresses(&raw).into_iter().next();
        p.new_mail(user.id, role, &m, &from.unwrap_or_default());
    }
    if role == role::SPAM {
        crate::metrics::IN_SPAM.inc();
    } else {
        crate::metrics::IN_DELIVERED.inc();
    }
    crate::autoreply::maybe_reply(
        st,
        crate::autoreply::Incoming {
            mail_from,
            raw: Some(&raw),
            verdict: verdict.as_deref(),
            junk: role == role::SPAM || role == role::TRASH,
            rcpt,
        },
    )
    .await;
    Ok(m)
}

/// Build a simple plaintext notification e-mail from the mail system.
pub fn system_message(hostname: &str, to: &str, subject: &str, body: &str) -> Vec<u8> {
    let daemon = format!("mailer-daemon@{hostname}");
    let msg = mail_builder::MessageBuilder::new()
        .from(("Mail Delivery System", daemon.as_str()))
        .to(to)
        .subject(subject)
        .text_body(body);
    msg.write_to_vec().unwrap_or_default()
}
