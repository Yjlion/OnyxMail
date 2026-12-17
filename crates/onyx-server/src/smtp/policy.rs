//! Inbound acceptance policy: only mail that passes DMARC is accepted,
//! unless the recipient has whitelisted the sender (a contact or an entry in
//! the allow-list). Whitelisted senders also skip spam filing.

use crate::config::DmarcFail;
use crate::contacts;
use crate::state::AppState;

/// Where an inbound message goes for one recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Deliver {
        spam: bool,
    },
    Reject,
    /// DNS trouble while evaluating DMARC: ask the sender to retry.
    Defer,
}

/// `verdict` is the short authentication result (`pass`, `fail`, `none`),
/// or `None` when nothing was verified (verification turned off, or an LMTP
/// hand-over without an `Authentication-Results` header).
pub fn decide(mode: DmarcFail, verdict: Option<&str>, trusted: bool, spam: bool) -> Decision {
    if trusted {
        return Decision::Deliver { spam: false };
    }
    match (mode, verdict) {
        (DmarcFail::Off, _) | (_, None) | (_, Some("pass")) => Decision::Deliver { spam },
        (DmarcFail::Spam, _) => Decision::Deliver { spam: true },
        (DmarcFail::Reject, Some("temperror")) => Decision::Defer,
        (DmarcFail::Reject, _) => Decision::Reject,
    }
}

/// RFC 5321 §4.5.1: postmaster@ must always be reachable, so mail to it (and
/// abuse@) is never refused, only filed as spam.
fn always_accept(rcpt: &str) -> bool {
    rcpt.rsplit_once('@').is_some_and(|(l, _)| {
        l.eq_ignore_ascii_case("postmaster") || l.eq_ignore_ascii_case("abuse")
    })
}

/// Apply [`decide`] for one recipient.
pub async fn check(
    st: &AppState,
    user_id: i64,
    rcpt: &str,
    header_from: Option<&str>,
    verdict: Option<&str>,
    spam: bool,
) -> Decision {
    let trusted = match header_from {
        Some(f) => contacts::sender_trusted(&st.db, user_id, f)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("whitelist lookup failed: {e}");
                false
            }),
        None => false,
    };
    let mut mode = st.cfg.smtp.dmarc_fail;
    if mode == DmarcFail::Reject && always_accept(rcpt) {
        mode = DmarcFail::Spam;
    }
    decide(mode, verdict, trusted, spam)
}

/// [`decide`] for a DMARC report address: nobody's whitelist applies, and
/// spoofed reports would only mislead the admin, so they are held to the
/// same rule as everyone else.
pub fn check_report(st: &AppState, verdict: Option<&str>) -> Decision {
    match decide(st.cfg.smtp.dmarc_fail, verdict, false, false) {
        Decision::Deliver { spam: true } => Decision::Reject,
        d => d,
    }
}

/// The first address of the `From:` header.
pub fn header_from(raw: &[u8]) -> Option<String> {
    let msg = mail_parser::MessageParser::new().parse_headers(raw)?;
    let addr = msg.from()?.first()?.address()?;
    Some(crate::util::normalize_address(addr))
}

/// The SMTP reply for a refused or deferred message.
pub fn refusal(d: Decision, header_from: Option<&str>) -> onyx_smtpd::Reply {
    if d == Decision::Defer {
        return onyx_smtpd::Reply::temp_fail(
            "4.7.5 Temporary DNS failure checking DMARC, try again later",
        );
    }
    let domain = header_from
        .and_then(crate::util::domain_of)
        .unwrap_or("the sender domain");
    onyx_smtpd::Reply::new(
        550,
        format!("5.7.1 Message rejected: it does not pass DMARC for {domain}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use DmarcFail::*;

    #[test]
    fn matrix() {
        let inbox = Decision::Deliver { spam: false };
        let spam = Decision::Deliver { spam: true };
        assert_eq!(decide(Reject, Some("pass"), false, false), inbox);
        assert_eq!(decide(Reject, Some("pass"), false, true), spam);
        assert_eq!(decide(Reject, Some("fail"), false, false), Decision::Reject);
        assert_eq!(decide(Reject, Some("none"), false, false), Decision::Reject);
        assert_eq!(decide(Reject, Some("fail"), true, true), inbox);
        assert_eq!(decide(Reject, None, false, false), inbox);
        assert_eq!(
            decide(Reject, Some("temperror"), false, false),
            Decision::Defer
        );
        assert_eq!(decide(Spam, Some("temperror"), false, false), spam);
        assert_eq!(decide(Spam, Some("none"), false, false), spam);
        assert_eq!(decide(Spam, Some("fail"), true, false), inbox);
        assert_eq!(decide(Off, Some("fail"), false, false), inbox);
        assert_eq!(decide(Off, Some("pass"), true, true), inbox);
    }

    #[test]
    fn postmaster_exempt() {
        assert!(always_accept("PostMaster@x.test"));
        assert!(always_accept("abuse@x.test"));
        assert!(!always_accept("bob@x.test"));
    }

    #[test]
    fn from_header() {
        let m = b"Subject: x\r\nFrom: \"Bob, B\" <Bob@Example.COM>, c@d.e\r\n\r\nbody";
        assert_eq!(header_from(m).as_deref(), Some("bob@example.com"));
        assert_eq!(header_from(b"Subject: x\r\n\r\nbody"), None);
    }
}
