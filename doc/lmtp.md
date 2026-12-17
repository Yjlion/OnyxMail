# LMTP: OnyxMail behind Postfix or Exim

Normally OnyxMail receives mail itself on port 25. If you already run a mail system, or want extra filtering (rspamd, SpamAssassin, Amavis), let that MTA receive mail and hand it to OnyxMail over **LMTP** on localhost. OnyxMail then encrypts each message to the recipient's key on arrival, exactly as it does for its own MX.

```toml
[lmtp]
listen = "127.0.0.1:24"

[smtp]
listen = "off"    # the front MTA owns port 25
```

## Behaviour

- Protocol: RFC 2033 (`LHLO`, one reply per recipient after `DATA`). If one recipient fails temporarily, the others are still delivered and the MTA retries only that one.
- Recipients must be local users or aliases of a configured domain; others get `550`.
- No SPF/DKIM/DMARC checks run here: the front MTA is trusted to have done them. If it adds an `Authentication-Results` header, OnyxMail uses its `dmarc=` result (or, without one, any `dkim=pass`/`spf=pass`) for the badge shown in the reader and for [`dmarc_fail`](configuration.md#sender-authentication): with the default `reject`, a recipient who has not whitelisted the sender answers `550 5.7.1`, and `dmarc=temperror` gives `451`. Each recipient is answered on its own. Without the header nothing is enforced, so have the front MTA add it (e.g. OpenDMARC, rspamd) and remove any copy that came from outside.
- Spam: a message with `X-Spam-Flag: YES`, `X-Spam: yes` or `X-Spam-Status: Yes…` (SpamAssassin, rspamd) is filed into the user's Spam folder.
- A `Received: … with LMTP` header is added.
- LMTP has no authentication. The listener refuses non-loopback addresses unless `allow_remote = true`.

## Postfix

`/etc/postfix/main.cf`:

```
virtual_mailbox_domains = example.com
virtual_transport = lmtp:inet:127.0.0.1:24
# Let OnyxMail decide which addresses exist:
smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination
```

Postfix then accepts mail for `example.com` and delivers it to OnyxMail. Unknown users are rejected at LMTP time and bounced by Postfix. To reject them during the SMTP dialogue instead, keep an up-to-date `virtual_mailbox_maps` (e.g. generated from `onyx-server user list`).

## Exim

```
onyxmail_router:
  driver = accept
  domains = example.com
  transport = onyxmail_lmtp

onyxmail_lmtp:
  driver = smtp
  protocol = lmtp
  hosts = 127.0.0.1
  port = 24
  allow_localhost
```

## Testing by hand

```sh
python3 - <<'PY'
import smtplib
with smtplib.LMTP("127.0.0.1", 24) as s:
    s.sendmail("test@example.net", ["you@example.com"],
               "Subject: LMTP test\r\n\r\nHello over LMTP\r\n")
PY
```

The message appears in the web client within a second.
