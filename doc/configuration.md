# Configuration reference

The server reads `/etc/onyxmail/onyx.toml` by default. Override it with `--config <file>` or the `ONYX_CONFIG` environment variable. `onyx-server init` writes a commented starting point. Unknown keys are rejected, so typos are caught at startup.

Log verbosity is set with `ONYX_LOG` (or `RUST_LOG`), e.g. `ONYX_LOG=debug` or `ONYX_LOG=info,onyx_server::smtp=debug`.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `hostname` | *required* | Public host name of this server: the MX target, the SMTP greeting and the certificate name. |
| `domains` | *required* | Mail domains served here, e.g. `["example.com"]`. The first one is the primary domain. |
| `data_dir` | *required* | Database, encrypted message blobs, DKIM keys and ACME state. Back it up. |

## `[http]`: web client and API

| Key | Default | Meaning |
|---|---|---|
| `listen` | `"0.0.0.0:443"` | Address of the web client, API and WKD. |
| `tls` | `true` | Serve HTTPS. Set to `false` behind a reverse proxy. |
| `redirect_listen` | none, or `"0.0.0.0:80"` with `[acme]` | Plain-HTTP listener. It redirects to HTTPS and answers ACME challenges. |
| `trust_proxy` | `false` | Take the client IP from `X-Forwarded-For` (for rate limits). Only enable this behind a proxy. |

## `[smtp]`: receiving mail (MX)

| Key | Default | Meaning |
|---|---|---|
| `listen` | `"0.0.0.0:25"` | MX listener. `"off"` disables it (e.g. when another MTA hands mail over through [LMTP](lmtp.md)). |
| `verify_auth` | `true` | Check SPF, DKIM and DMARC. With `false` nothing is verified and `dmarc_fail` has no effect. |
| `dmarc_fail` | `"reject"` | What happens to mail that does not pass DMARC, unless the recipient has whitelisted the sender. `"reject"`: refuse it with `550 5.7.1`. `"spam"`: file it in Spam. `"off"`: accept it, and only mail failing a `p=reject`/`p=quarantine` policy goes to Spam. See [Sender authentication](#sender-authentication). |
| `dnsbl` | `[]` | DNS block lists to check connecting IPs against, e.g. `["zen.spamhaus.org"]`. |
| `require_tls_outbound` | `false` | Refuse to deliver to MX hosts that do not offer STARTTLS (the message is retried and eventually bounced). |
| `outbound_port` | `25` | Port used when delivering directly to other servers (only changed for tests). |

OnyxMail only accepts mail for its own users and aliases. It is never an open relay. `postmaster@` and `abuse@` are delivered to the first administrator.

### Sender authentication

By default OnyxMail only accepts mail that **passes DMARC**: SPF or DKIM must pass for a domain aligned (relaxed) with the `From:` header. Mail from a domain that publishes no DMARC record does not pass either. That is strict: some small senders and mailing lists will be refused. Users fix this for the senders they care about, and `dmarc_fail = "spam"` or `"off"` relaxes it for everyone.

- **Whitelisted senders** are always accepted into the Inbox, whatever the DMARC result, and skip spam filing. A user's whitelist is the email addresses of their contacts plus their *Always-accepted senders* list (addresses or whole domains) on the Contacts page. The server can read these (see [Security](security.md)).
- With several recipients, SMTP has only one reply after `DATA`: if any recipient would refuse the message, it is refused for all of them, and the sender's bounce says why. Over [LMTP](lmtp.md) each recipient gets its own reply.
- A temporary DNS error while checking DMARC gives `451 4.7.5`, so the sender retries.
- Mail to `postmaster@` and `abuse@` is never refused; it goes to Spam instead.
- If verification is off (`verify_auth = false`), or an LMTP hand-over has no `Authentication-Results` header, nothing is enforced.

## `[acme]`: automatic certificates

Presence of the section enables Let's Encrypt. See [TLS and Let's Encrypt](tls-letsencrypt.md).

| Key | Default | Meaning |
|---|---|---|
| `email` | none | Contact address for the CA account. |
| `staging` | `false` | Use the Let's Encrypt staging CA. |
| `directory` | Let's Encrypt | Custom ACME directory URL (overrides `staging`). |
| `domains` | `[]` | Extra certificate names; `hostname` is always included. |
| `ca_root` | none | Root certificate (PEM) of a private ACME CA, for testing. |

## `[tls]`: certificate files

Use instead of `[acme]`.

| Key | Meaning |
|---|---|
| `cert` | PEM certificate chain, e.g. certbot's `fullchain.pem`. |
| `key` | PEM private key. |

Both files are reloaded automatically when they change.

## `[lmtp]`: hand-over from another MTA

See [LMTP](lmtp.md).

| Key | Default | Meaning |
|---|---|---|
| `listen` | *required* | e.g. `"127.0.0.1:24"`. |
| `allow_remote` | `false` | Allow a non-loopback address. LMTP has no authentication, so only do this on a private network. |

## `[relay]`: send through a smarthost

Without this section mail is delivered directly to each recipient's MX host over port 25.

| Key | Default | Meaning |
|---|---|---|
| `host` | *required* | Relay host name. |
| `port` | `587` | Relay port. |
| `username`, `password` | none | SMTP AUTH credentials. |
| `security` | `"starttls"` | `"starttls"`, `"implicit"` (port 465) or `"none"` (testing only). |

## `[dkim]`

| Key | Default | Meaning |
|---|---|---|
| `selector` | `"onyx"` | Selector of the RSA key. The Ed25519 key uses `<selector>-ed`. |
| `enabled` | `true` | Sign outgoing mail. Keys are created in `data_dir/dkim` on first start. |

## `[dmarc_reports]`: receive DMARC reports

Mail providers that receive mail claiming to be from your domains send DMARC reports about it, if your DMARC record asks for them: daily aggregate reports (`rua=`, counts per sending server) and failure reports (`ruf=`, one message each). OnyxMail can receive them and show them in the admin portal's **DMARC** tab.

| Key | Default | Meaning |
|---|---|---|
| `addresses` | `[]` | Addresses that receive reports, e.g. `["dmarc@example.com"]`. They must be on one of your `domains`. Mail to them is parsed and stored, not delivered to a mailbox, and does not need a user. |
| `retention_days` | `180` | Reports older than this are deleted. |

- With addresses set, `onyx-server dns` (and the DNS tab) suggests a DMARC record with `rua=mailto:…; ruf=mailto:…; fo=1`. For a domain whose report address is on another of your domains, it also lists the `<domain>._report._dmarc.<other>` authorisation record (RFC 7489 §7.1).
- Aggregate reports are read as XML, gzip or zip attachments (or a whole gzip'ed body, as Microsoft sends them); failure reports as RFC 6591 `message/feedback-report`. Only the headers of a failing message are kept, never its body. Reports about domains that are not yours are dropped, and a report sent twice is stored once.
- Report mail must pass DMARC itself, like any other mail under `dmarc_fail = "reject"` or `"spam"`. A report that does not is refused, since there is no Spam folder to put it in.
- Reports are stored **unencrypted**: they are about your domains, not your users' mail (see [Security](security.md)). Each node of a [replicated](replication.md) pair keeps the reports it received.

## `[addressing]`: sub-addresses

| Key | Default | Meaning |
|---|---|---|
| `separator` | `"+"` | Mail for `alice+news@example.com` reaches `alice@example.com` (or the alias or masked address before the `+`). One of `"+"`, `"-"`, `"_"`, `"."`, or `""` to turn sub-addressing off. |

- An address that exists exactly as written always wins, so an alias such as `a-team@` still works with `separator = "-"`.
- The tag can be matched by server-side filters (*recipient tag*), for example to file `alice+lists@` in a folder.
- You can only send from your own addresses, not from tagged ones.

Catch-all addresses are set per domain by an administrator: in **Administration → DNS records → Catch-all addresses**, or with `onyx-server catchall set example.com alice@example.com`. Mail for an address that does not exist on the domain then goes to that user instead of being refused. Addresses are matched in this order: the exact address (user, alias or masked address), the address without its tag, `postmaster@`/`abuse@` (the first administrator), and then the catch-all. **A deleted masked address is always refused**, even on a catch-all domain, so deleting one still stops its mail. Expect more spam on a catch-all domain, since spammers guess addresses.

## `[keys]`: keys of outside recipients

| Key | Default | Meaning |
|---|---|---|
| `proton_lookup` | `true` | Ask Proton's key server for recipients whose domain's mail (MX) is handled by Proton. This covers custom domains at Proton. Other addresses are never sent to Proton. |

The server always asks the recipient's own domain first (Web Key Directory). Answers are kept in memory for an hour, or 10 minutes when no key was found.

## `[push]`: browser notifications

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Let users switch on [notifications](web-client.md#settings) of new mail in their browser. |
| `allow_private_endpoints` | `false` | Also send to push services on private addresses, by IP address, or without HTTPS. Only for a push service in your own network: users choose the address, so this lets them make the server send requests into it. |

The server connects to the push services directly over HTTPS (port 443), for example `updates.push.services.mozilla.com`, `fcm.googleapis.com` and `web.push.apple.com`. It gives them `postmaster@` your first domain as the contact address. The key that identifies the server is derived from `server.secret`; if that file changes, browsers subscribe again the next time OnyxMail is opened in them.

## `[limits]`

| Key | Default | Meaning |
|---|---|---|
| `max_message_size` | `26214400` (25 MiB) | Largest accepted message, in bytes. |
| `max_recipients` | `50` | Recipients per message. |
| `send_per_hour` | `200` | Outbound recipients per user per hour. |
| `max_aliases` | `10` | Aliases each user may create. Reserved names (postmaster, abuse, admin...) can only be taken by administrators. |
| `retry_days` | `5` | How long undeliverable outbound mail is retried before it bounces. |
| `max_schedule_days` | `365` | How far ahead a message can be scheduled. |
| `max_scheduled` | `100` | Messages a user can have waiting to be sent (scheduled, or in the undo delay). |
| `max_contacts` | `10000` | Contacts per user. |
| `max_events` | `50000` | Calendar events per user, in all calendars. |
| `default_quota` | `0` (unlimited) | Storage per user, counting encrypted mail in every folder: a number of bytes or a size such as `"5G"` or `"500M"`. Administrators can give a user their own quota (*Administration → Users*, click the quota under the storage, or `onyx-server user quota ADDR 10G`). |

When a user's quota is used up, the MX and LMTP listeners answer `452 4.2.2 Mailbox full` at `RCPT`, so senders retry for a while (`retry_days` on their side). A message larger than the space left is refused after `DATA` with `552 5.2.2`; over SMTP that refuses it for every recipient of that message, over LMTP only for the full mailbox. The API answers `507 quota_exceeded` to uploads, copies, and sends whose copy would not fit (yours in Sent, or an internal recipient's). Bounces and other notices from the server itself are always delivered.

## `[metrics]`: Prometheus

Leave the section out to serve no metrics. See [Monitoring with Prometheus](metrics.md).

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:9469` | Where `/metrics` is served, over plain HTTP. |
| `token` | none | If set, scrapers must send `Authorization: Bearer <token>`. |

## `[webauthn]`: passkeys

Passkeys are bound to a domain, the *relying party ID*. Users can add them in Settings as a second sign-in factor.

| Key | Default | Meaning |
|---|---|---|
| `rp_id` | `hostname` | The domain passkeys belong to. The web client must be served from it or from a subdomain of it. If you change it later, existing passkeys stop working, and their users sign in with a recovery code. |
| `origins` | `["https://<rp_id>"]` | The exact origins the web client is served from, for example `["https://mail.example.com:8443"]` behind a non-standard port. |

With `rp_id = "localhost"`, any `http://localhost:<port>` also works, for development. Browsers offer passkeys only on HTTPS addresses and on `localhost`.

With [replication](replication.md), the two servers have different hostnames. Set the same `rp_id` on both, a domain both are under (for example `example.com` for `mx1.example.com` and `mx2.example.com`), and list both origins. Otherwise a passkey made on one server does not work on the other.

## `[replication]`

Two servers that copy every change to each other. Leave the section out for a single server. See [replication](replication.md) for the set-up.

| Key | Default | Meaning |
|---|---|---|
| `node_id` | (required) | `"a"` on one server, `"b"` on the other. |
| `peer_url` | (required) | The other server's replication address, e.g. `https://mx2.example.com:8443`. |
| `listen` | `0.0.0.0:8443` | Where this server answers its peer. |
| `tls` | `true` | TLS with this server's certificate. `false` only on a private link. |
| `shared_key_file` | `<data_dir>/replication.key` | Key shared by both servers (`onyx-server replication init`). |
| `log_retention_days` | `30` | How long changes the peer has not fetched are kept. |

## Example: Raspberry Pi at home with a relay

```toml
hostname = "mail.example.com"
domains = ["example.com"]
data_dir = "/var/lib/onyxmail"

[acme]
email = "me@example.com"

[smtp]
dnsbl = ["zen.spamhaus.org"]

# The ISP blocks outbound port 25:
[relay]
host = "smtp.relay.example"
port = 587
username = "apikey"
password = "…"
```
