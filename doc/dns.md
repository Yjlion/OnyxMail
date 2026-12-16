# DNS records

Run `onyx-server dns` (or open **Administration → DNS records** in the web client) to get the exact records for your configuration, including your DKIM public keys. For `hostname = "mail.example.com"` and `domains = ["example.com"]` they look like this:

| Name | Type | Value | Why |
|---|---|---|---|
| `mail.example.com` | A | `<server IPv4>` | Where your server is. Add `AAAA` too if it has IPv6. |
| `example.com` | MX | `10 mail.example.com.` | Other servers deliver `@example.com` mail here. |
| `example.com` | TXT | `v=spf1 mx -all` | SPF: only your MX host may send for the domain. |
| `_dmarc.example.com` | TXT | `v=DMARC1; p=quarantine; adkim=s; aspf=s` | DMARC policy for mail failing SPF and DKIM. |
| `onyx._domainkey.example.com` | TXT | `v=DKIM1; k=rsa; p=…` | DKIM public key (RSA, understood everywhere). |
| `onyx-ed._domainkey.example.com` | TXT | `v=DKIM1; k=ed25519; p=…` | DKIM public key (Ed25519). |
| `openpgpkey.example.com` | CNAME | `mail.example.com.` | Optional: other mail clients can find your users' OpenPGP keys (WKD). |

Also ask your hosting provider to set the **reverse DNS (PTR)** of the server's IP address to `mail.example.com`. Many large providers reject mail from addresses without matching reverse DNS.

## Two servers

With [replication](replication.md), publish one MX record per server (same priority to share the load, or different for primary and backup). Both servers' addresses must pass SPF: `v=spf1 mx -all` covers every MX host.

## Several domains

List them all in `domains = ["example.com", "example.org"]`. Each one needs its own MX, SPF, DMARC and DKIM records, all pointing at the same host name. `onyx-server dns` prints all of them.

## Using a relay

With `[relay]`, your mail leaves through the relay's servers. Add the relay's SPF include to the SPF record, e.g. `v=spf1 mx include:spf.relay.example -all`. The relay provider documents the exact value. OnyxMail still DKIM-signs every message, so DKIM keeps passing.

## Checking

```sh
dig +short MX example.com
dig +short TXT onyx._domainkey.example.com
```

Then send a message to a Gmail account and use *Show original*: SPF, DKIM and DMARC should all show `PASS`.
