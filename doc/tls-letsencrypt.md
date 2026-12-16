# TLS and Let's Encrypt

OnyxMail needs a certificate for its host name. It uses it for HTTPS (web client, API, bridge) and for STARTTLS on the SMTP port, so that other mail servers deliver to you encrypted.

## Automatic: built-in Let's Encrypt (default)

`onyx-server init` writes a configuration with an `[acme]` section:

```toml
[acme]
email = "admin@example.com"   # optional: the CA mails you if renewal keeps failing
# staging = true              # test against the Let's Encrypt staging CA first
```

With that:

1. The server listens on **port 80** for HTTP-01 challenges. Every other request on port 80 is redirected to HTTPS.
2. On first start it serves a temporary self-signed certificate. Within seconds it registers an ACME account, proves control of the host name and installs the real certificate. No restart is needed.
3. A background task checks twice a day. It renews when fewer than 30 days remain, or when you add names to `domains`.
4. Renewed certificates are applied immediately to HTTPS and SMTP STARTTLS.

Everything is stored in `data_dir/acme/` (`cert.pem`, `key.pem`, `account-*.json`, all mode 0600). Include it in backups to avoid re-issuing.

Requirements:

- The host name's A/AAAA record points at the server.
- Port 80 is reachable from the internet. Behind NAT, forward 80 as well as 25 and 443.

If issuance fails (port 80 closed, DNS not yet propagated...), the server logs the reason and retries after 5 minutes. The wait grows up to 6 hours, which stays well inside Let's Encrypt's rate limits. **Administration → Overview** shows the current certificate, its expiry date and whether issuance is still pending.

Options (see [configuration](configuration.md#acme-automatic-certificates)):

| Key | Meaning |
|---|---|
| `email` | Contact address for the CA account. |
| `staging` | Use the staging CA (certificates are not trusted by browsers; use this while testing). |
| `directory` | Any other ACME CA, e.g. ZeroSSL or your own `step-ca`. |
| `domains` | Extra names on the certificate, e.g. `mta-sts.example.com`. The host name is always included. |
| `ca_root` | PEM file with the root of a private ACME CA (for testing with [Pebble](https://github.com/letsencrypt/pebble)). |

## Manual: bring your own certificate

Remove `[acme]` and point `[tls]` at PEM files from certbot, your reverse proxy, or a corporate CA:

```toml
[tls]
cert = "/etc/letsencrypt/live/mail.example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/mail.example.com/privkey.pem"
```

The files are re-read automatically when they change (checked hourly), so a certbot renewal needs no restart. The `onyxmail` user must be able to read them. For certbot, a deploy hook can fix permissions:

```sh
chgrp -R onyxmail /etc/letsencrypt/live /etc/letsencrypt/archive
chmod -R g+rX /etc/letsencrypt/live /etc/letsencrypt/archive
```

`[tls]` and `[acme]` cannot be combined.

## Behind a reverse proxy

With `http.tls = false` the web listener speaks plain HTTP and the proxy terminates TLS. SMTP still wants a certificate for STARTTLS. Either keep `[acme]` (OnyxMail needs port 80, or the proxy must forward `/.well-known/acme-challenge/*` to OnyxMail's web listener, which answers challenges too), or use `[tls]` with the proxy's certificate files.

Without any certificate, inbound SMTP works but without encryption. The server warns about this at startup.
