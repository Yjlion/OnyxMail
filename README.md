# OnyxMail

**Self-hosted encrypted email, in the spirit of ProtonMail, small enough for a Raspberry Pi.**

OnyxMail is a mail server written in Rust for a handful of users. Every message is stored **encrypted with its owner's own OpenPGP key**. The server never holds a usable private key, and mail is decrypted only in your browser or on your computer.

[Website](https://yjlion.github.io/OnyxMail/) · [Documentation](doc/README.md) · [Releases](https://github.com/Yjlion/OnyxMail/releases)

![OnyxMail inbox](screenshots/inbox.png)

## Features

- **Zero-access storage.** Incoming mail is encrypted to the recipient's key the moment it arrives. Only ciphertext reaches the disk, including subjects and senders.
- **Web client in Rust/WebAssembly.** Your password is stretched with Argon2id in the browser, and your key is unlocked there. HTML mail is sandboxed and remote images are blocked.
- **End-to-end encryption** between users on the server, and automatic signed PGP/MIME to anyone whose key is known: from your address book, their domain (WKD), Proton, or their own mail (Autocrypt). So two OnyxMail servers, Proton and Thunderbird users can write to each other encrypted.
- **Address book** with Proton-style hybrid encryption: names and addresses are signed, everything else is encrypted in the browser. vCard import/export and recipient suggestions.
- **Encrypted calendar**, after Proton Calendar's security model: recurring events, reminders and invitations by mail. The server sees when an event takes place, never its title, place or guests.
- **Encrypted export and import**: save all your mail, contacts and calendars to password-encrypted files (mbox or EML inside), restore them, or move to another server. Also reads mbox, `.eml` and Google Takeout.
- **Notifications** of new mail and events in the browser, also when the page is closed. They carry at most the sender's address and the time, never the subject or text, and are encrypted to the browser.
- **Masked email**: a separate address for each website, which you can turn off (mail goes to Trash) or delete (mail is refused) on its own.
- **Password-protected mail to anyone**: people outside OnyxMail get a link instead of the message, and open it in their browser with a password you give them separately. The message is encrypted before it leaves your device, the link expires, and you can revoke it.
- **Filters and rules**: rules on the sender, recipient or `+tag` run on the server; rules on the subject, From or mailing list run in your browser or the bridge, and the server only stores them encrypted. Move, label, star, mark read or trash.
- **Vacation reply** with a date range and at most one reply per sender every few days, which never answers lists, bulk mail or bounces.
- **Scheduled send and undo send**: send later, or take a message back within a few seconds.
- **Two-factor sign-in** with an authenticator app or **passkeys** (WebAuthn), plus single-use recovery codes.
- **Plus addressing and catch-all**: `you+shop@example.com` reaches you (and can be filtered), and a catch-all user can take mail for unknown addresses of a domain.
- **Desktop mail clients** (Thunderbird, Apple Mail, mutt...) through `onyx-bridge`, a local IMAP/SMTP bridge that decrypts on your machine.
- **Contacts and calendars in other apps**: the bridge also speaks CardDAV and CalDAV, on your computer or, over TLS, to your phone.
- **Admin portal**: users and signup links, storage quotas, the outbound queue, TLS status, and DNS records with copy buttons.
- **Prometheus metrics**: queue size and age, delivery results, bounces, inbound mail and certificate expiry.
- **Built-in Let's Encrypt**: certificates are obtained and renewed automatically and applied without a restart.
- **A real MTA**: SPF/DKIM/DMARC verification, DKIM signing, direct MX delivery or a relay, a retry queue, bounces, DNSBL, rate limits.
- **Strict sender checks**: only mail that passes DMARC is accepted, unless the recipient trusts the sender (a contact or an always-accepted address or domain). DMARC aggregate and failure reports about your domains are received and shown in the admin portal.
- **Encrypted full-text search** in the browser, Proton-style: an opt-in index of message bodies built and kept on each device, encrypted to your key.
- **LMTP listener** for running behind Postfix, Exim or rspamd.
- **One binary, one directory.** SQLite, no other services. It idles at a few tens of MB of RAM on x86-64, ARM64 and ARMv7. It is packaged as `.deb`, static binaries and a Docker image.

| | |
|---|---|
| ![Composer](screenshots/compose-e2e.png) | ![Admin portal](screenshots/admin-users.png) |
| ![HTML mail, remote images blocked](screenshots/reader-html.png) | ![Dark mode](screenshots/inbox-dark.png) |

## Quick start (Debian / Ubuntu / Raspberry Pi OS)

```sh
sudo curl -fsSLo /usr/share/keyrings/onyxmail-archive-keyring.gpg \
  https://yjlion.github.io/OnyxMail/apt/onyxmail-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/onyxmail-archive-keyring.gpg] https://yjlion.github.io/OnyxMail/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/onyxmail.list
sudo apt update && sudo apt install onyxmail             # or a .deb from the releases page
sudo -u onyxmail onyx-server init --hostname mail.example.com --domain example.com
#   → publish the printed DNS records
sudo systemctl enable --now onyxmail                    # certificate comes from Let's Encrypt
sudo -u onyxmail onyx-server user add you@example.com --admin
#   → open the printed signup link and choose your password
```

You need a public IP with ports 25, 80 and 443 reachable, and a domain whose DNS you control. See [installation](doc/installation.md) for binaries, Docker, reverse proxies and building from source.

## Documentation

| Running a server | Using it | How it works |
|---|---|---|
| [Installation](doc/installation.md) | [Web client](doc/web-client.md) | [Security model](doc/security.md) |
| [DNS records](doc/dns.md) | [Desktop and phone apps](doc/bridge.md) | [Architecture](doc/architecture.md) |
| [TLS & Let's Encrypt](doc/tls-letsencrypt.md) | [Calendar](doc/calendar.md) | [HTTP API](doc/api.md) |
| [Configuration](doc/configuration.md) | | [Development](doc/development.md) |
| [Administration](doc/admin.md) | | |
| [LMTP behind Postfix/Exim](doc/lmtp.md) | | |
| [Backups, moving & upgrades](doc/backup.md) | | |

## Security in one paragraph

The server can read mail from outside senders only while receiving it, because SMTP is plaintext by nature. It encrypts that mail before storage. It cannot read stored mail, mail between its users, or mail to recipients with published keys. As with ProtonMail, a malicious operator could capture mail before encryption or serve a tampered web client. There is **no password recovery**, and metadata (who, when, size, and the times of your events) is visible to the server. OnyxMail has not been audited. Read the [security model](doc/security.md) before relying on it.

## Repository layout

| Path | |
|---|---|
| `crates/onyx-server` | The server: MX, LMTP, web/API, outbound queue, ACME, admin CLI |
| `crates/onyx-web` | Leptos web client (WebAssembly), embedded into the server |
| `crates/onyx-bridge` | Local IMAP/SMTP/CardDAV/CalDAV bridge |
| `crates/onyx-client`, `onyx-crypto`, `onyx-calendar`, `onyx-proto`, `onyx-smtpd` | Client library, cryptography, calendar logic, API types, SMTP/LMTP engine |
| `deploy/` | systemd unit, Debian packaging, Dockerfile |
| `doc/`, `site/` | Documentation and the GitHub Pages website |
| `tools/screenshots` | Real-browser end-to-end test that produces `screenshots/` |

## License

AGPL-3.0-or-later
