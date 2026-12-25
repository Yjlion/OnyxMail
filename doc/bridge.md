# Desktop and phone apps: onyx-bridge

`onyx-bridge` runs on **your own computer**. It logs in to your OnyxMail account the way the web client does: your password and private key are used only locally. It then offers ordinary IMAP and SMTP on `127.0.0.1`, so Thunderbird, Apple Mail, Outlook, mutt, aerc or any other client can read and send your encrypted mail. It also offers your contacts and calendars to address book and calendar apps, over CardDAV and CalDAV.

```
Thunderbird ─IMAP/SMTP/DAV (localhost)─▶ onyx-bridge ─HTTPS─▶ OnyxMail server
                                       (decrypts/encrypts here)
```

## Setup

```sh
onyx-bridge login --server https://mail.example.com --user alice@example.com
# Password: ********
# Logged in. Bridge password for your mail client: 3hX…   (not your account password)

onyx-bridge serve            # IMAP on 127.0.0.1:1143, SMTP on :1025, contacts and calendars on :1180
```

Run `serve` at login (systemd user unit, launchd, Task Scheduler...). `onyx-bridge status` prints the settings for your apps:

| Setting | Value |
|---|---|
| IMAP server | `127.0.0.1`, port `1143`, no encryption (traffic never leaves your machine) |
| SMTP server | `127.0.0.1`, port `1025`, no encryption, normal password authentication |
| Contacts and calendars | `http://127.0.0.1:1180/` ([more below](#contacts-and-calendars)) |
| User name | your address |
| Password | the **bridge password** from `login` (`onyx-bridge password` shows it; `--regenerate` replaces it) |

## Commands

| Command | Effect |
|---|---|
| `login --server URL --user ADDR [--password-env VAR] [--totp CODE]` | Add an account. Several accounts can be served at once. With two-factor authentication on, it asks for a code (or pass `--totp`; a recovery code also works). The bridge cannot use passkeys: accounts that only have passkeys sign in here with a recovery code. |
| `logout ADDR` | Remove an account and its local cache. |
| `status` | Accounts and client settings. |
| `password ADDR [--regenerate]` | Show or replace the bridge password. |
| `serve [--imap ADDR] [--smtp ADDR] [--dav ADDR \| --no-dav] [--tls-cert FILE --tls-key FILE] [--allow-remote]` | Run the servers. Non-loopback addresses need `--allow-remote`. Be careful: IMAP/SMTP to the bridge are unencrypted. The certificate is for contacts and calendars. |
| `export --out DIR [--format mbox\|eml] [--folder NAME]... [--no-contacts] [--no-calendars] [--password-env VAR \| --plain]` | Save mail, contacts and calendars to encrypted files. See [Your own backups](backup.md#your-own-backups). |
| `import FILE... [--folder NAME] [--password-env VAR]` | Import an export, or mbox, `.eml`, `.vcf`, `.ics` and zip files. |
| `decrypt-backup FILE [--out FILE]` | Turn an encrypted export into an ordinary zip file. Needs no account or server. |

`export` and `import` take `--user ADDR` when more than one account is configured.

Global options: `--dir` (data directory, also `ONYX_BRIDGE_DIR`) and `--no-keychain`.

## Where your secrets are

The session token and your unlocked private key are kept in a local vault, sealed with a random key stored in the **OS keychain**: Secret Service/GNOME Keyring/KWallet, macOS Keychain or Windows Credential Manager. On headless machines use `--no-keychain`, which keeps the vault key in a `0600` file next to the vault instead.

The local cache holds folder state and UIDs for fast sync, and your contacts and calendars. It is sealed with the same key. Message bodies are fetched and decrypted on demand.

## What works

IMAP4rev1 with `IDLE` (new mail is pushed instantly), `UIDPLUS`, `MOVE`, `SPECIAL-USE` folders (Sent, Drafts, Trash, Spam, Archive), `SEARCH`, flags, `APPEND`, and folder create/rename/delete.

SMTP submission applies the same rules as the web composer: recipients on your server are encrypted end-to-end, external recipients whose key is known get signed PGP/MIME, everyone else gets normal mail. A copy is stored encrypted in Sent. If your client also uploads its own Sent copy over IMAP, the bridge recognises it and doesn't keep two.

Mail that an outside sender encrypted with PGP arrives decrypted in your mail program. The bridge adds a header `X-Onyx-Signature` with what it found about the signature: `valid; fingerprint=...`, `unknown-key` or `invalid`. It also learns correspondents' keys, as the web client does.

While it runs, the bridge also applies your [filter rules](web-client.md#filters-and-rules) that need the message headers (subject, From, mailing list...) to new Inbox mail, as the web client does. The server cannot read headers, so it cannot apply those rules itself. Messages sent through the bridge go out at once: scheduled sending and undo are web-client features.

## Contacts and calendars

The bridge serves your [address book](web-client.md#contacts) with CardDAV and your [calendars](calendar.md) with CalDAV. Changes go both ways, and are encrypted and signed on your computer before they are sent to the server. Sign in with your address and the **bridge password**.

| App | What to do |
|---|---|
| Thunderbird | *Address Book → New → CardDAV address book* and *Calendar → New calendar → On the network*, with the address `http://127.0.0.1:1180/`. |
| Apple Contacts and Calendar (Mac) | *System Settings → Internet Accounts → Add Other Account*, then CardDAV or CalDAV, account type *Advanced*: server `127.0.0.1`, path `/`, port `1180`, no SSL. |
| GNOME, KDE | A CardDAV/CalDAV (or "WebDAV") account with the same address. |
| vdirsyncer, khal, khard | `url = "http://127.0.0.1:1180/"`, types `carddav` and `caldav`. |

What an app stores that OnyxMail has no field for (a photo, labels such as "work", several postal addresses, an app's own notes in an event) is kept, encrypted, and is still there after you edit the contact or event in the web client.

Good to know:

- Calendars hold **events only**: tasks and journals are refused.
- The bridge does **not send invitations** for you. Thunderbird sends them itself, through your mail account. Apps that expect the server to do it (such as Apple Calendar) do not, so invite guests, and answer invitations, in the web client.
- Deleting a calendar in an app deletes it, with all its events, from your account.
- One contact or event can be about 700 kB, including a photo.
- After its first start the bridge needs a moment to open all events. Until then it answers "not synchronised yet" instead of showing empty calendars.

### On a phone

A phone cannot reach `127.0.0.1` on your computer, so the bridge has to listen on your network, and then it insists on TLS:

```sh
onyx-bridge serve --dav 0.0.0.0:1180 --allow-remote \
  --tls-cert fullchain.pem --tls-key privkey.pem
```

IMAP and SMTP stay on `127.0.0.1`, as they have their own options.

- **The certificate** must be valid for the name the phone uses, from an authority the phone trusts. If your computer has a name in a domain of yours, use Let's Encrypt with the DNS challenge. A private network such as Tailscale can also give out certificates. Renewed files are picked up within ten minutes.
- **iPhone, iPad:** *Settings → Apps → Contacts* (or *Calendar*) *→ Accounts → Add Account → Other*, then *Add CardDAV Account* or *Add CalDAV Account*. Server: `name.example.com:1180`.
- **Android:** use an app such as DAVx⁵, with the address `https://name.example.com:1180/`.
- The phone synchronises only while it can reach the computer and the bridge runs. Do not open the port to the internet: use a VPN when you are away.
- **The phone stores contacts and events unencrypted**, protected by its own lock, and may copy them into its own cloud backup. Anyone with the bridge password and access to your network can read them; `onyx-bridge password --regenerate ADDR` replaces it. After 20 wrong passwords in five minutes, a device has to wait.
