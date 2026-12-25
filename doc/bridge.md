# Desktop mail clients: onyx-bridge

`onyx-bridge` runs on **your own computer**. It logs in to your OnyxMail account the way the web client does: your password and private key are used only locally. It then offers ordinary IMAP and SMTP on `127.0.0.1`, so Thunderbird, Apple Mail, Outlook, mutt, aerc or any other client can read and send your encrypted mail.

```
Thunderbird ─IMAP/SMTP (localhost)─▶ onyx-bridge ─HTTPS─▶ OnyxMail server
                                   (decrypts/encrypts here)
```

## Setup

```sh
onyx-bridge login --server https://mail.example.com --user alice@example.com
# Password: ********
# Logged in. Bridge password for your mail client: 3hX…   (not your account password)

onyx-bridge serve            # IMAP on 127.0.0.1:1143, SMTP on 127.0.0.1:1025
```

Run `serve` at login (systemd user unit, launchd, Task Scheduler...). `onyx-bridge status` prints the settings for your mail client:

| Setting | Value |
|---|---|
| IMAP server | `127.0.0.1`, port `1143`, no encryption (traffic never leaves your machine) |
| SMTP server | `127.0.0.1`, port `1025`, no encryption, normal password authentication |
| User name | your address |
| Password | the **bridge password** from `login` (`onyx-bridge password` shows it; `--regenerate` replaces it) |

## Commands

| Command | Effect |
|---|---|
| `login --server URL --user ADDR [--password-env VAR] [--totp CODE]` | Add an account. Several accounts can be served at once. With two-factor authentication on, it asks for a code (or pass `--totp`; a recovery code also works). The bridge cannot use passkeys: accounts that only have passkeys sign in here with a recovery code. |
| `logout ADDR` | Remove an account and its local cache. |
| `status` | Accounts and client settings. |
| `password ADDR [--regenerate]` | Show or replace the bridge password. |
| `serve [--imap ADDR] [--smtp ADDR] [--allow-remote]` | Run the servers. Non-loopback addresses need `--allow-remote`. Be careful: IMAP/SMTP to the bridge are unencrypted. |
| `export --out DIR [--format mbox\|eml] [--folder NAME]... [--no-contacts] [--password-env VAR \| --plain]` | Save mail and contacts to encrypted files. See [Your own backups](backup.md#your-own-backups). |
| `import FILE... [--folder NAME] [--password-env VAR]` | Import an export, or mbox, `.eml`, `.vcf` and zip files. |
| `decrypt-backup FILE [--out FILE]` | Turn an encrypted export into an ordinary zip file. Needs no account or server. |

`export` and `import` take `--user ADDR` when more than one account is configured.

Global options: `--dir` (data directory, also `ONYX_BRIDGE_DIR`) and `--no-keychain`.

## Where your secrets are

The session token and your unlocked private key are kept in a local vault, sealed with a random key stored in the **OS keychain**: Secret Service/GNOME Keyring/KWallet, macOS Keychain or Windows Credential Manager. On headless machines use `--no-keychain`, which keeps the vault key in a `0600` file next to the vault instead.

The local cache holds folder state and UIDs for fast sync. Message bodies are fetched and decrypted on demand.

## What works

IMAP4rev1 with `IDLE` (new mail is pushed instantly), `UIDPLUS`, `MOVE`, `SPECIAL-USE` folders (Sent, Drafts, Trash, Spam, Archive), `SEARCH`, flags, `APPEND`, and folder create/rename/delete.

SMTP submission applies the same rules as the web composer: recipients on your server are encrypted end-to-end, external recipients whose key is known get signed PGP/MIME, everyone else gets normal mail. A copy is stored encrypted in Sent. If your client also uploads its own Sent copy over IMAP, the bridge recognises it and doesn't keep two.

Mail that an outside sender encrypted with PGP arrives decrypted in your mail program. The bridge adds a header `X-Onyx-Signature` with what it found about the signature: `valid; fingerprint=...`, `unknown-key` or `invalid`. It also learns correspondents' keys, as the web client does.

While it runs, the bridge also applies your [filter rules](web-client.md#filters-and-rules) that need the message headers (subject, From, mailing list...) to new Inbox mail, as the web client does. The server cannot read headers, so it cannot apply those rules itself. Messages sent through the bridge go out at once: scheduled sending and undo are web-client features.
