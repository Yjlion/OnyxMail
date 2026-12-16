# OnyxMail

A small, self-hosted mail server that stores your mail **encrypted with your own OpenPGP key**, in the spirit of ProtonMail. It is written in Rust and built for a handful of users on a Raspberry Pi or a cheap cloud VM.

- **Zero-access storage.** Incoming mail is encrypted to the recipient's public key the moment it arrives. Only ciphertext reaches the disk. The server never has a usable private key.
- **Web client in Rust/WebAssembly.** Your password is stretched with Argon2id *in the browser*. Your private key is unlocked there, and mail is decrypted there.
- **End-to-end encryption between users** on the same server. Mail to external people who publish a key through WKD is sent as PGP/MIME automatically.
- **Bridge for desktop mail clients.** `onyx-bridge` runs on your computer and serves IMAP and SMTP on localhost, so Thunderbird, Apple Mail or mutt work with your encrypted mailbox.
- **One binary, one directory.** It uses SQLite and has no other services: no database server, Redis or Docker required. It idles at a few tens of MB of RAM.
- **A real MTA.** Includes SPF, DKIM and DMARC checks, DKIM signing (RSA plus Ed25519), direct MX delivery with an optional smarthost relay, a retry queue, bounces, DNSBL and rate limits.

```
                 ┌───────────────────── your server ─────────────────────┐
 Internet ─SMTP─▶│ :25 MX ─▶ SPF/DKIM/DMARC ─▶ encrypt to user key ─▶ disk │
                 │                                    (ciphertext only)   │
 Browser ─HTTPS─▶│ :443 web client (WASM) + JSON API  ◀── encrypted blobs │
                 │ outbound queue ─▶ DKIM sign ─▶ MX / relay              │
                 └───────────────────────────────────────────────────────┘
 Desktop: Thunderbird ─IMAP/SMTP─▶ onyx-bridge (localhost, decrypts locally) ─HTTPS─▶ server
```

## Contents

| Crate | What it is |
|---|---|
| `crates/onyx-server` | The server: MX on port 25, web client and API on port 443, outbound queue, admin CLI |
| `crates/onyx-web` | Leptos web client compiled to WebAssembly and embedded in the server binary |
| `crates/onyx-bridge` | Local IMAP/SMTP bridge for desktop mail clients |
| `crates/onyx-client` | API client that does all encryption client-side (used by the web client and the bridge) |
| `crates/onyx-crypto` | OpenPGP (rPGP), Argon2id/HKDF key derivation, key sealing, message summaries |
| `crates/onyx-proto` | API types |
| `crates/onyx-smtpd` | Small async SMTP server engine (STARTTLS, AUTH) |
| `deploy/` | systemd unit, multi-arch Dockerfile |

## Security model

**Keys and passwords**

1. At signup the browser generates an OpenPGP key pair: Ed25519 for signing, X25519 for encryption.
2. The browser derives a master key from your password with Argon2id (64 MiB, 3 passes; salt plus username). HKDF then splits it into an **authentication key** and a **key-encryption key**.
3. The private key is sealed with the key-encryption key (XChaCha20-Poly1305) before upload. The server stores that sealed copy and an Argon2id hash of the authentication key. It never sees your password or the key-encryption key.
4. Logging in reverses this. The browser checks that the key it unlocked matches the account's fingerprint.

**Mail**

| Path | What the server can read |
|---|---|
| Inbound from the internet | Plaintext *while receiving* (SMTP is plaintext by nature). It is encrypted to your key in memory before storage, so the disk holds only ciphertext. |
| Between users on this server | Nothing. Your client encrypts to the recipient's key. |
| Outbound to a recipient with a WKD key | Nothing. Your client sends PGP/MIME. |
| Outbound to anyone else | Plaintext, held encrypted in the queue until delivered, then sent over opportunistic (or required) TLS. Your Sent copy is encrypted to you. |
| Message lists | Only the folder, flags, size and dates. Subject, sender and preview are an encrypted summary that your client decrypts. |

**Limitations** (the same trust model as ProtonMail; know them before relying on it):

- Whoever controls the server can capture inbound mail *before* it is encrypted, and can change the web client's JavaScript/WASM to steal your password. The bridge is a locally installed binary and is safer against the second attack.
- There is **no password recovery**. If you forget your password, your mail is gone. The server admin can only reset the account to empty.
- Metadata is not hidden: who mails whom, when, and message sizes are visible to the server, as with any mail server.
- The web client keeps the unlocked key in memory only, so reloading the page signs you out.
- Search is client-side. The web client searches the messages it has loaded.

## Requirements

- A Linux machine with a public IPv4 address and **inbound port 25 open**. Many residential ISPs and some clouds block port 25. Outbound port 25 is often blocked too; use `[relay]` in that case.
- A domain where you can set DNS records, including reverse DNS (PTR) for the server's IP if possible.
- A TLS certificate, e.g. from certbot. The server reloads the certificate files when they change.
- A Raspberry Pi 3/4/5, Zero 2 W, or any VM with 512 MB RAM is plenty.

## Install

### 1. Get the binaries

Download a release for `x86_64`, `aarch64` (Pi 3/4/5 with a 64-bit OS) or `armv7`. Or build it yourself (see [Development](#development)):

```sh
crates/onyx-web/build.sh                 # build the web client into crates/onyx-web/dist
cargo build --release -p onyx-server     # embeds the web client
sudo install -m 0755 target/release/onyx-server /usr/local/bin/
```

### 2. Initialise

```sh
sudo useradd --system --home /var/lib/onyxmail --shell /usr/sbin/nologin onyxmail
sudo onyx-server init --hostname mail.example.com --domain example.com
sudo certbot certonly --standalone -d mail.example.com   # or any ACME client
```

`init` writes `/etc/onyxmail/onyx.toml`, creates `/var/lib/onyxmail`, generates DKIM keys and prints the DNS records to publish. The configuration file is commented; see the options there.

### 3. DNS

Run `onyx-server dns` any time to print the records:

```
mail.example.com              A      <server-ip>        (+ PTR record of <server-ip> → mail.example.com)
example.com                   MX     10 mail.example.com.
example.com                   TXT    "v=spf1 mx -all"
_dmarc.example.com            TXT    "v=DMARC1; p=quarantine; adkim=s; aspf=s"
onyx._domainkey.example.com   TXT    "v=DKIM1; k=rsa; p=…"
onyx-ed._domainkey.example.com TXT   "v=DKIM1; k=ed25519; p=…"
openpgpkey.example.com        CNAME  mail.example.com.  (optional, for WKD key discovery)
```

### 4. Run

```sh
sudo chown -R onyxmail:onyxmail /var/lib/onyxmail /etc/onyxmail
sudo install -m 0644 deploy/onyxmail.service /etc/systemd/system/
sudo systemctl enable --now onyxmail
journalctl -u onyxmail -f
```

The unit runs as an unprivileged user with `CAP_NET_BIND_SERVICE` and a strict sandbox. The service user must be able to read the certificate; the unit file shows a certbot hook for that.

**Behind a reverse proxy** (Caddy, nginx), set `[http] listen = "127.0.0.1:8080"`, `tls = false` and `trust_proxy = true`. The proxy must pass `X-Forwarded-For` and must not buffer `/api/v1/events`, which is a server-sent event stream. Port 25 is still served by OnyxMail directly and uses the `[tls]` certificate for STARTTLS.

**Docker**: see `deploy/Dockerfile` (linux/amd64 and linux/arm64).

### 5. Add users

```sh
onyx-server user add alice@example.com --admin
# → Signup link for alice@example.com (valid 7 days):
#     https://mail.example.com/#/signup/…
```

Send the link to the user. They choose a password in the browser and their keys are generated there. Other admin commands: `user list | disable | enable | reset | delete`, `queue list | retry`.

`user reset` deletes the account's keys and mail and issues a new invite. This is the only option when a password is lost.

### Backups

Back up `/var/lib/onyxmail`: `onyx.db` (SQLite in WAL mode; use `sqlite3 onyx.db ".backup …"` or stop the service), the `blobs/` directory and the DKIM keys. Mail in a backup stays encrypted to the users' keys.

## Desktop mail clients: `onyx-bridge`

The bridge runs on *your* computer. It logs in like the web client: your password is used only locally. It keeps an encrypted cache and serves IMAP and SMTP on `127.0.0.1`.

```sh
onyx-bridge login --server https://mail.example.com --user alice@example.com
onyx-bridge serve            # IMAP 127.0.0.1:1143, SMTP 127.0.0.1:1025
onyx-bridge status           # shows the settings for your mail client
```

Configure your mail client with IMAP `127.0.0.1:1143` and SMTP `127.0.0.1:1025`, no TLS (traffic stays on your machine). Use your address as the username and the **bridge password** printed by `login`. That password is random and separate from your account password; see `onyx-bridge password [--regenerate]`.

The session and keys are sealed with a key stored in the OS keychain (Secret Service, macOS Keychain or Windows Credential Manager). On headless machines, use `--no-keychain`; the key is then kept in a `0600` file.

Supported: IMAP4rev1 with IDLE (instant new-mail push), UIDPLUS, MOVE, SPECIAL-USE folders, search, flags, APPEND, and folder management. SMTP submission does internal end-to-end encryption and WKD PGP/MIME automatically. If your client also uploads a copy to Sent, the bridge detects it and doesn't store it twice.

## Development

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <wasm-bindgen version from Cargo.lock>

cargo test --workspace          # unit + end-to-end tests (server, SMTP, bridge IMAP/SMTP)
crates/onyx-web/build.sh        # web client → crates/onyx-web/dist (PROFILE=dev for a debug build)
cargo run -p onyx-server -- --config dev.toml serve
```

For local testing, run `onyx-server init --hostname localhost --domain example.test --data-dir ./data -c dev.toml`. Then in `dev.toml`:

- set `[http] listen = "127.0.0.1:8080"` and `tls = false`;
- set `[smtp] listen = "127.0.0.1:2525"`;
- point `[tls]` at a self-signed certificate (it is used for SMTP STARTTLS).

Debug builds of the server read the web client from `crates/onyx-web/dist` at runtime, so rebuilding the web client is enough.

The end-to-end tests check, among other things, that no message plaintext or subject ever appears in the database or blob files.

## Status and roadmap

OnyxMail is a young project: it works end to end, but it has not been audited. Possible next steps:

- Built-in ACME (Let's Encrypt). For now use certbot or a reverse proxy; certificates hot-reload.
- Argon2 in a Web Worker, so the browser UI stays responsive during login (it currently blocks for a second or two).
- A rich-text composer, contacts, and filters, all encrypted client-side.
- MTA-STS and DANE for outbound TLS.
- An encrypted local search index in the bridge.

## License

AGPL-3.0-or-later
