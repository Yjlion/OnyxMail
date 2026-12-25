# Architecture

## Components

```
                 ┌──────────────────────────── onyx-server ────────────────────────────┐
 Internet ─SMTP─▶│ :25 MX ──▶ SPF/DKIM/DMARC, DNSBL ──┐                                │
 Postfix ─LMTP──▶│ :24 LMTP (loopback) ───────────────┼─▶ encrypt to user key ─▶ blobs │
                 │                                    │        (OpenPGP)        + SQLite│
 Browser ─HTTPS─▶│ :443 web client (WASM) + JSON API ◀┴──────── ciphertext only ───────│
 Bridge  ─HTTPS─▶│      SSE live updates, WKD                                          │
                 │ outbound queue ─▶ DKIM sign ─▶ recipient MX or relay               │
 LE CA ──HTTP───▶│ :80 ACME challenges + redirect; certificate renewal task            │
 Peer  ◀─HTTPS──▶│ :8443 replication: change log, blobs, snapshots (optional)          │
                 └─────────────────────────────────────────────────────────────────────┘
```

| Crate | Role |
|---|---|
| `onyx-server` | The server binary: listeners, API, storage, outbound queue, ACME, admin CLI. |
| `onyx-web` | Leptos (Rust) web client compiled to WebAssembly, embedded in the server binary. |
| `onyx-bridge` | Local IMAP, SMTP, CardDAV and CalDAV server for other apps. |
| `onyx-calendar` | iCalendar files, time zones, recurring events and invitations. Shared by the server, the web client and the bridge; no network or cryptography. |
| `onyx-client` | HTTP client that does all the cryptography (login, decrypting, encrypting, sending). Shared by the web client (wasm32) and the bridge (native). |
| `onyx-crypto` | OpenPGP via rPGP, Argon2id/HKDF key derivation, key sealing, encrypted message summaries, MIME helpers. Compiles for wasm32. |
| `onyx-proto` | API request/response types (serde). |
| `onyx-smtpd` | Small async SMTP/LMTP server engine (STARTTLS, AUTH, pipelining, size limits), used by the MX, the LMTP listener and the bridge. |

## Receiving a message

1. A sending server connects to port 25. The DNSBL check runs on connect. `RCPT TO` is accepted only for local users and aliases.
2. After `DATA`, SPF, DKIM and DMARC are verified (`mail-auth`), and an `Authentication-Results` header is added.
3. For each recipient, on a blocking thread: build a summary (from, to, subject, date, snippet, attachment flag) and encrypt both the summary and the full raw message to the recipient's public key.
4. Write the ciphertext blob (`blobs/<aa>/<sha256>`), insert the row (mailbox, flags, size, date, encrypted summary) and bump the user's `modseq`.
5. Notify the user's open sessions (SSE in the browser, IDLE in the bridge). They fetch the changes and decrypt locally.

LMTP takes the same path without step 2.

## Sending

The client builds the MIME message and asks `/keys/lookup` how each recipient can be reached:

- **local user** → encrypt to their key and append to their Inbox through `/send` (no plaintext on the server);
- **external with a known key** (contact, WKD, Proton, learned) → signed PGP/MIME, then the outbound queue;
- **external** → plaintext MIME to `/send`. The server seals it with its queue key, DKIM-signs it at delivery, and tries each MX with STARTTLS (or uses the relay). It retries with exponential back-off for `retry_days`, then bounces to the sender (encrypted).

The client also appends a Sent copy encrypted to the sender.

## Storage

```
data_dir/
  onyx.db          SQLite (WAL): users, sealed keys, sessions, mailboxes, messages (+encrypted summaries), aliases, queue
  blobs/aa/…       OpenPGP-encrypted message bodies, content-addressed
  dkim/            RSA and Ed25519 DKIM keys
  acme/            Let's Encrypt account, certificate and key
  server.secret    queue sealing key / fake-salt key
```

Every change increments a per-user `modseq`, and deletions leave tombstones, so clients sync with `GET /changes?since=<modseq>`. The bridge uses this for IMAP `UIDVALIDITY`/`UID` stability.

## Web client

- Built with `crates/onyx-web/build.sh`: `cargo build --target wasm32-unknown-unknown` → `wasm-bindgen` → content-hashed file names → pre-gzipped copies. The server serves the `.gz` variants with year-long immutable caching. `index.html` is never cached.
- Hash-based routing (`#/mail/<mailbox>/<message>`, `#/settings`, `#/admin`).
- The session (token and unlocked key) lives in a WebAssembly thread-local. UI state is held in Leptos signals.
