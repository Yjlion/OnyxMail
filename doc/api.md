# HTTP API

All endpoints are under `/api/v1` and exchange JSON. Types are defined in [`crates/onyx-proto`](../crates/onyx-proto/src/lib.rs), and [`crates/onyx-client`](../crates/onyx-client/src/lib.rs) is the reference client: it shows the exact cryptography each call expects. Authenticated calls send `Authorization: Bearer <token>`; the SSE stream also accepts `?access_token=`.

Binary values (keys, ciphertext, salts) are base64 strings.

## Authentication and account

| Method | Path | Purpose |
|---|---|---|
| GET | `/info` | Server name, domains, version (public). |
| POST | `/auth/prelogin` | `{username}` → salt and KDF parameters. Unknown users get a deterministic fake salt. |
| GET | `/auth/invite/{token}` | Address and parameters for a signup link. |
| POST | `/auth/signup` | Invite token, auth key, public key, sealed private key → session. |
| POST | `/auth/login` | Username and auth key → session token, sealed private key, account. With two-factor authentication on, also `totp` or `recovery_code`; without one the answer is `401 {"error":"totp_required"}`, and a wrong one gives `totp_invalid`. |
| POST | `/auth/totp/setup` | Start enrolment: `{secret, uri}` (base32 secret and `otpauth://` URI). |
| POST | `/auth/totp/enable` | `{code}` from the app → turns 2FA on and returns 10 recovery codes. |
| POST | `/auth/totp/disable` | `{code}` (TOTP or recovery code) → turns 2FA off. |
| POST | `/auth/recovery-codes` | `{code}` → replaces the recovery codes. |
| POST | `/auth/logout` | Revoke the current session. |
| POST | `/auth/password` | Current auth key, new salt/auth key/sealed key. Revokes other sessions. |
| GET | `/account` | The signed-in account (addresses, fingerprint, admin flag, preferences, 2FA state). |
| PUT | `/account/prefs` | Web client preferences: `lang`, `theme` (`system`/`light`/`dark`), `accent`, `compose_html`. |
| GET/POST | `/aliases` | List / add an alias. |
| DELETE | `/aliases/{address}` | Remove an alias. |
| GET/POST | `/contacts` | List contacts / add one (`signed_card`, `signed_sig`, `encrypted_card`, `encrypted_sig`; see `onyx_crypto::contact`). The signed card must carry a `UID` and a valid detached signature by the account's key; adding a card whose `UID` already exists replaces that contact. |
| GET/PUT/DELETE | `/contacts/{id}` | Read, replace or delete a contact. |
| GET/POST | `/allowlist` | Always-accepted senders: list / add `{"pattern": "name@example.com"}` or `"@example.com"` (a bare domain is taken as `@domain`). |
| DELETE | `/allowlist/{pattern}` | Remove a pattern. |
| GET | `/keys/lookup?email=` | How to reach a recipient: local key, WKD key, or none. |

## Mail

| Method | Path | Purpose |
|---|---|---|
| GET/POST | `/mailboxes` | List (with counts) / create. |
| PATCH/DELETE | `/mailboxes/{id}` | Rename / delete. |
| GET | `/mailboxes/{id}/messages?before=&limit=` | Page of message metadata with encrypted summaries, newest first. |
| POST | `/messages` | Append an encrypted message (Sent, Drafts, imports). |
| GET/PATCH/DELETE | `/messages/{id}` | Metadata / move or change flags / delete. |
| GET | `/messages/{id}/body` | The encrypted message (OpenPGP binary). |
| POST | `/messages/{id}/copy` | Copy to another mailbox. |
| GET | `/changes?since=` | Everything changed since a `modseq` (for sync). |
| GET | `/events` | Server-sent events: `event: change` with the new `modseq`. |
| POST | `/send` | Deliver a message: encrypted copies for local recipients, plaintext or PGP/MIME for the outbound queue. |

## Administration (administrators only; others get 403)

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/overview` | Counts, storage, queue length, TLS status, listeners. |
| GET | `/admin/dns` | DNS records to publish. |
| GET/POST | `/admin/users` | List users / create one (`{address, is_admin, days}` → signup link). |
| POST | `/admin/users/{id}/{action}` | `disable`, `enable`, `reset-2fa`, `reset` (returns a new link) or `invite` (new link for a pending user). |
| DELETE | `/admin/users/{id}` | Delete a user and their mail. |
| GET | `/admin/queue` | Outbound queue. |
| POST | `/admin/queue/retry` | Retry everything now. |
| DELETE | `/admin/queue/{id}` | Drop a queued message. |

## Outside `/api/v1`

| Path | Purpose |
|---|---|
| `/.well-known/openpgpkey/…` | Web Key Directory (direct and advanced methods) for users' public keys. |
| `/.well-known/acme-challenge/{token}` | ACME HTTP-01 challenges (also on port 80). |

Errors are returned as `{"error": "<code>", "message": "<text>"}` with a matching status: `bad_request` 400, `unauthorized`/`invalid_credentials` 401, `forbidden` 403, `not_found` 404, `conflict` 409, `too_large` 413, `rate_limited` 429, `internal` 500.
