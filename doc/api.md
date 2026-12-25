# HTTP API

All endpoints are under `/api/v1` and exchange JSON. Types are defined in [`crates/onyx-proto`](../crates/onyx-proto/src/lib.rs), and [`crates/onyx-client`](../crates/onyx-client/src/lib.rs) is the reference client: it shows the exact cryptography each call expects. Authenticated calls send `Authorization: Bearer <token>`; the SSE stream also accepts `?access_token=`.

Binary values (keys, ciphertext, salts) are base64 strings.

## Authentication and account

| Method | Path | Purpose |
|---|---|---|
| GET | `/info` | Server name, domains, version and `features` (public). |
| POST | `/auth/prelogin` | `{username}` → salt and KDF parameters. Unknown users get a deterministic fake salt. |
| GET | `/auth/invite/{token}` | Address and parameters for a signup link. |
| POST | `/auth/signup` | Invite token, auth key, public key, sealed private key → session. |
| POST | `/auth/login` | Username and auth key → session token, sealed private key, account. With two-factor authentication on (TOTP or passkeys), also `totp`, `recovery_code` or `passkey` (an assertion: `{credential_id, client_data_json, authenticator_data, signature}`); without one the answer is `401 {"error":"totp_required"}`, and a wrong one gives `totp_invalid`. |
| POST | `/auth/second-factor` | Same body as login (the password is checked and counts towards the rate limit) → `{totp, passkey}`: whether TOTP is on, and a passkey challenge `{challenge, rp_id, allow}` if the account has passkeys. Each challenge is valid for five minutes and works once. |
| POST | `/auth/totp/setup` | Start enrolment: `{secret, uri}` (base32 secret and `otpauth://` URI). |
| POST | `/auth/totp/enable` | `{code}` from the app → turns 2FA on and returns 10 recovery codes. |
| POST | `/auth/totp/disable` | `{code}` (TOTP or recovery code) or `{passkey}` → turns TOTP off. Passkeys, and the recovery codes while there are passkeys, stay. |
| POST | `/auth/recovery-codes` | `{code}` (TOTP) or `{passkey}` → replaces the recovery codes. |
| GET | `/auth/webauthn` | The account's passkeys: `{id, name, alg, created_at, last_used}`. |
| POST | `/auth/webauthn/register/start` | Options for `navigator.credentials.create`: `{challenge, rp_id, rp_name, user_id, user_name, display_name, algs, exclude}`. Attestation is "none"; ES256, EdDSA and RS256 keys are accepted. At most 10 passkeys per account. |
| POST | `/auth/webauthn/register/finish` | `{name, client_data_json, attestation_object}` → `{passkey, recovery_codes}`. Recovery codes come back only when this is the account's first second factor. |
| PATCH | `/auth/webauthn/{id}` | `{name}` → renames a passkey. |
| DELETE | `/auth/webauthn/{id}` | Body `{code}` (TOTP or recovery code) or `{passkey}` → removes a passkey. Removing the last second factor also removes the recovery codes. |
| POST | `/auth/webauthn/challenge` | A passkey challenge for the signed-in user, to confirm the changes above with a passkey. |
| POST | `/auth/logout` | Revoke the current session. |
| POST | `/auth/password` | Current auth key, new salt/auth key/sealed key. Revokes other sessions. |
| GET | `/account` | The signed-in account (addresses, fingerprint, admin flag, preferences, TOTP state, number of passkeys). |
| GET/PUT | `/filters` | Server filter rules: a list of `{id, name, enabled, match_all, conditions: [{field, op, value}], actions: [{type, ...}], stop}`. Only envelope fields (`sender`, `recipient`, `tag`) are accepted here; ops are `contains`, `not_contains`, `is`, `starts_with`, `ends_with`; actions are `move {folder}`, `mark_read`, `flag`, `label {label}`, `trash`. Applied to Inbox mail on delivery. |
| GET/PUT | `/account/client-rules` | `{data}`: the header rules, as one OpenPGP message encrypted to the user (`onyx_proto::ClientRuleSet` as JSON). Clients apply them; see `onyx_client::rules`. |
| GET/PUT | `/account/autoreply` | Vacation reply: `{enabled, start_at, end_at, subject, body, interval_days}` (times in unix seconds or null; interval 1-30 days; the text is stored in plaintext). |
| GET | `/account/usage` | `{used, quota}`: bytes of encrypted mail stored, and the quota (`null` when unlimited). |
| PUT | `/account/prefs` | Web client preferences: `lang`, `theme` (`system`/`light`/`dark`), `accent`, `compose_html`, `undo_send` (seconds: 0, 5, 10, 20 or 30). |
| GET/POST | `/aliases` | List / add an alias. |
| DELETE | `/aliases/{address}` | Remove an alias. |
| GET/POST | `/contacts` | List contacts (`?email=` for those with an address; has an `ETag` and answers 304 to `If-None-Match`) / add one (`signed_card`, `signed_sig`, `encrypted_card`, `encrypted_sig`; see `onyx_crypto::contact`). The signed card must carry a `UID` and a valid detached signature by the account's key; adding a card whose `UID` already exists replaces that contact. |
| GET/PUT/DELETE | `/contacts/{id}` | Read, replace or delete a contact. |
| GET/POST | `/allowlist` | Always-accepted senders: list / add `{"pattern": "name@example.com"}` or `"@example.com"` (a bare domain is taken as `@domain`). |
| DELETE | `/allowlist/{pattern}` | Remove a pattern. |
| GET/POST | `/masked` | List masked addresses / make one (`{"label": <OpenPGP message>, "state": "pending" or "enabled"}`; the address is generated by the server on `[masked] domain`). |
| PATCH | `/masked/{id}` | Change `state` (`enabled`, `disabled`, `deleted`) and/or the encrypted `label`. |
| GET | `/keys/lookup?email=` | How to reach a recipient: local key, WKD key, key from Proton's key server, or none (`source`). |
| GET | `/peer-keys` | Keys the client learned from mail: `[{tag, data}]`. `tag` is a keyed hash of the address (64 hex digits) that only the client can compute; `data` is an OpenPGP message encrypted to the account. |
| GET/PUT/DELETE | `/peer-keys/{tag}` | Read, store (body: `data` as a base64 string) or forget one. |
| GET | `/calendars` | Calendars: `[{id, data: {key, members, details}}]`. `key` is the calendar's locked OpenPGP key, `members` hold its passphrase encrypted to and signed by the member, `details` (name, colour) is encrypted. |
| PUT/DELETE | `/calendars/{id}` | Create or replace (body: `data`), or delete a calendar with all its events. At most 50. `id` is 32 hex digits chosen by the client. |
| GET | `/calendars/{id}/events` | `{events: [{id, data, modseq}], modseq}`: all events, or `?from=&to=` (Unix times) for those that may take place then, `?prefix=` for one UID, `?since=` for what changed after a `modseq` (`data` is null for deleted events, kept for 90 days). |
| POST | `/calendars/{id}/events` | Store and delete events, all or nothing: `{put: [{id, data}], delete: [id]}`, at most 100 together. `data` has the signed `times` and `reminders` and the encrypted `details` and `notes`; the server checks the signatures and the id (see `onyx_calendar::Event::id`). |
| GET | `/push/key` | The server's public key for push subscriptions (`{"key": null}` when notifications are off). |
| GET/POST | `/push/subscriptions` | Browsers that get notifications: `[{id, label, show_sender, created_at}]` / add or renew one (`{endpoint, p256dh, auth, show_sender, label}`). |
| DELETE | `/push/subscriptions/{id}` | Remove one. `id` is the SHA-256 of the endpoint, in hex. |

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
| POST | `/send` | Deliver a message: encrypted copies for local recipients, plaintext or PGP/MIME (`external`) for the outbound queue, or both for different recipients (`external` and `external_encrypted`, on servers with the feature `split-delivery`). With `send_at` (unix seconds, at most `max_schedule_days` ahead) the server checks the message and holds it until then; the answer's `scheduled` describes it. A held message counts against the hourly limit when it is scheduled. |
| GET | `/scheduled` | Messages waiting to be sent: `id`, `send_at`, `created_at` and the encrypted `summary` of the sender's copy. |
| PATCH | `/scheduled/{id}` | `{send_at}`: send at another time (a time in the past sends it now). |
| DELETE | `/scheduled/{id}` | Cancel (undo): returns the sender's encrypted copy (`body`, `summary`) so the client can open it again. |
| POST | `/external` | Store a password-protected message for outside recipients: `{from, ciphertext, hint, expires_at}`. `ciphertext` is an OpenPGP message encrypted with a password only (the client uses SEIPDv2 with AES-256/OCB and an Argon2 S2K); `from` must be one of the account's addresses; `expires_at` is at most 28 days after sending; `hint` is one line of at most 200 characters. Counts towards the quota; at most 500 live messages per account. Returns `{id, token, url, expires_at}`. The server keeps only a hash of `token`. |
| GET | `/external` | The account's live password-protected messages: `{id, created_at, expires_at, size, hint, opened_at}`. `opened_at` is the first time the link was opened on this server. |
| DELETE | `/external/{id}` | Revoke: the link stops working at once and the ciphertext is deleted. |
| GET | `/secure/{token}` | **No sign-in.** The recipient's page: `{ciphertext, hint, sender, expires_at}`, or 404 once the link has expired or been revoked. Rate-limited to 60 requests per 10 minutes per IP. |

## Administration (administrators only; others get 403)

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/overview` | Counts, storage, queue length, TLS status, listeners. |
| GET | `/admin/dns` | DNS records to publish. |
| GET/POST | `/admin/users` | List users / create one (`{address, is_admin, days}` → signup link). |
| POST | `/admin/users/{id}/{action}` | `disable`, `enable`, `reset-2fa` (TOTP, passkeys and recovery codes), `reset` (returns a new link) or `invite` (new link for a pending user). |
| PUT | `/admin/users/{id}/quota` | `{quota}`: bytes, `0` for unlimited, `null` for the server's `default_quota`. Returns the user list. |
| DELETE | `/admin/users/{id}` | Delete a user and their mail. |
| GET/PUT | `/admin/catchall` | Catch-all addresses / set one (`{domain, user}`). |
| DELETE | `/admin/catchall/{domain}` | Remove a domain's catch-all. |
| GET | `/admin/queue` | Outbound queue. |
| POST | `/admin/queue/retry` | Retry everything now. |
| DELETE | `/admin/queue/{id}` | Drop a queued message. |
| GET | `/admin/dmarc/summary?domain=&days=` | DMARC report totals per domain and per day, and the most failing sources (default 30 days). |
| GET | `/admin/dmarc/reports?domain=&before=&limit=` | Aggregate reports, newest first; `before` is an id to page from. |
| GET | `/admin/dmarc/reports/{id}` | One aggregate report with its rows. |
| GET | `/admin/dmarc/failures?domain=&before=&limit=` | Failure reports, newest first. |

## Outside `/api/v1`

| Path | Purpose |
|---|---|
| `/.well-known/openpgpkey/…` | Web Key Directory (direct and advanced methods) for users' public keys. |
| `/.well-known/acme-challenge/{token}` | ACME HTTP-01 challenges (also on port 80). |

Errors are returned as `{"error": "<code>", "message": "<text>"}` with a matching status: `bad_request` 400, `unauthorized`/`invalid_credentials` 401, `forbidden` 403, `not_found` 404, `conflict` 409, `too_large` 413, `rate_limited` 429, `quota_exceeded` 507 (your mailbox, or an internal recipient's, is full), `internal` 500.
