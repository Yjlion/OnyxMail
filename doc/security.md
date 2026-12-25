# Security model

OnyxMail follows the same model as ProtonMail: mail is stored encrypted with keys that only the users' passwords unlock, and all decryption happens on the user's device. This page explains exactly what that protects and what it does not.

## Keys and passwords

1. **Signup.** The browser (or bridge) generates an OpenPGP key pair: Ed25519 for signatures, X25519 for encryption.
2. **Key derivation.** The password is stretched with **Argon2id** (64 MiB of memory, 3 passes, a per-user random salt). **HKDF-SHA256** splits the result into:
   - an **authentication key**, sent to the server at login. The server stores only an Argon2id hash of it.
   - a **key-encryption key**, which never leaves the device.
3. **Sealing.** The private key is encrypted with the key-encryption key using **XChaCha20-Poly1305**. Only this sealed copy is uploaded.
4. **Login.** The client fetches the salt, derives both keys, authenticates with the first, downloads the sealed private key and opens it with the second. It then checks that the key matches the account's published fingerprint. For unknown usernames the server returns a deterministic fake salt, so the login flow does not reveal which accounts exist.
5. **Password change.** The client re-seals the private key with a new key-encryption key. Other sessions are revoked.

The server never sees the password or the key-encryption key, and so it cannot open the private key.

## What the server can read

| Situation | Server sees plaintext? |
|---|---|
| Mail arriving from the internet (SMTP or LMTP) | **Yes, briefly, in memory.** SMTP is plaintext by nature. The message is encrypted to the recipient's public key *before* it is written anywhere. |
| Mail between users of the same server | **No.** The sender's client encrypts to the recipient's key. |
| Mail to external recipients whose key is known | **No text or attachments.** The client sends PGP/MIME, signed with your key. The subject, sender and recipients stay readable, as in any PGP/MIME mail. |
| Keys learned from correspondents | **How many, not whose.** They are encrypted to your key and filed under a keyed hash of the address. |
| Mail to other external recipients | **Yes, until delivered.** It is queued encrypted with a server key and sent over TLS where the receiving server supports it. The Sent copy is encrypted to the sender. |
| Stored messages, drafts, Sent | **No.** OpenPGP ciphertext on disk. |
| Message lists | Only folder, flags, size and dates. Sender, recipients, subject and preview are in an encrypted *summary* that the client decrypts. |
| Contacts | **Name and email addresses only.** Like Proton, a contact is two vCards: one with the name and addresses, signed by your key but not encrypted (the server uses the addresses to recognise trusted senders, and checks the signature against your public key so nobody else can add one), and one with everything else (phones, postal address, notes, birthday, a contact's PGP key, ...), signed and encrypted to your key in the browser. |
| Calendars | **When, not what.** The server reads the start, end, time zone, repetition and reminders of each event, which are signed by your key. The names of calendars, and the title, place, description, guests and their answers, are encrypted. See [Calendar](calendar.md#how-it-is-encrypted). |
| Masked addresses | **The address and its state** (needed to route mail). What it is for (website, description) is encrypted to your key. Mail sent from a masked address carries no display name, and its Message-ID uses the masked domain. |
| DMARC reports | **Yes.** Reports sent to `[dmarc_reports]` addresses are stored as plain text for the admin portal. They are about mail using your domains, sent by other providers; failure reports keep the headers (sender, recipient, subject) of the failing message, usually a spoof, never its body. |
| Scheduled messages and the undo delay | **Like outgoing mail.** Copies for users of this server are encrypted to them before they are held. The copy for external recipients is held sealed with a server key until it is due, as in the outbound queue. The send time is stored in plaintext. |
| Filter rules | **Envelope rules, yes.** Rules that the server applies on delivery (sender address, recipient address, `+tag`, and target folder names) are stored as plain text. Rules on headers (subject, From, lists...) are stored encrypted to your key and run in your browser or the bridge. |
| Vacation reply | **Yes.** The reply's subject and text, and its dates, are stored as plain text, because the server sends the replies itself. The server also remembers which senders got a reply in the last few weeks. |
| Password-protected mail to outside recipients | **No content.** The message is encrypted with the password in your browser, and the password never reaches the server. The server stores the ciphertext, the sender address, the hint, the expiry and a hash of the link's token, and records when the link was first opened. The notification mail that carries the link is ordinary mail: it shows the subject, the sender and the recipients, never the message text or attachments. |
| Always-accepted senders | **Yes.** The addresses and domains you add are stored as plain text, because the server applies them when mail arrives. |

The test suite checks that no message text or subject is ever written to the database or blob files.

## Web client hardening

- Strict Content Security Policy: no inline scripts, no third-party origins, `frame-ancestors 'none'`.
- HTML mail is rendered in a **sandboxed iframe without scripts**, with its own CSP that blocks all remote content (tracking pixels, remote images, fonts, CSS). The real-browser test asserts that a reachable tracking server receives no request.
- Links in mail open in a new tab without a referrer.
- The unlocked key lives only in page memory: nothing in `localStorage`/`IndexedDB`. Reloading signs you out.
- Optional **two-factor authentication** (TOTP, RFC 6238, with 10 single-use recovery codes). The TOTP secret is stored encrypted with a key derived from the server secret, recovery codes only as SHA-256 hashes, and each code is accepted once. Failed codes count towards the login rate limit. 2FA protects sign-in; the mail itself still needs the password to decrypt.
- **Passkeys** (WebAuthn) can be the second factor instead of TOTP or next to it. They never replace the password, which is still needed to unlock the key. The server stores each passkey's public key, credential ID, name, signature counter and the times it was added and last used, unencrypted; none of these is secret. Challenges are random, bound to the user and the purpose, signed with the server secret, valid for five minutes, and accepted once. The server checks the origin, the relying-party ID, user presence, the signature, and that the signature counter increases (a passkey that reports a counter that does not increase is refused as a possible clone). Attestation is not requested, so the server does not know or check which make of authenticator holds the key. The bridge cannot use passkeys; passkey users sign in there with a recovery code.
- Session tokens are random 256-bit values, stored hashed on the server. Login attempts are rate-limited per IP and account.

### Password-protected messages

Anyone who has the link can download the ciphertext and try passwords offline, as fast as their hardware allows; rate limits do not help against that. The key is derived with Argon2 (64 MiB, 3 passes), which makes each guess expensive, but a short or common password can still be found. The composer asks for at least 8 characters and shows a strength meter. Tell recipients the password another way (phone, in person, a chat app), never in the same email. The link token is 256 random bits, kept in the part of the URL after `#`, so it is not sent to the server in requests or in a `Referer` header. Links expire after at most 28 days and can be revoked at any time from the Sent copy. Recipients can only read: they cannot reply through the page.

### Notifications

Browser notifications go through the push service of the browser's maker (Mozilla, Google, Apple, Microsoft). They are off until you switch them on in a browser.

- A notification holds the time, the number of new messages, internal folder and message numbers, and, if you allow it, the sender's address. It never holds the subject or text.
- A reminder of an event holds its start time, not its title.
- It is encrypted to a key that only your browser has (RFC 8291). The push service sees the address of your server, that something was sent to your browser, when, and its approximate size.
- The server stores the push address of each browser, its public key and its label unencrypted. The push address identifies the browser to its push service.
- Because users choose the push address, the server sends only over HTTPS to host names that resolve to public addresses, and does not follow redirects.

### Exports

Exports are made on your device; the server never sees the password or the decrypted files. The password is stretched with Argon2id and the file is encrypted with AES-256 in OCB mode, so changes to it are detected. An export without a password is plain text: anyone who gets it can read all your mail. Flags in imported files are read from headers such as `X-Keywords`, which are removed from the stored message.

### Calendars and invitations

- Every part of an event is signed by your key, names the event, its version and its calendar, and is checked each time it is opened. The server cannot make up or change an event. It could hide one, or show an older version.
- Reminders need times the server can read. A list of when you are busy, and how regularly, can say a lot about you even without titles.
- Invitations, answers and cancellations are applied only when the sender is verified and is the organiser or that guest, and never without you opening the message. An invitation is only added when you answer it. A guest's mail provider can read an invitation that was not encrypted to them.

### Apps that use the bridge

The bridge gives mail, contacts and calendars to apps in readable form. On `127.0.0.1` that never leaves your computer, but other programs that run on it and know the bridge password can ask for it too. Contacts and calendars can be served to other devices only over TLS. What an app or phone does with its copy is out of OnyxMail's hands: many put it in a cloud backup.

### OpenPGP mail with the outside

- **Which key is used.** For a recipient on another server, in this order: the key you saved on the contact, the key their domain publishes (WKD), Proton's key server (asked only when the domain's mail goes to Proton, so Proton is never told about other recipients), and a key learned from their mail.
- **Learned keys.** When you open a message, your client remembers the key in its `Autocrypt:` header, or an attached public key with the sender's address. This happens only for mail that passed the server's DMARC check, has one sender, and is not in Spam or Trash. An older message never replaces a newer key, and a learned key is dropped when newer mail arrives without one for 35 days. Learned keys protect against people reading along, not against somebody who could already send mail as your correspondent. When it matters, compare fingerprints and save the key on the contact.
- **Signatures.** OnyxMail checks signatures with the key saved on the contact or, without one, the learned key. It does not ask the sender's domain by itself, because that would tell the domain when you read the message; *Look up key* does it on request. Signatures made with MD5 or SHA-1 are ignored.
- **Masked addresses** never carry your key, signature or an `Autocrypt:` header, and nothing in the message is encrypted to your own key. Mail from an alias carries your key with only the alias in it; the fingerprint is the same as for your main address, so somebody who sees both can link them. Use a masked address to stay unlinkable.
- **Bcc.** Bcc recipients are encrypted to without naming their keys. The others can see that there was a hidden recipient, but not who.
- **Mixed recipients.** Recipients with a key get the encrypted message, the others get it unencrypted. The composer warns about this.

## Limitations

Know these before you rely on OnyxMail:

- **A malicious server operator** can capture incoming mail before encryption and can serve a modified web client that steals passwords. This is inherent to any web-based encrypted mail (ProtonMail included). The bridge is a locally installed binary and is not affected by the second attack.
- **No password recovery.** A forgotten password means the mail is lost. Administrators can only reset the account to empty.
- **Metadata** is visible to the server, as with any mail server: who mails whom, when, IP addresses and message sizes, and when your events take place.
- **Search** runs in the browser. Without the content index it covers the loaded messages' senders, subjects and previews. The optional content index (Settings) is built on each device from decrypted mail and stored there encrypted; anyone who can unlock your private key can read it, as they could read your mail. Malware on the device can read it while you are signed in.
- **Not audited.** OnyxMail is young software. The cryptography uses established libraries (rPGP, RustCrypto, rustls), but the combination has not been reviewed by a third party.

## Reporting vulnerabilities

Please open a private security advisory on the GitHub repository instead of a public issue.
