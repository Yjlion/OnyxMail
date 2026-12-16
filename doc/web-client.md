# Web client

The web client is a Rust program compiled to WebAssembly and served by your OnyxMail server. All cryptography runs in your browser: your password, your private key and your decrypted mail never leave it.

![Inbox](../screenshot/inbox.png)

## Signing up

Open the signup link your administrator sent you, pick a display name and a password (at least 10 characters), and press **Create account**. The browser generates your OpenPGP key pair and encrypts the private half with a key derived from your password before anything is uploaded. Creating the account takes a few seconds.

**There is no password recovery.** If you forget it, your mail cannot be decrypted by anyone. Use a password manager.

## Signing in

Enter your address (or just the name before `@`) and password. Deriving your keys takes a second or two by design: it makes password guessing expensive. The unlocked key is kept in memory only, so **reloading the page signs you out**.

## Reading

- The list shows sender, subject and a preview. These are stored encrypted and decrypted by your browser.
- New mail appears by itself within a second (live updates).
- HTML mail is shown in a locked-down frame: no scripts, and **remote images and other remote content are blocked** so senders cannot track when you open a message. A notice says when something was blocked.
- Badges show when an external sender encrypted the message with PGP themselves, and whether the sender passed the DKIM/SPF/DMARC checks. *Show details* lists all headers.
- Toolbar: reply, reply all, forward, archive, delete, mark as spam / not spam, move to a folder, star, mark unread, download as `.eml`.

![HTML mail with remote images blocked](../screenshot/reader-html.png)

## Writing

![Composer with end-to-end recipient](../screenshot/compose-e2e.png)

As you type recipients, the composer shows how the message will travel:

| Badge | Meaning |
|---|---|
| 🔒 **End-to-end** | Recipient is on this server. The message is encrypted to their key in your browser. |
| 🔒 **PGP** | External recipient who publishes an OpenPGP key (WKD). The message is sent as PGP/MIME. |
| **Not end-to-end** | Ordinary external recipient. The message leaves over TLS when the receiving server supports it, like normal email. |

Attachments, Cc/Bcc and drafts are supported. Drafts and your Sent copies are stored encrypted to your own key.

## Settings

![Settings](../screenshot/settings.png)

- **Change password**: re-encrypts your private key with the new password on your device and signs out other sessions.
- **Aliases**: extra addresses that deliver to your inbox and that you can send from.
- **Folders**: create, rename, delete.
- **Keys**: your fingerprint (give it to correspondents so they can verify your key), and export of your public key, or of your private key (as an armored, unencrypted file; keep it safe).

## Phones and dark mode

The layout adapts to small screens, and it follows the system's dark mode.

<p>
<img src="../screenshot/mobile-inbox.png" width="260" alt="Phone inbox">
<img src="../screenshot/mobile-reader.png" width="260" alt="Phone reader">
</p>

![Dark mode](../screenshot/inbox-dark.png)
