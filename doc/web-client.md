# Web client

The web client is a Rust program compiled to WebAssembly and served by your OnyxMail server. All cryptography runs in your browser: your password, your private key and your decrypted mail never leave it.

![Inbox](../screenshots/inbox.png)

## Signing up

Open the signup link your administrator sent you, pick a display name and a password (at least 10 characters), and press **Create account**. The browser generates your OpenPGP key pair and encrypts the private half with a key derived from your password before anything is uploaded. Creating the account takes a few seconds.

**There is no password recovery.** If you forget it, your mail cannot be decrypted by anyone. Use a password manager.

## Signing in

Enter your address (or just the name before `@`) and password. Deriving your keys takes a second or two by design: it makes password guessing expensive. The unlocked key is kept in memory only, so **reloading the page signs you out**.

Users with two-factor authentication then enter the 6-digit code from their authenticator app, or one of their recovery codes. Users with a passkey click **Use passkey** and confirm on their phone, computer or security key.

![Two-factor sign-in](../screenshots/login-2fa.png)

## Reading

- The list shows sender, subject and a preview. These are stored encrypted and decrypted by your browser.
- New mail appears by itself within a second (live updates).
- HTML mail is shown in a locked-down frame: no scripts, and **remote images and other remote content are blocked** so senders cannot track when you open a message. A notice says when something was blocked.
- Badges show when an external sender encrypted or signed the message with PGP themselves (a red *Signature not valid* means it was changed on the way or signed by somebody else), and whether the sender passed the DKIM/SPF/DMARC checks. *Show details* lists all headers.
- Toolbar (icons, with their names as tooltips): reply, reply all, forward, archive, delete, mark as spam / not spam, move to a folder, star, mark unread, view source, details, download as `.eml`.
- **View source** shows the raw message as stored; for PGP/MIME mail it also shows the decrypted inner message. It can be copied or downloaded.
- **Details** lists every header, the SPF/DKIM/DMARC results from `Authentication-Results`, the folder, size, flags and how the message was encrypted.
- **Right-click** a message for a menu: open, reply, forward, mark read/unread, star, move to or copy to a folder, archive, spam, delete, view source and details. Right-click a folder to open it, mark it all read, empty it (Trash and Spam), rename or delete it (your own folders), or create a new folder. Shift+F10 or the menu key opens the menu from the keyboard; arrow keys move through it.
- **Select** messages with their check boxes (Shift-click selects a range). The list toolbar then archives, deletes, marks spam, marks read or unread, stars or moves all of them, and the context menu acts on all of them.
- **Drag** messages onto a folder in the sidebar to move them; hold Ctrl (or Alt / ⌘) to copy instead. Dragging a selected message drags the whole selection.

![HTML mail with remote images blocked](../screenshots/reader-html.png)

## Searching

The search box above the message list filters the loaded messages by sender, subject and preview.

For more, turn on **Message content search** in Settings. As in Proton Mail, the server cannot read your mail, so it cannot search it: this browser builds the index instead. It decrypts each message once, keeps the subject, people, body text (up to 32 KiB) and attachment names, and stores them in IndexedDB, each record encrypted with XChaCha20-Poly1305 under an index key that is itself encrypted to your OpenPGP key. Mailbox and date are stored next to each record unencrypted, as the server knows them too. Building shows its progress, can be paused and picks up where it stopped. After that, new, moved and deleted messages are applied as they happen. Each device builds its own index; *Delete index* removes it, and signing out forgets the decrypted copy in memory.

With the index on, the search box covers **all folders** and shows the folder of each result and the matching words in context. Opening a result keeps the search. It understands:

| Query | Finds |
|---|---|
| `invoice acme` | messages containing both words anywhere |
| `"exact phrase"` | the words in this order |
| `-newsletter` | messages without the word |
| `from:dana`, `to:team`, `subject:report` | the word in that field (`to:` includes Cc); quote values with spaces: `from:"Dana Lee"` |
| `in:inbox`, `in:archive`, `in:"Project X"` | one folder, by name or role |
| `has:attachment` | messages with attachments |
| `after:2026-11-01`, `before:2026-12-01` | received on or after / before a date (UTC) |

Matching ignores case and accents: `creme` finds *crème*.

## Writing

![Composer with end-to-end recipient](../screenshots/compose-e2e.png)

As you type recipients, the composer shows how the message will travel:

| Badge | Meaning |
|---|---|
| 🔒 **End-to-end** | Recipient is on this server. The message is encrypted to their key in your browser. |
| 🔒 **PGP** | External recipient whose OpenPGP key is known. The message is encrypted, signed and sent as PGP/MIME. |
| **Not end-to-end** | Ordinary external recipient. The message leaves over TLS when the receiving server supports it, like normal email. |

Keys come from your contacts, the recipient's domain, Proton, or the recipient's own mail: once you have opened a message from somebody whose mail program supports Autocrypt (Thunderbird, K-9 Mail, another OnyxMail server...), your answers to them are encrypted. See [Security](security.md#openpgp-mail-with-the-outside) for the exact rules. If a recipient cannot read encrypted mail, untick **Encrypt to outside recipients** for that message.

New messages are written as **rich text** by default: the toolbar has bold, italic, underline, strike-through, lists, quotes and links. The message is sent as HTML with a plain-text alternative made from it, and only a small set of safe tags and `http`/`https`/`mailto` links is kept. Press **Plain text** to write plain text instead (formatting is removed after a confirmation); *Settings → Appearance* chooses the default. Replies and forwards quote the original in the same format.

### Password-protected mail

For recipients outside OnyxMail who have no OpenPGP key, tick **Protect with a password** next to the *Not end-to-end* badge. Choose a password (at least 8 characters; a meter shows how strong it is), an optional hint that is shown on the page, and how long the link works (1 to 28 days). The message, with its attachments, is encrypted with the password in your browser. The outside recipients get an email with the same subject and a link instead of the message. Recipients with an account on this server still get the message itself, end to end.

Tell the recipients the password another way: by phone, in person or in a chat app. They open the link, enter the password, and read the message in their browser. They cannot reply through the page.

The Sent copy shows a bar with the link's expiry and when it was first opened, and a **Revoke link** button that makes it stop working at once. Undoing the send, or cancelling a scheduled message, also revokes the link. Password-protected messages count towards your storage until they expire.

Attachments, Cc/Bcc and drafts are supported. Drafts and your Sent copies are stored encrypted to your own key.

The composer window can be **resized** from its top corner handle (double-click the handle to go back to the default size; the size is remembered on this device), **maximized** to fill the window (or double-click its title bar), or **minimized** to its title bar so you can read other mail while writing. Click the minimized title to bring it back.

## Filters and rules

*Settings → Filters and rules* sorts new mail as it lands in the Inbox. Each rule has conditions (all or any of them must match) and actions: move to a folder, mark as read, star, add a label, or move to Trash. A rule can also stop later rules from running on the messages it matched. Rules run in the order shown, and the arrows change it.

The server cannot read your mail, so where a rule runs depends on what it looks at. The editor shows a badge for each rule:

- **On the server**: rules that only look at the envelope, meaning the sender's address, the address the mail was sent to, and its `+tag` (`you+receipts@...`, see [sub-addresses](configuration.md#addressing-sub-addresses)). They run as mail arrives, even when no app is open, and also apply to mail from other users of the server. These rules are stored on the server in plaintext.
- **In your browser**: rules on the From header, the subject, To/Cc, the mailing list (`List-Id`) or attachments. They need the decrypted message, so the web client applies them to new Inbox mail whenever it is open, and [onyx-bridge](bridge.md) does the same in the background. Mail that arrives while neither is running is sorted the next time one is. These rules are stored encrypted to your key, so the server cannot see what you filter on.

New rules act on mail that arrives after you save them. **Apply to the Inbox now** runs the browser rules over everything already in the Inbox. A message a rule has handled is marked so it is not handled again, so if you move it back by hand it stays put. Labels are shown as small tags before the subject. A rule that moves mail to a folder you later renamed or deleted leaves the mail in the Inbox: edit the rule.

## Undo send and sending later

After you press **Send**, the message is held for 10 seconds and a **Sending… Undo** bar appears. **Undo** takes the message back and opens it again, unchanged, so you can fix it. *Settings → Appearance → Undo send* sets the delay (5, 10, 20 or 30 seconds) or turns it off.

The clock next to **Send** sends a message later: this evening, tomorrow morning, Monday morning, or a date and time you pick. The server holds the message and sends it at that time, even if you are not signed in. The message's date is the time it goes out. **Scheduled** in the sidebar lists the messages waiting to be sent: change the time, send one now, or **Edit** it (this takes it back and opens it in the composer). If a scheduled message can no longer be sent when it is due (for example, a recipient's account was removed), you get a notice and the message is put in Drafts.

Scheduled messages are held sealed with the server's queue key, like outgoing mail in the queue (see [Security](security.md)). The copies for recipients on this server are encrypted to them before they are scheduled. Desktop clients using onyx-bridge always send at once.

## Contacts

*Contacts* (in the sidebar) is the address book. Each contact has a name, email addresses, phone numbers, organisation, job title, postal address, birthday, websites, a note and, optionally, the contact's OpenPGP public key.

- The name and email addresses are **signed** with your key; the server can read them (it uses them to recognise senders you trust). Everything else is **signed and encrypted** to your own key in the browser, so the server never sees it. A contact whose signature does not match your key is marked *Unverified*.
- **Import** `.vcf` files (vCard 3.0 or 4.0, from Proton, Gmail, Apple Contacts, Thunderbird, ...) and **export** the whole book as one `.vcf`. Importing the same card twice replaces it instead of duplicating it.
- The composer **suggests addresses** from your contacts as you type in To, Cc and Bcc (arrow keys and Enter or Tab to pick).
- A contact's **OpenPGP key** is used to encrypt mail to them, in preference to a key found through WKD.
- Right-click a message to **add its sender to your contacts**, or to **always accept mail** from that address or its whole domain.
- **Always-accepted senders** (on the Contacts page) lists those addresses and domains. Mail from your contacts and from this list is accepted even when it fails the sender check (DMARC), which the server otherwise refuses or files as spam.

- An app's **extra details** (a photo, "work" or "home" on a number) are kept when you edit a contact here. To use the address book in other programs and on your phone, see [onyx-bridge](bridge.md#contacts-and-calendars).

## Calendar

*Calendar* (in the sidebar) keeps encrypted appointments, with reminders, recurring events and invitations by mail. It has [its own page](calendar.md).

![Calendar](../screenshots/calendar.png)

## Masked email

*Settings → Masked email* makes a separate address (like `maple.otter4821@your.domain`) for each website or service, as Fastmail does. Write down what it is for (the website and a note: both are stored encrypted) and the new address is copied to the clipboard.

| State | Mail sent to it |
|---|---|
| **Not used yet** | Delivered. An address made from elsewhere (the API) starts here, turns *Enabled* with its first message, and is deleted if it gets none within a day. |
| **Enabled** | Delivered to the Inbox. |
| **Disabled** | Accepted, and filed in Trash. |
| **Deleted** | Refused. A deleted address is never handed out again, and can be restored. |

Replying to a message that came in on a masked address sends from that address, without your name, so the site never learns your real address. The composer's **From** menu also lets you choose any of your addresses.

## Settings

![Settings](../screenshots/settings.png)

- **Storage**: how much encrypted mail you keep and, if the administrator set a quota, how much of it you use. Trash and Spam count too, so empty them to free space. When the mailbox is full, new mail is refused (senders get a temporary error, and a message larger than the space left is refused) and you cannot save drafts or send with a copy in Sent.
- **Appearance**: the language, light/dark/system theme and an accent colour. These are saved with your account and also remembered by the browser, so the sign-in page already uses them.
- **Attach my public key** (under Appearance): adds your key as a file to mail for outside recipients, for programs that do not support Autocrypt. Never added to mail from a masked address.
- **Notifications**: switch them on for each browser you want them in. You choose whether they show the sender's address; subject and text are never included. Reminders of events show only the time. Several messages at once make one notification. The list shows every browser that gets them, and you can remove any of them. Signing out ends them for that browser, and changing your password ends them for all others until you sign in there again. A browser in which you did not open OnyxMail for 90 days is forgotten. On iPhone and iPad, first add OnyxMail to the Home Screen and open it from there.
- **Two-factor authentication**: scan the QR code with an authenticator app (Aegis, Google Authenticator, 1Password, Bitwarden...), confirm a code, and store the 10 recovery codes it shows once. Each recovery code signs you in once if you lose the phone. You can make new codes or turn 2FA off with a current code.
![Two-factor setup](../screenshots/settings-2fa.png)

- **Passkeys**: add a passkey on this device, your phone or a security key as a second sign-in step, instead of or next to the authenticator app. Your password is still needed. Your first second factor comes with 10 recovery codes. Removing a passkey asks you to confirm with a passkey or a code. Passkeys need an HTTPS address. The bridge cannot use them, so sign in there with a recovery code.

- **Vacation reply**: answer mail automatically while you are away, optionally only between two dates. Each sender gets at most one reply every few days (4 by default). Mailing lists, newsletters, bulk and automatic mail, bounces, spam, mail that failed DMARC, and messages where you were only Bcc'd are never answered. The reply comes from the address the message was sent to: a masked address answers as itself, without your name. The server writes the replies, so their subject and text are stored unencrypted (see [Security](security.md)).
- **Change password**: re-encrypts your private key with the new password on your device and signs out other sessions.
- **Aliases**: extra addresses that deliver to your inbox and that you can send from.
- **Folders**: create, rename, delete.
- **Import and export**: save your mail, contacts and calendars to files encrypted with a password, or bring them in from another server, Thunderbird, Gmail (Google Takeout) and others. See [Your own backups](backup.md#your-own-backups).
- **Keys**: your fingerprint (give it to correspondents so they can verify your key), and export of your public key, or of your private key (as an armored, unencrypted file; keep it safe).

## Languages

The web client is available in English, Nederlands, Deutsch, Français, Español, Português, Italiano, Polski, Svenska, עברית (Hebrew), ייִדיש (Yiddish), 中文 and 日本語. It starts in the browser's language and can be changed on the sign-in page or in *Settings → Appearance*. Hebrew and Yiddish use a right-to-left layout.

![Hebrew, dark theme with the teal accent](../screenshots/settings-he.png)

![Replying in Hebrew to an English message](../screenshots/compose-he.png)

Translations live in [`crates/onyx-web/locales/`](../crates/onyx-web/locales/), one flat JSON file per language; `en.json` is the source. The non-English files were machine-assisted and **would benefit from review by native speakers**: corrections are welcome. A test checks that every file has every key and the same `{placeholders}`.

## Phones and dark mode

The layout adapts to small screens. It follows the system's dark mode unless you pick light or dark in Settings.

<p>
<img src="../screenshots/mobile-inbox.png" width="260" alt="Phone inbox">
<img src="../screenshots/mobile-reader.png" width="260" alt="Phone reader">
</p>

![Dark mode](../screenshots/inbox-dark.png)
