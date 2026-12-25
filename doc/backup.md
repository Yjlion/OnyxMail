# Backups and upgrades

## What to back up

Everything lives in `data_dir` (default `/var/lib/onyxmail`):

| Path | Contents |
|---|---|
| `onyx.db`, `onyx.db-wal` | SQLite database: accounts, sealed private keys, encrypted message summaries, folders, queue. |
| `blobs/` | Encrypted message bodies (OpenPGP). |
| `dkim/` | DKIM signing keys. Losing them means publishing new DNS records. |
| `acme/` | Let's Encrypt account and certificate. |
| `server.secret` | Key for the outbound queue and login hardening. |

…plus `/etc/onyxmail/onyx.toml`.

A consistent copy while the server runs:

```sh
sqlite3 /var/lib/onyxmail/onyx.db ".backup '/backup/onyx.db'"
rsync -a --exclude 'onyx.db*' /var/lib/onyxmail/ /backup/onyxmail/
```

Blobs are content-addressed and never modified, so copying them after the database snapshot is safe. Mail in a backup stays encrypted to the users' keys, but the backup still reveals who mailed whom and when. Store it accordingly.

## Restore

Stop the service, put `data_dir` and the config back, fix ownership (`chown -R onyxmail:onyxmail /var/lib/onyxmail`), start the service.

## Your own backups

Every user can save their own mail, contacts and calendars, and move them to another server, without the administrator.

In the web client: *Settings > Import and export*. Choose the folders and a password. The browser downloads, decrypts and re-encrypts everything itself; the server only sees that messages are being read. Large mailboxes are split into files of about 200 MB. Each file is complete in itself, so one damaged file does not affect the others.

For large mailboxes or a scheduled backup, use the [bridge](bridge.md):

```sh
BACKUP_PASSWORD=... onyx-bridge export --out ~/mail-backup/$(date +%F) --password-env BACKUP_PASSWORD
```

An export is a zip file with `manifest.json`, one mbox per folder (or one `.eml` per message), `contacts.vcf` and one `.ics` file per calendar. With a password, the zip is encrypted as a standard OpenPGP message (Argon2, AES-256 with OCB, RFC 9580), named `.zip.pgp`. **There is no way to recover the password.** Three ways to open such a file:

- import it in any OnyxMail;
- `onyx-bridge decrypt-backup FILE`, which needs no account or server;
- an OpenPGP program that supports RFC 9580, such as Sequoia's `sq`. GnuPG does not support this format.

### Moving to another server

1. Export on the old server.
2. Import the files on the new one. Folders are created as needed, and dates, read marks, stars and labels are kept. Messages already in the folder are skipped, so an interrupted import can simply be repeated. Events go to the calendar with the same name, which is made if there is none. When the storage quota is reached, the import stops, and continues the next time.

Import also reads files from other programs: mbox (Thunderbird, Apple Mail), `.eml`, `.vcf`, `.ics`, and zip files that hold them. From Google Takeout, the label of a message decides its folder: Trash, Spam, Drafts and Sent first, then your own label, then Inbox or Archive.

Not in an export: settings, filter rules, masked addresses, saved keys of correspondents, and your private key. Export the key separately if you need to read old encrypted mail elsewhere.

## Upgrades

- **.deb**: `sudo apt install ./onyxmail_<new>.deb`. The service is restarted if it was running.
- **Binaries**: replace `/usr/local/bin/onyx-server`, then `systemctl restart onyxmail`.
- **Docker**: pull or rebuild the image and recreate the container. Data lives in the volumes.

Database migrations run automatically at startup. Users of the web client get the new version on their next page load. Bridge users should update `onyx-bridge` too.

With [replication](replication.md), upgrade both servers soon after each other. An older server cannot read changes that only a newer version makes (for example, password-protected links from 0.4, or calendars and learned keys from 0.5), so it stops pulling from the upgraded one and logs an error. Nothing is lost: once it is upgraded, it catches up by itself. Run `replication resync` only when both servers run the same version.
