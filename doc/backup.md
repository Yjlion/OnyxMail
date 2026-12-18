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

## Upgrades

- **.deb**: `sudo apt install ./onyxmail_<new>.deb`. The service is restarted if it was running.
- **Binaries**: replace `/usr/local/bin/onyx-server`, then `systemctl restart onyxmail`.
- **Docker**: pull or rebuild the image and recreate the container. Data lives in the volumes.

Database migrations run automatically at startup. Users of the web client get the new version on their next page load. Bridge users should update `onyx-bridge` too.

With [replication](replication.md), upgrade both servers soon after each other. An older server cannot read changes that only a newer version makes (for example, password-protected links from 0.4), so it stops pulling from the upgraded one and logs an error. Nothing is lost: once it is upgraded, it catches up by itself. Run `replication resync` only when both servers run the same version.
