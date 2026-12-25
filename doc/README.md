# OnyxMail documentation

OnyxMail is a small, self-hosted mail server that stores mail encrypted with each user's own OpenPGP key. You read it in a browser (the web client decrypts locally) or in any desktop mail client through `onyx-bridge`.

## Running a server

1. [Installation](installation.md): `.deb` package, release binaries, Docker or from source.
2. [DNS](dns.md): the records that make other servers deliver to you and trust your mail.
3. [TLS and Let's Encrypt](tls-letsencrypt.md): automatic certificates, or bring your own.
4. [Configuration reference](configuration.md): every option in `onyx.toml`.
5. [Administration](admin.md): the web admin portal and the `onyx-server` command line.
6. [Backups and upgrades](backup.md).
7. [LMTP: OnyxMail behind Postfix or Exim](lmtp.md).
8. [Two servers in two places: replication](replication.md).
9. [Monitoring with Prometheus](metrics.md).

## Using it

- [Web client](web-client.md): signing up, reading, writing, settings.
- [Calendar](calendar.md): events, reminders, invitations, and how they are encrypted.
- [Desktop and phone apps with onyx-bridge](bridge.md): mail, contacts and calendars in Thunderbird, Apple Mail, DAVx⁵...

## How it works

- [Security model](security.md): what is encrypted, what the server can see, and the limits.
- [Architecture](architecture.md): crates, data flow and storage layout.
- [HTTP API](api.md).
- [Development](development.md): building, testing and the real-browser test.
