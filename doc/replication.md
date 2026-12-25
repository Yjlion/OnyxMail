# Two servers: replication

OnyxMail can run on **two servers in two places**, each with its own disk. Both receive mail as MX hosts and both serve the web client, the bridge and the admin portal. Every change made on one server is copied to the other: accounts, passwords, 2FA (including passkeys), aliases, quotas, catch-all addresses, vacation replies, filter rules, folders, messages and flags. If one server or its site goes down, the other carries on alone. When it comes back, it catches up by itself.

It works like Dovecot's replicator: two equal servers and no shared storage. It is built for slow or unreliable links between sites and needs little care.

```
          MX 10 mx1.example.com          MX 10 mx2.example.com
                   │                              │
        ┌──────────▼─────────┐   HTTPS :8443   ┌──▼─────────────────┐
        │  mx1 (node "a")    │◀───────────────▶│  mx2 (node "b")    │
        │  own DB + blobs    │  each pulls the │  own DB + blobs    │
        └────────────────────┘  other's changes└────────────────────┘
```

## How it works

- Each server writes every change to a **change log** in the same database transaction as the change itself. This includes changes made with the `onyx-server` command line.
- Each server **pulls** the other's log over HTTPS. When the link is idle it long-polls, so changes usually arrive within a second. Mail content (the encrypted blobs) is fetched by hash and only once.
- A server that was offline or cut off resumes from where it stopped. Nothing is lost while the link is down. The log is kept for `log_retention_days` (30 by default).
- Requests between the servers are signed with a shared key (HMAC-SHA256 with a timestamp) and travel over TLS with the servers' normal certificates.
- Mail stays end-to-end encrypted: the servers copy ciphertext. Neither server can read mail.

Replicated: accounts and aliases, mail with folders and flags, contacts, filter rules, masked addresses, calendars and events, learned keys, and the browsers that get notifications. A notification is sent by the server where the message arrived.

### What is not replicated

- **Sessions.** After a fail-over, users sign in again on the other server. A bridge is added again with `onyx-bridge login --server` pointing at the other server.
- **The outbound queue.** Each server delivers the mail it accepted. If a server dies with mail still queued, that mail waits until the server is back. Nothing is ever sent twice.
- **Scheduled messages.** Like the outbound queue, each server sends the scheduled messages it accepted, at their time. While a server is down, its scheduled messages wait for it.
- Rate-limit counters.
- When a password-protected link was first opened. The links themselves (and the encrypted messages behind them) replicate, so either server can serve them.
- DMARC reports. Each server keeps the reports it received.

Folder numbering (IMAP UIDs) is per server. A client that switches servers does one full resynchronisation, which IMAP clients handle automatically.

### When both servers change the same thing

Both servers accept changes at the same time, so occasionally the same item changes on both before they have synced. Both servers settle this the same way, automatically:

| Situation | Result |
|---|---|
| A message's flags (read, starred...) changed on both | The later change wins. |
| A message deleted on one and changed on the other | The delete wins. |
| A message moved into a folder that the other server deleted | The message is deleted with the folder. |
| A folder renamed on both | The later name wins. |
| Two folders with the same name created on both | Both stay; one is named `Name (2)`. |
| Account settings, password, 2FA changed on both | The later change wins. A password change signs the user out on both servers. A passkey's signature counter keeps the higher value. |
| The same new address created on both | One keeps the address. The other becomes disabled `address.conflict-…` for an administrator to look at. |
| The same alias added for two users | The user who had it first on each server keeps it. |

"Later" is measured with a hybrid logical clock, so it works even when the servers' clocks differ slightly. Keep NTP running anyway: signed requests must be within five minutes. The number of settled conflicts is shown in the admin portal.

## Setting it up

Both servers need the same `domains`, the same `server.secret` and the same DKIM keys. Each has its own `hostname` and certificate. For passkeys to work on both, give both the same [`[webauthn]`](configuration.md#webauthn-passkeys) `rp_id` and list both origins.

**1. On the first server** (it can already be in use):

```sh
sudo -u onyxmail onyx-server replication init
```

Then add a `[replication]` section to `/etc/onyxmail/onyx.toml`:

```toml
[replication]
node_id = "a"
peer_url = "https://mx2.example.com:8443"
listen = "0.0.0.0:8443"
```

Export the shared secrets, and copy them to the second server over a secure channel (scp, for example):

```sh
sudo -u onyxmail onyx-server replication export-secrets > onyx-secrets.json
```

The bundle contains the server secret, the DKIM private keys and the replication key. Delete it once it has been imported.

Restart the first server.

**2. On the second server**, install OnyxMail and write its configuration with `onyx-server init`, using the second server's hostname and the same domains. Then:

```sh
sudo -u onyxmail onyx-server replication import-secrets onyx-secrets.json --force
```

Add its `[replication]` section:

```toml
[replication]
node_id = "b"
peer_url = "https://mx1.example.com:8443"
listen = "0.0.0.0:8443"
```

Copy everything from the first server, then start the service:

```sh
sudo -u onyxmail onyx-server replication resync
sudo systemctl enable --now onyxmail
```

**3. Open port 8443** between the two servers (only between them, if your firewall allows).

**4. DNS.** Publish an MX record for each server, at the same priority to share incoming mail or at different ones for primary and backup. Include both servers in SPF:

```
example.com.  MX  10 mx1.example.com.
example.com.  MX  10 mx2.example.com.
example.com.  TXT "v=spf1 mx -all"
```

Users and bridges can use either hostname. Give each person the server closest to them, or use one name with DNS fail-over.

## Watching it

The admin portal's overview has a **Replication** card: whether the peer is reachable, when it was last reached, how many changes are waiting on each side, and how many conflicts were settled. From the command line:

```sh
sudo -u onyxmail onyx-server replication status
```

A peer that stays unreachable is also logged as a warning every time a retry fails (the retries back off up to five minutes).

## When something goes wrong

- **One server down for a while:** nothing to do. Mail keeps arriving at the other server, and the one that was down catches up when it returns.
- **A server down longer than `log_retention_days`:** its status shows that the log was pruned. Stop it, run `onyx-server replication resync`, and start it again. A resync merges both sides: anything only that server has is sent back to the peer.
- **A server lost for good:** set up a new one as in step 2. It gets everything with `resync`.
- **Replacing the shared key:** run `init` on one server, then `export-secrets` and `import-secrets --force` on the other. Restart both.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `node_id` | (required) | `"a"` on one server, `"b"` on the other. |
| `peer_url` | (required) | The other server's replication address, e.g. `https://mx2.example.com:8443`. |
| `listen` | `0.0.0.0:8443` | Where this server answers the peer. |
| `tls` | `true` | Serve the replication port over TLS with this server's certificate. Set it to `false` only on a private link (VPN, WireGuard), and then use `http://` in the peer's `peer_url`. |
| `shared_key_file` | `<data_dir>/replication.key` | The shared key from `replication init`. |
| `log_retention_days` | `30` | How long to keep changes the peer has not fetched. |
