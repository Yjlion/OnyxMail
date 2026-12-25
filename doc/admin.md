# Administration

Administrators manage accounts and the mail system, either in the **web admin portal** or with the **`onyx-server` command line** on the server. Neither can read mail: contents, subjects and senders are encrypted with each user's key.

## Admin portal

Sign in as an administrator and choose **Administration** in the sidebar.

![Admin overview](../screenshots/admin-overview.png)

| Tab | What you can do |
|---|---|
| **Overview** | Active users, stored messages, encrypted storage, outbound queue length, uptime. TLS certificate source and expiry (warns when fewer than 14 days are left or Let's Encrypt is still pending), listeners, relay, DKIM selector. |
| **Users** | Create users (one-time signup link with a *Copy* button), list them with state, message count, storage, quota and aliases. Click a user's quota to change it (a size such as `5G`, `0` for unlimited, empty for the server default). Disable or enable an account, issue a *new link* to someone who has not signed up yet, *reset* an account, turn off its two-factor authentication (*Reset 2FA*), or delete it. |
| **Outbound queue** | Messages to other servers that are not delivered yet, with attempts, next try and the last error. *Retry all now* or *Drop* a message. |
| **DNS records** | Every record to publish, with a *Copy* button per value. **Catch-all addresses**: per domain, the user that receives mail for addresses that do not exist (see [sub-addresses and catch-all](configuration.md#addressing-sub-addresses)). |
| **DMARC** | Reports other providers send about mail using your domains, if [`[dmarc_reports]`](configuration.md#dmarc_reports-receive-dmarc-reports) is set: per domain, messages that passed and failed, how many the receivers quarantined or rejected, a chart per day (with a table view), the sources that fail most (spoofers, or your own services missing SPF or DKIM), each aggregate report with its rows, and failure reports with the failing message's headers. Choose a domain and a period of 7 to 365 days. |

![User management](../screenshots/admin-users.png)

You cannot disable, reset or delete your own account from the portal, which prevents locking yourself out. Use the command line for that.

## Adding users

```sh
onyx-server user add alice@example.com            # --admin for an administrator, --days 14 for a longer-lived link
# Signup link for alice@example.com (valid 7 days):
#   https://mail.example.com/#/signup/Qm9…
```

Or use **Administration → Users → Create signup link**; a bare name like `alice` gets the domain of your own address. Send the link through a channel you trust. The person who opens it chooses the password, and their keys are created in their browser.

## Command line

All commands take `-c/--config <file>` (default `/etc/onyxmail/onyx.toml`). Run them as the `onyxmail` user so file ownership stays correct, e.g. `sudo -u onyxmail onyx-server user list`. They work while the server is running.

The commands refuse to run as a user other than the owner of `data_dir`: run as root, they would create `onyx.db` owned by root, and the service would then fail with `attempt to write a readonly database`. If that already happened, fix it with `sudo chown -R onyxmail:onyxmail /var/lib/onyxmail` and restart the service. Set `ONYX_ALLOW_WRONG_USER=1` to skip the check.

| Command | Effect |
|---|---|
| `onyx-server init --hostname H --domain D [--data-dir P]` | Write the config, create the data directory and DKIM keys, print DNS records. |
| `onyx-server serve` | Run the server. |
| `onyx-server dns` | Print the DNS records. |
| `onyx-server user add ADDR [--admin] [--days N]` | Create a user and print a signup link. |
| `onyx-server user list` | Users with state (`active`, `invited`, `disabled`) and message counts. |
| `onyx-server user disable ADDR` / `enable ADDR` | Block or allow login and mail delivery. Disabling signs the user out everywhere. Mail to a disabled user is rejected. |
| `onyx-server user quota ADDR SIZE` | Set the storage quota: a size such as `5G`, `default` (the `[limits] default_quota`) or `unlimited`. `user list` shows storage and quota. |
| `onyx-server user reset ADDR --yes` | Forgotten password: delete the user's keys **and all their mail**, then print a new signup link. |
| `onyx-server user reset-2fa ADDR` | Turn off two-factor authentication (TOTP and passkeys) for a user who lost their phone or security key and their recovery codes. Mail and password are unchanged. Verify who is asking first. |
| `onyx-server user delete ADDR --yes` | Delete the user and all their mail. |
| `onyx-server catchall list` | Domains with a catch-all, and who receives the mail. |
| `onyx-server catchall set DOMAIN ADDR` / `clear DOMAIN` | Deliver mail for unknown addresses on DOMAIN to the user ADDR, or stop doing so. |
| `onyx-server queue list` | Show queued outbound mail. |
| `onyx-server queue retry` | Retry every queued message now. |
| `onyx-server replication init` | Create the key two replicating servers share. |
| `onyx-server replication status` | Peer reachable, changes waiting on each side, conflicts settled. |
| `onyx-server replication export-secrets` / `import-secrets FILE` | Copy the server secret, DKIM keys and replication key to the second server. |
| `onyx-server replication resync` | Copy everything from the peer and send back what only this server has (new second server, or a long outage). |

## Forgotten passwords

Mail is encrypted with a key that only the user's password unlocks. Nobody can recover it: not the administrator, not the server. A *reset* gives the user a fresh, empty account with the same address. Ask users to keep their password in a password manager.

## Monitoring

- `journalctl -u onyxmail` shows deliveries, rejections, queue retries and certificate renewals. Log lines never contain message content.
- With `[metrics]` set, Prometheus can scrape queue length and age, delivery results, inbound rejections and certificate expiry. See [Monitoring with Prometheus](metrics.md) for the metrics and example alerts.
- The overview tab, or `onyx-server queue list`, shows mail stuck on its way out. Repeated `Connection refused` / `timed out` to port 25 usually means your provider blocks outbound SMTP; configure a `[relay]`.
