# Monitoring with Prometheus

OnyxMail can serve [Prometheus](https://prometheus.io/) metrics about the outbound queue, deliveries, inbound mail, the TLS certificate and replication. The metrics are served on a port of their own, separate from the web port. They hold counts only: no user names, addresses or message details.

## Turning it on

```toml
[metrics]
listen = "127.0.0.1:9469"           # default
token = "a long random string"      # optional
```

Restart the server, then check it:

```sh
curl -H 'Authorization: Bearer a long random string' http://127.0.0.1:9469/metrics
```

The endpoint is plain HTTP. Keep it on localhost, or on a private network or VPN that your Prometheus server can reach. If it listens on a public address, set a `token`, and remember that anyone between the scraper and the server can read the token.

Scrape configuration:

```yaml
scrape_configs:
  - job_name: onyxmail
    authorization:
      credentials: a long random string
    static_configs:
      - targets: ["mail.example.com:9469"]
```

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `onyx_build_info{version}` | gauge | Always 1; the label is the server version. |
| `onyx_start_time_seconds` | gauge | Unix time the server started. |
| `onyx_users{state}` | gauge | Accounts that are `active`, `invited` (not signed up yet) or `disabled`. |
| `onyx_messages` | gauge | Stored messages. |
| `onyx_storage_bytes` | gauge | Bytes of encrypted mail stored. |
| `onyx_queue_messages` | gauge | Outbound messages waiting for delivery (one per destination domain, or one per message with a relay). |
| `onyx_queue_deferred_messages` | gauge | Queued messages that failed at least once. |
| `onyx_queue_oldest_age_seconds` | gauge | Age of the oldest queued message, 0 when the queue is empty. |
| `onyx_scheduled_messages` | gauge | Messages held for scheduled sending or undo send. |
| `onyx_outbound_deliveries_total{result}` | counter | Outbound delivery attempts per recipient: `delivered`, `tempfail` (will be retried) or `permfail` (refused, or given up after `retry_days`). |
| `onyx_bounces_total` | counter | Bounce messages returned to local senders. |
| `onyx_sent_messages_total` | counter | Messages sent by local users. |
| `onyx_inbound_messages_total{result}` | counter | Inbound mail per recipient: `delivered`, `spam` (filed in Spam) or `rejected` (unknown address, DMARC, full mailbox). |
| `onyx_tls_cert_expiry_timestamp_seconds{names}` | gauge | Unix time the served certificate expires. |
| `onyx_tls_cert_placeholder` | gauge | 1 while a temporary self-signed certificate is served because Let's Encrypt has not issued one yet. |
| `onyx_replication_up` | gauge | 1 when the peer was reached in the last two minutes without errors. Only with `[replication]`. |
| `onyx_replication_last_contact_timestamp_seconds` | gauge | When the peer was last reached. |
| `onyx_replication_behind_changes` / `onyx_replication_unsent_changes` | gauge | Changes waiting on each side. |
| `onyx_replication_conflicts_total` | counter | Conflicts settled. |

Counters start at zero when the server starts. Use `rate()` or `increase()` on them, which handle restarts.

## Example alerts

```yaml
groups:
  - name: onyxmail
    rules:
      - alert: OnyxCertificateExpiresSoon
        expr: onyx_tls_cert_expiry_timestamp_seconds - time() < 14 * 86400
        for: 1h
        annotations:
          summary: "TLS certificate for {{ $labels.names }} expires in less than 14 days"
      - alert: OnyxQueueStuck
        expr: onyx_queue_oldest_age_seconds > 3600
        for: 15m
        annotations:
          summary: "Outbound mail has been waiting for more than an hour"
      - alert: OnyxDeliveryFailures
        expr: increase(onyx_outbound_deliveries_total{result="permfail"}[1h]) > 10
        annotations:
          summary: "More than 10 outbound recipients failed permanently in the last hour"
      - alert: OnyxReplicationDown
        expr: onyx_replication_up == 0
        for: 10m
        annotations:
          summary: "The replication peer has not been reachable for 10 minutes"
```

With Let's Encrypt, certificates are renewed 30 days before they expire, so the first alert means renewal has been failing for over two weeks. Look for `acme` in `journalctl -u onyxmail`.
