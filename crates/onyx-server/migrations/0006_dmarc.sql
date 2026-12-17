-- DMARC reports about our own domains, received at [dmarc_reports]
-- addresses. They describe other servers' view of mail claiming to be from
-- us, not user mail, so they are stored in the clear for the admin portal.
-- Each node keeps the reports it received; they are not replicated.

-- Aggregate (RUA) reports.
CREATE TABLE dmarc_aggregate (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org         TEXT NOT NULL,
    email       TEXT NOT NULL DEFAULT '',
    report_id   TEXT NOT NULL,
    domain      TEXT NOT NULL COLLATE NOCASE,
    begin_ts    INTEGER NOT NULL,
    end_ts      INTEGER NOT NULL,
    policy      TEXT NOT NULL,          -- JSON DmarcPolicy
    received_at INTEGER NOT NULL,
    UNIQUE (org, report_id)
);
CREATE INDEX dmarc_aggregate_end ON dmarc_aggregate(end_ts);

CREATE TABLE dmarc_records (
    report      INTEGER NOT NULL REFERENCES dmarc_aggregate(id) ON DELETE CASCADE,
    source_ip   TEXT NOT NULL,
    count       INTEGER NOT NULL,
    disposition TEXT NOT NULL,
    dkim        TEXT NOT NULL,
    spf         TEXT NOT NULL,
    header_from TEXT NOT NULL,
    auth        TEXT NOT NULL           -- JSON [DmarcAuth]
);
CREATE INDEX dmarc_records_report ON dmarc_records(report);

-- Failure (RUF) reports: headers of single messages, never bodies.
CREATE TABLE dmarc_failures (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at  INTEGER NOT NULL,
    reporter     TEXT NOT NULL,
    domain       TEXT NOT NULL COLLATE NOCASE,
    source_ip    TEXT NOT NULL,
    auth_failure TEXT NOT NULL,
    arrival      TEXT NOT NULL,
    mail_from    TEXT NOT NULL,
    report       TEXT NOT NULL,
    headers      TEXT NOT NULL
);
CREATE INDEX dmarc_failures_received ON dmarc_failures(received_at);
