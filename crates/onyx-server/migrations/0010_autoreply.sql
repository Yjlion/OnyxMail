-- Vacation auto-reply. Subject and text are stored in plaintext: the
-- server writes the replies. Replicated with the account.
CREATE TABLE autoreply (
    user_id       INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled       INTEGER NOT NULL DEFAULT 0,
    start_at      INTEGER,
    end_at        INTEGER,
    subject       TEXT NOT NULL DEFAULT '',
    body          TEXT NOT NULL DEFAULT '',
    interval_days INTEGER NOT NULL DEFAULT 4
);

-- Who got an auto-reply when, so each sender gets one per interval.
-- Node-local; old rows are pruned.
CREATE TABLE autoreply_sent (
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender    TEXT NOT NULL COLLATE NOCASE,
    last_sent INTEGER NOT NULL,
    PRIMARY KEY (user_id, sender)
);
